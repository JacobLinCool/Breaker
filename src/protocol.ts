const REQUEST_PREFIX = "BRREQ1-";
const GRANT_PREFIX = "BRGRANT1-";
const PUBLIC_KEY_PREFIX = "brpk_";
const SIGNATURE_LENGTH = 64;
const MAX_TEXT_LENGTH = 4096;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export interface RequestPayload {
  version: number;
  request_id: string;
  requester: string;
  partner: string;
  policy_id: string;
  period_start: number;
  grant_index: number;
  max_turns: number;
  grant_expiry_secs: number;
  issued_at: number;
  expires_at: number;
}

export interface GrantPayload {
  version: number;
  grant_id: string;
  request_id: string;
  requester: string;
  issuer: string;
  policy_id: string;
  period_start: number;
  grant_index: number;
  turns: number;
  issued_at: number;
  expires_at: number;
}

interface DecodedToken<T> {
  payload: T;
  payloadBytes: Uint8Array;
  signature: Uint8Array;
}

export function encodeGrantToken(payload: GrantPayload, signature: Uint8Array): string {
  if (signature.length !== SIGNATURE_LENGTH) {
    throw new Error("Ed25519 signatures must contain 64 bytes");
  }
  const payloadBytes = encodeGrantPayload(payload);
  return `${GRANT_PREFIX}${bytesToBase64Url(concat(payloadBytes, signature))}`;
}

export function encodeRelayDenyMessage(requestId: string): Uint8Array {
  return textEncoder.encode(`BRRELAY1-DENY:${requestId}`);
}

export async function verifyRequestToken(token: string): Promise<DecodedToken<RequestPayload>> {
  const decoded = decodeRequestToken(token);
  validateRequestPayload(decoded.payload);
  if (!(await verifyEd25519(decoded.payload.requester, decoded.payloadBytes, decoded.signature))) {
    throw new ProtocolError("request signature is invalid");
  }
  return decoded;
}

export async function verifyGrantToken(token: string): Promise<DecodedToken<GrantPayload>> {
  const decoded = decodeGrantToken(token);
  validateGrantPayload(decoded.payload);
  if (!(await verifyEd25519(decoded.payload.issuer, decoded.payloadBytes, decoded.signature))) {
    throw new ProtocolError("grant signature is invalid");
  }
  return decoded;
}

export async function verifyRelaySignature(
  publicKey: string,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  return verifyEd25519(publicKey, message, signature);
}

export function validatePublicKey(publicKey: string): void {
  decodePublicKey(publicKey);
}

export function decodeSignature(value: string): Uint8Array {
  const signature = base64UrlToBytes(value);
  if (signature.length !== SIGNATURE_LENGTH) {
    throw new ProtocolError("signature must contain 64 bytes");
  }
  return signature;
}

export class ProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProtocolError";
  }
}

function decodeRequestToken(token: string): DecodedToken<RequestPayload> {
  const decoded = decodeToken(token, REQUEST_PREFIX);
  const reader = new CborReader(decoded.payloadBytes);
  const values = reader.readArray(11);
  reader.assertDone();
  const payload: RequestPayload = {
    version: values[0].number,
    request_id: values[1].text,
    requester: values[2].text,
    partner: values[3].text,
    policy_id: values[4].text,
    period_start: values[5].number,
    grant_index: values[6].number,
    max_turns: values[7].number,
    grant_expiry_secs: values[8].number,
    issued_at: values[9].number,
    expires_at: values[10].number,
  };
  if (payload.version !== 1) {
    throw new ProtocolError(`unsupported request version ${payload.version}`);
  }
  return { ...decoded, payload };
}

function decodeGrantToken(token: string): DecodedToken<GrantPayload> {
  const decoded = decodeToken(token, GRANT_PREFIX);
  const reader = new CborReader(decoded.payloadBytes);
  const values = reader.readArray(11);
  reader.assertDone();
  const payload: GrantPayload = {
    version: values[0].number,
    grant_id: values[1].text,
    request_id: values[2].text,
    requester: values[3].text,
    issuer: values[4].text,
    policy_id: values[5].text,
    period_start: values[6].number,
    grant_index: values[7].number,
    turns: values[8].number,
    issued_at: values[9].number,
    expires_at: values[10].number,
  };
  if (payload.version !== 1) {
    throw new ProtocolError(`unsupported grant version ${payload.version}`);
  }
  return { ...decoded, payload };
}

function validateRequestPayload(payload: RequestPayload): void {
  validateTextFields(payload.request_id, payload.requester, payload.partner, payload.policy_id);
  decodePublicKey(payload.requester);
  decodePublicKey(payload.partner);
  validateUnsigned(payload.period_start, "period_start");
  validateUnsigned(payload.grant_index, "grant_index");
  validatePositive(payload.max_turns, "max_turns");
  validatePositive(payload.grant_expiry_secs, "grant_expiry_secs");
  validateUnsigned(payload.issued_at, "issued_at");
  validateUnsigned(payload.expires_at, "expires_at");
  if (payload.expires_at <= payload.issued_at) {
    throw new ProtocolError("request expiry must be after issuance");
  }
}

function validateGrantPayload(payload: GrantPayload): void {
  validateTextFields(
    payload.grant_id,
    payload.request_id,
    payload.requester,
    payload.issuer,
    payload.policy_id,
  );
  decodePublicKey(payload.requester);
  decodePublicKey(payload.issuer);
  validateUnsigned(payload.period_start, "period_start");
  validateUnsigned(payload.grant_index, "grant_index");
  validatePositive(payload.turns, "turns");
  validateUnsigned(payload.issued_at, "issued_at");
  validateUnsigned(payload.expires_at, "expires_at");
  if (payload.expires_at <= payload.issued_at) {
    throw new ProtocolError("grant expiry must be after issuance");
  }
}

function validateTextFields(...values: string[]): void {
  for (const value of values) {
    if (!value || value.length > MAX_TEXT_LENGTH) {
      throw new ProtocolError("text field is empty or too long");
    }
  }
}

function validateUnsigned(value: number, field: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new ProtocolError(`${field} must be a non-negative safe integer`);
  }
}

function validatePositive(value: number, field: string): void {
  validateUnsigned(value, field);
  if (value === 0) {
    throw new ProtocolError(`${field} must be positive`);
  }
}

function decodeToken(token: string, prefix: string): Omit<DecodedToken<never>, "payload"> {
  if (token.length > 32_768 || !token.startsWith(prefix)) {
    throw new ProtocolError(`expected ${prefix} token`);
  }
  const bytes = base64UrlToBytes(token.slice(prefix.length));
  if (bytes.length <= SIGNATURE_LENGTH) {
    throw new ProtocolError("token payload is empty");
  }
  return {
    payloadBytes: bytes.slice(0, -SIGNATURE_LENGTH),
    signature: bytes.slice(-SIGNATURE_LENGTH),
  };
}

function encodeGrantPayload(payload: GrantPayload): Uint8Array {
  return encodeCborArray([
    payload.version,
    payload.grant_id,
    payload.request_id,
    payload.requester,
    payload.issuer,
    payload.policy_id,
    payload.period_start,
    payload.grant_index,
    payload.turns,
    payload.issued_at,
    payload.expires_at,
  ]);
}

async function verifyEd25519(
  publicKey: string,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      toArrayBuffer(decodePublicKey(publicKey)),
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      toArrayBuffer(signature),
      toArrayBuffer(message),
    );
  } catch {
    return false;
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.length);
  copy.set(bytes);
  return copy.buffer;
}

function decodePublicKey(publicKey: string): Uint8Array {
  if (!publicKey.startsWith(PUBLIC_KEY_PREFIX)) {
    throw new ProtocolError("public key must use the brpk_ prefix");
  }
  const bytes = base64UrlToBytes(publicKey.slice(PUBLIC_KEY_PREFIX.length));
  if (bytes.length !== 32) {
    throw new ProtocolError("public key must contain 32 bytes");
  }
  return bytes;
}

function encodeCborArray(values: Array<number | string>): Uint8Array {
  const chunks: Uint8Array[] = [Uint8Array.of(0x8b)];
  for (const value of values) {
    chunks.push(typeof value === "number" ? encodeUnsigned(value) : encodeText(value));
  }
  return concat(...chunks);
}

function encodeUnsigned(value: number): Uint8Array {
  validateUnsigned(value, "CBOR integer");
  if (value < 24) return Uint8Array.of(value);
  if (value < 256) return Uint8Array.of(0x18, value);
  if (value < 65_536) return Uint8Array.of(0x19, value >>> 8, value & 0xff);
  if (value < 4_294_967_296) {
    return Uint8Array.of(
      0x1a,
      (value >>> 24) & 0xff,
      (value >>> 16) & 0xff,
      (value >>> 8) & 0xff,
      value & 0xff,
    );
  }
  const bytes = new Uint8Array(9);
  bytes[0] = 0x1b;
  let remaining = value;
  for (let index = 8; index >= 1; index -= 1) {
    bytes[index] = remaining % 256;
    remaining = Math.floor(remaining / 256);
  }
  return bytes;
}

function encodeText(value: string): Uint8Array {
  const bytes = textEncoder.encode(value);
  const length = encodeLength(0x60, bytes.length);
  return concat(length, bytes);
}

function encodeLength(type: number, length: number): Uint8Array {
  if (length < 24) return Uint8Array.of(type + length);
  if (length < 256) return Uint8Array.of(type + 24, length);
  if (length < 65_536) return Uint8Array.of(type + 25, length >>> 8, length & 0xff);
  throw new ProtocolError("CBOR text field is too long");
}

class CborReader {
  private offset = 0;

  constructor(private readonly bytes: Uint8Array) {}

  readArray(length: number): Array<{ number: number; text: string }> {
    const initial = this.readByte();
    if (initial >> 5 !== 4 || this.readAdditional(initial) !== length) {
      throw new ProtocolError("token payload must be a fixed CBOR array");
    }
    return Array.from({ length }, () => this.readValue());
  }

  assertDone(): void {
    if (this.offset !== this.bytes.length) {
      throw new ProtocolError("token payload contains trailing data");
    }
  }

  private readValue(): { number: number; text: string } {
    const initial = this.readByte();
    const major = initial >> 5;
    if (major === 0) return { number: this.readAdditional(initial), text: "" };
    if (major === 3) {
      const length = this.readAdditional(initial);
      if (length > MAX_TEXT_LENGTH * 4) throw new ProtocolError("CBOR text field is too long");
      const end = this.offset + length;
      if (end > this.bytes.length) throw new ProtocolError("truncated CBOR text field");
      try {
        const text = textDecoder.decode(this.bytes.slice(this.offset, end));
        this.offset = end;
        return { number: 0, text };
      } catch {
        throw new ProtocolError("CBOR text field is not valid UTF-8");
      }
    }
    throw new ProtocolError("token contains an unsupported CBOR value");
  }

  private readAdditional(initial: number): number {
    const additional = initial & 0x1f;
    if (additional < 24) return additional;
    const byteCount = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : 8;
    if (![1, 2, 4, 8].includes(byteCount)) throw new ProtocolError("invalid CBOR length");
    if (this.offset + byteCount > this.bytes.length) throw new ProtocolError("truncated CBOR value");
    let value = 0;
    for (let index = 0; index < byteCount; index += 1) {
      value = value * 256 + this.readByte();
    }
    if (!Number.isSafeInteger(value)) throw new ProtocolError("CBOR integer exceeds safe range");
    return value;
  }

  private readByte(): number {
    if (this.offset >= this.bytes.length) throw new ProtocolError("truncated CBOR value");
    return this.bytes[this.offset++];
  }
}

function base64UrlToBytes(value: string): Uint8Array {
  if (!value || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new ProtocolError("invalid base64url value");
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  try {
    const binary = atob(padded);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    throw new ProtocolError("invalid base64url value");
  }
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}
