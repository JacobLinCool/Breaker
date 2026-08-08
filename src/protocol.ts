const REQUEST_PREFIX = "BRREQ1-";
const GRANT_PREFIX = "BRGRANT1-";
const PUBLIC_KEY_PREFIX = "brpk_";
const SIGNATURE_LENGTH = 64;
const MAX_TEXT_LENGTH = 4096;
const MAX_REASON_BYTES = 4096;
const REQUEST_ARITY_V1 = 11;
const REQUEST_ARITY_V2 = 12;
const GRANT_ARITY = 11;

/// Control characters and Unicode bidi overrides. A reason is read by a human who
/// decides on it, so text that can render differently from what was signed — a
/// right-to-left override, a carriage return that overwrites the line above — is
/// an attack on that decision, not a formatting nuisance. Tab and newline stay.
const DISALLOWED_TEXT = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069]/;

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
  reason: string;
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

export type RelayReadScope = "INBOX" | "SYNC" | "REQUEST";

interface DecodedToken<T> {
  payload: T;
  payloadBytes: Uint8Array;
  signature: Uint8Array;
}

interface CborValue {
  major: number;
  number: number;
  text: string;
}

export function encodeRelayDenyMessage(requestId: string): Uint8Array {
  return textEncoder.encode(`BRRELAY1-DENY:${requestId}`);
}

/**
 * Message signed by a reader to prove they own the identity whose data they are
 * asking for. `timestamp` is the raw query/header text, never a re-serialized
 * number: `007` and `7` must not be two encodings of one message.
 */
export function encodeRelayReadMessage(
  scope: RelayReadScope,
  subject: string,
  timestamp: string,
): Uint8Array {
  return textEncoder.encode(`BRRELAY1-${scope}:${subject}:${timestamp}`);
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
  const count = reader.readArrayHeader();
  if (count !== REQUEST_ARITY_V1 && count !== REQUEST_ARITY_V2) {
    throw new ProtocolError(
      `request payload must contain ${REQUEST_ARITY_V1} or ${REQUEST_ARITY_V2} CBOR elements`,
    );
  }
  const values = reader.readValues(count);
  reader.assertDone();
  const payload: RequestPayload = {
    version: uint(values, 0),
    request_id: text(values, 1),
    requester: text(values, 2),
    partner: text(values, 3),
    policy_id: text(values, 4),
    period_start: uint(values, 5),
    grant_index: uint(values, 6),
    max_turns: uint(values, 7),
    grant_expiry_secs: uint(values, 8),
    issued_at: uint(values, 9),
    expires_at: uint(values, 10),
    reason: count === REQUEST_ARITY_V2 ? text(values, 11) : "",
  };
  // Pin version to arity in both directions. Without this, a 12-element payload
  // claiming version 1 would be re-encoded as 11 elements by the Rust side and
  // fail with an opaque signature error instead of a clear protocol error.
  const expected = count === REQUEST_ARITY_V2 ? 2 : 1;
  if (payload.version !== expected) {
    throw new ProtocolError(
      `request version ${payload.version} does not match its ${count}-element payload`,
    );
  }
  return { ...decoded, payload };
}

function decodeGrantToken(token: string): DecodedToken<GrantPayload> {
  const decoded = decodeToken(token, GRANT_PREFIX);
  const reader = new CborReader(decoded.payloadBytes);
  const values = reader.readArray(GRANT_ARITY);
  reader.assertDone();
  const payload: GrantPayload = {
    version: uint(values, 0),
    grant_id: text(values, 1),
    request_id: text(values, 2),
    requester: text(values, 3),
    issuer: text(values, 4),
    policy_id: text(values, 5),
    period_start: uint(values, 6),
    grant_index: uint(values, 7),
    turns: uint(values, 8),
    issued_at: uint(values, 9),
    expires_at: uint(values, 10),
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
  validateReason(payload.reason);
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
    if (!value || textEncoder.encode(value).length > MAX_TEXT_LENGTH) {
      throw new ProtocolError("text field is empty or too long");
    }
  }
}

/** Unlike every other text field, a reason may be empty — it is optional context. */
function validateReason(reason: string): void {
  if (typeof reason !== "string") {
    throw new ProtocolError("reason must be a text field");
  }
  if (textEncoder.encode(reason).length > MAX_REASON_BYTES) {
    throw new ProtocolError(`reason must not exceed ${MAX_REASON_BYTES} bytes`);
  }
  if (DISALLOWED_TEXT.test(reason)) {
    throw new ProtocolError("reason contains disallowed control or bidi characters");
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

function uint(values: CborValue[], index: number): number {
  const value = values[index];
  if (value.major !== 0) {
    throw new ProtocolError(`CBOR element ${index} must be an unsigned integer`);
  }
  return value.number;
}

function text(values: CborValue[], index: number): string {
  const value = values[index];
  if (value.major !== 3) {
    throw new ProtocolError(`CBOR element ${index} must be a text string`);
  }
  return value.text;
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

class CborReader {
  private offset = 0;
  // Written out rather than declared as a constructor parameter property so the
  // file runs under type-stripping runtimes such as `node --test`.
  private readonly bytes: Uint8Array;

  constructor(bytes: Uint8Array) {
    this.bytes = bytes;
  }

  readArray(length: number): CborValue[] {
    if (this.readArrayHeader() !== length) {
      throw new ProtocolError("token payload must be a fixed CBOR array");
    }
    return this.readValues(length);
  }

  readArrayHeader(): number {
    const initial = this.readByte();
    if (initial >> 5 !== 4) {
      throw new ProtocolError("token payload must be a fixed CBOR array");
    }
    return this.readAdditional(initial);
  }

  readValues(length: number): CborValue[] {
    return Array.from({ length }, () => this.readValue());
  }

  assertDone(): void {
    if (this.offset !== this.bytes.length) {
      throw new ProtocolError("token payload contains trailing data");
    }
  }

  private readValue(): CborValue {
    const initial = this.readByte();
    const major = initial >> 5;
    if (major === 0) return { major, number: this.readAdditional(initial), text: "" };
    if (major === 3) {
      const length = this.readAdditional(initial);
      if (length > MAX_TEXT_LENGTH * 4) throw new ProtocolError("CBOR text field is too long");
      const end = this.offset + length;
      if (end > this.bytes.length) throw new ProtocolError("truncated CBOR text field");
      try {
        const value = textDecoder.decode(this.bytes.slice(this.offset, end));
        this.offset = end;
        return { major, number: 0, text: value };
      } catch {
        throw new ProtocolError("CBOR text field is not valid UTF-8");
      }
    }
    throw new ProtocolError("token contains an unsupported CBOR value");
  }

  private readAdditional(initial: number): number {
    const additional = initial & 0x1f;
    if (additional < 24) return additional;
    // 28-30 are reserved and 31 is the indefinite-length marker; neither may be
    // read as a length, and this protocol only ever emits definite-length items.
    if (additional > 27) throw new ProtocolError("invalid CBOR length");
    const byteCount = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : 8;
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
