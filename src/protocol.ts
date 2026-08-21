const REQUEST_PREFIX = "BRREQ1-";
const GRANT_PREFIX = "BRGRANT1-";
const PAIRING_INVITATION_PREFIX = "BRPAIR1-";
const PAIRING_ACCEPTANCE_PREFIX = "BRPAIRACCEPT1-";
const PUBLIC_KEY_PREFIX = "brpk_";
const SIGNATURE_LENGTH = 64;
const MAX_TEXT_LENGTH = 4096;
const MAX_REASON_BYTES = 4096;
const REQUEST_ARITY = 12;
const GRANT_ARITY = 11;
const PAIRING_INVITATION_ARITY = 8;
const PAIRING_ACCEPTANCE_ARITY = 7;
const PAIRING_TTL_SECS = 10 * 60;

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

export interface PairingInvitationPayload {
  version: number;
  pairing_id: string;
  requester: string;
  requester_display_name: string;
  relay_origin: string;
  code_hash: string;
  issued_at: number;
  expires_at: number;
}

export interface PairingAcceptancePayload {
  version: number;
  pairing_id: string;
  requester: string;
  partner: string;
  partner_display_name: string;
  issued_at: number;
  expires_at: number;
}

export type RelayReadScope = "INBOX" | "SYNC" | "REQUEST" | "PAIRING";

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

export function encodeRelayPushMessage(
  action: "SUBSCRIBE" | "UNSUBSCRIBE",
  partner: string,
  endpointHash: string,
  timestamp: string,
): Uint8Array {
  validatePublicKey(partner);
  if (!/^[a-f0-9]{64}$/.test(endpointHash)) {
    throw new ProtocolError("push endpoint hash must be lowercase SHA-256 hex");
  }
  if (!/^\d{1,15}$/.test(timestamp)) {
    throw new ProtocolError("push timestamp must be Unix seconds");
  }
  return textEncoder.encode(`BRRELAY1-PUSH-${action}:${partner}:${endpointHash}:${timestamp}`);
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

export async function verifyGrantForRequest(
  token: string,
  request: RequestPayload,
): Promise<DecodedToken<GrantPayload>> {
  validateRequestPayload(request);
  const decoded = await verifyGrantToken(token);
  const grant = decoded.payload;
  if (
    grant.request_id !== request.request_id ||
    grant.requester !== request.requester ||
    grant.issuer !== request.partner ||
    grant.policy_id !== request.policy_id ||
    grant.period_start !== request.period_start ||
    grant.grant_index !== request.grant_index
  ) {
    throw new ProtocolError("grant does not match its request");
  }
  if (grant.turns > request.max_turns) {
    throw new ProtocolError("grant exceeds the request maximum");
  }
  if (
    grant.issued_at < request.issued_at ||
    grant.issued_at >= request.expires_at ||
    grant.expires_at > grant.issued_at + request.grant_expiry_secs
  ) {
    throw new ProtocolError("grant timing does not match its request");
  }
  return decoded;
}

export async function verifyRelayDenial(
  request: RequestPayload,
  partner: string,
  signatureText: string,
): Promise<void> {
  validateRequestPayload(request);
  if (partner !== request.partner) throw new ProtocolError("denial partner does not match its request");
  const signature = decodeSignature(signatureText);
  if (!(await verifyRelaySignature(partner, encodeRelayDenyMessage(request.request_id), signature))) {
    throw new ProtocolError("denial signature is invalid");
  }
}

export async function verifyPairingInvitation(
  token: string,
): Promise<DecodedToken<PairingInvitationPayload>> {
  const decoded = decodePairingInvitation(token);
  validatePairingInvitationPayload(decoded.payload);
  if (!(await verifyEd25519(decoded.payload.requester, decoded.payloadBytes, decoded.signature))) {
    throw new ProtocolError("pairing invitation signature is invalid");
  }
  return decoded;
}

export async function verifyPairingAcceptance(
  token: string,
): Promise<DecodedToken<PairingAcceptancePayload>> {
  const decoded = decodePairingAcceptance(token);
  validatePairingAcceptancePayload(decoded.payload);
  if (!(await verifyEd25519(decoded.payload.partner, decoded.payloadBytes, decoded.signature))) {
    throw new ProtocolError("pairing acceptance signature is invalid");
  }
  return decoded;
}

export async function publicKeyText(key: CryptoKey): Promise<string> {
  if (key.type !== "public" || key.algorithm.name !== "Ed25519") {
    throw new ProtocolError("expected an Ed25519 public key");
  }
  const bytes = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  if (bytes.length !== 32) throw new ProtocolError("public key must contain 32 bytes");
  return `${PUBLIC_KEY_PREFIX}${bytesToBase64Url(bytes)}`;
}

export async function createPairingAcceptance(
  invitation: PairingInvitationPayload,
  partner: string,
  privateKey: CryptoKey,
  displayName: string,
  now: number,
): Promise<string> {
  validatePairingInvitationPayload(invitation);
  if (now < invitation.issued_at || now >= invitation.expires_at) {
    throw new ProtocolError("pairing invitation has expired");
  }
  const payload: PairingAcceptancePayload = {
    version: 1,
    pairing_id: invitation.pairing_id,
    requester: invitation.requester,
    partner,
    partner_display_name: displayName,
    issued_at: now,
    expires_at: invitation.expires_at,
  };
  validatePairingAcceptancePayload(payload);
  const payloadBytes = encodeCborArray([
    payload.version,
    payload.pairing_id,
    payload.requester,
    payload.partner,
    payload.partner_display_name,
    payload.issued_at,
    payload.expires_at,
  ]);
  return await signToken(PAIRING_ACCEPTANCE_PREFIX, payloadBytes, privateKey);
}

export async function createGrantToken(
  request: RequestPayload,
  issuer: string,
  privateKey: CryptoKey,
  turns: number,
  issuedAt: number,
  grantId = randomId("gr_"),
): Promise<string> {
  validateRequestPayload(request);
  if (request.partner !== issuer) throw new ProtocolError("device is not the designated partner");
  if (issuedAt < request.issued_at || issuedAt >= request.expires_at) {
    throw new ProtocolError("request has expired");
  }
  if (!Number.isSafeInteger(turns) || turns < 1 || turns > request.max_turns) {
    throw new ProtocolError(`turns must be between 1 and ${request.max_turns}`);
  }
  const payload: GrantPayload = {
    version: 1,
    grant_id: grantId,
    request_id: request.request_id,
    requester: request.requester,
    issuer,
    policy_id: request.policy_id,
    period_start: request.period_start,
    grant_index: request.grant_index,
    turns,
    issued_at: issuedAt,
    expires_at: issuedAt + request.grant_expiry_secs,
  };
  validateGrantPayload(payload);
  const payloadBytes = encodeCborArray([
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
  return await signToken(GRANT_PREFIX, payloadBytes, privateKey);
}

export async function signRelayMessage(privateKey: CryptoKey, message: Uint8Array): Promise<string> {
  assertSigningKey(privateKey);
  const signature = await crypto.subtle.sign("Ed25519", privateKey, toArrayBuffer(message));
  return bytesToBase64Url(new Uint8Array(signature));
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", textEncoder.encode(value)));
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function normalizePairingCode(value: string): string {
  const normalized = value.replace(/[\s-]/g, "").toUpperCase();
  if (!/^[0-9A-HJKMNP-TV-Z]{12}$/.test(normalized)) {
    throw new ProtocolError("pairing code must contain 12 Crockford characters");
  }
  return normalized;
}

export async function pairingCodeHash(value: string): Promise<string> {
  return await sha256Hex(normalizePairingCode(value));
}

export async function pairingFingerprint(publicKey: string): Promise<string> {
  validatePublicKey(publicKey);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", textEncoder.encode(publicKey)));
  return [...digest.slice(0, 6)]
    .reduce<string[]>((groups, byte, index) => {
      if (index % 2 === 0) groups.push("");
      groups[groups.length - 1] += byte.toString(16).padStart(2, "0").toUpperCase();
      return groups;
    }, [])
    .join(" ");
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
  const values = reader.readArray(REQUEST_ARITY);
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
    reason: text(values, 11),
  };
  if (payload.version !== 2) {
    throw new ProtocolError(`unsupported request version ${payload.version}`);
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

function decodePairingInvitation(token: string): DecodedToken<PairingInvitationPayload> {
  const decoded = decodeToken(token, PAIRING_INVITATION_PREFIX);
  const reader = new CborReader(decoded.payloadBytes);
  const values = reader.readArray(PAIRING_INVITATION_ARITY);
  reader.assertDone();
  return {
    ...decoded,
    payload: {
      version: uint(values, 0),
      pairing_id: text(values, 1),
      requester: text(values, 2),
      requester_display_name: text(values, 3),
      relay_origin: text(values, 4),
      code_hash: text(values, 5),
      issued_at: uint(values, 6),
      expires_at: uint(values, 7),
    },
  };
}

function decodePairingAcceptance(token: string): DecodedToken<PairingAcceptancePayload> {
  const decoded = decodeToken(token, PAIRING_ACCEPTANCE_PREFIX);
  const reader = new CborReader(decoded.payloadBytes);
  const values = reader.readArray(PAIRING_ACCEPTANCE_ARITY);
  reader.assertDone();
  return {
    ...decoded,
    payload: {
      version: uint(values, 0),
      pairing_id: text(values, 1),
      requester: text(values, 2),
      partner: text(values, 3),
      partner_display_name: text(values, 4),
      issued_at: uint(values, 5),
      expires_at: uint(values, 6),
    },
  };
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

function validatePairingInvitationPayload(payload: PairingInvitationPayload): void {
  if (
    payload.version !== 1 ||
    !/^pair_[A-Za-z0-9_-]{8,64}$/.test(payload.pairing_id) ||
    !/^[a-f0-9]{64}$/.test(payload.code_hash)
  ) {
    throw new ProtocolError("invalid pairing invitation payload");
  }
  validateTextFields(
    payload.pairing_id,
    payload.requester,
    payload.requester_display_name,
    payload.relay_origin,
    payload.code_hash,
  );
  validateDisplayName(payload.requester_display_name);
  decodePublicKey(payload.requester);
  validateRelayOrigin(payload.relay_origin);
  validatePairingWindow(payload.issued_at, payload.expires_at);
}

function validatePairingAcceptancePayload(payload: PairingAcceptancePayload): void {
  if (payload.version !== 1 || !/^pair_[A-Za-z0-9_-]{8,64}$/.test(payload.pairing_id)) {
    throw new ProtocolError("invalid pairing acceptance payload");
  }
  validateTextFields(
    payload.pairing_id,
    payload.requester,
    payload.partner,
    payload.partner_display_name,
  );
  validateDisplayName(payload.partner_display_name);
  decodePublicKey(payload.requester);
  decodePublicKey(payload.partner);
  validatePairingWindow(payload.issued_at, payload.expires_at);
}

function validateDisplayName(value: string): void {
  if (value.trim() !== value || DISALLOWED_TEXT.test(value)) {
    throw new ProtocolError("display name contains unsafe text");
  }
}

function validateRelayOrigin(value: string): void {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ProtocolError("pairing relay origin is invalid");
  }
  const loopback = url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (
    url.origin !== value ||
    url.username ||
    url.password ||
    (url.protocol !== "https:" && !(url.protocol === "http:" && loopback))
  ) {
    throw new ProtocolError("pairing relay origin is invalid");
  }
}

function validatePairingWindow(issuedAt: number, expiresAt: number): void {
  validateUnsigned(issuedAt, "issued_at");
  validateUnsigned(expiresAt, "expires_at");
  if (
    expiresAt <= issuedAt ||
    expiresAt - issuedAt > PAIRING_TTL_SECS
  ) {
    throw new ProtocolError("invalid pairing expiry");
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

async function signToken(prefix: string, payloadBytes: Uint8Array, privateKey: CryptoKey): Promise<string> {
  assertSigningKey(privateKey);
  const signature = new Uint8Array(
    await crypto.subtle.sign("Ed25519", privateKey, toArrayBuffer(payloadBytes)),
  );
  if (signature.length !== SIGNATURE_LENGTH) throw new ProtocolError("invalid Ed25519 signature");
  return `${prefix}${bytesToBase64Url(concatBytes(payloadBytes, signature))}`;
}

function assertSigningKey(key: CryptoKey): void {
  if (key.type !== "private" || key.algorithm.name !== "Ed25519" || !key.usages.includes("sign")) {
    throw new ProtocolError("expected an Ed25519 signing key");
  }
}

function randomId(prefix: string): string {
  const bytes = crypto.getRandomValues(new Uint8Array(12));
  return `${prefix}${bytesToBase64Url(bytes)}`;
}

function encodeCborArray(values: Array<number | string>): Uint8Array {
  return concatBytes(encodeCborHead(4, values.length), ...values.map(encodeCborValue));
}

function encodeCborValue(value: number | string): Uint8Array {
  if (typeof value === "string") {
    const bytes = textEncoder.encode(value);
    return concatBytes(encodeCborHead(3, bytes.length), bytes);
  }
  validateUnsigned(value, "CBOR integer");
  return encodeCborHead(0, value);
}

function encodeCborHead(major: number, value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw new ProtocolError("invalid CBOR value");
  const prefix = major << 5;
  if (value < 24) return Uint8Array.of(prefix | value);
  if (value <= 0xff) return Uint8Array.of(prefix | 24, value);
  if (value <= 0xffff) return Uint8Array.of(prefix | 25, value >> 8, value & 0xff);
  if (value <= 0xffff_ffff) {
    return Uint8Array.of(
      prefix | 26,
      Math.floor(value / 0x1000000) & 0xff,
      Math.floor(value / 0x10000) & 0xff,
      Math.floor(value / 0x100) & 0xff,
      value & 0xff,
    );
  }
  const bytes = new Uint8Array(9);
  bytes[0] = prefix | 27;
  let remaining = BigInt(value);
  for (let index = 8; index >= 1; index -= 1) {
    bytes[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return bytes;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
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
