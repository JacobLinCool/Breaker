import {
  decodeSignature,
  encodeRelayDenyMessage,
  encodeRelayPushMessage,
  encodeRelayReadMessage,
  ProtocolError,
  sha256Hex,
  validatePublicKey,
  verifyGrantToken,
  verifyPairingToken,
  verifyRelaySignature,
  verifyRequestToken,
} from "./protocol.ts";
import type { GrantPayload, RelayReadScope, RequestPayload } from "./protocol.ts";
import QRCode from "qrcode";
import webpush from "web-push";

interface Environment {
  BREAKER_DB: D1Database;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
}

type RequestStatus = "pending" | "denied" | "granted" | "expired";

interface RequestRow extends RequestPayload {
  request_token: string;
  status: RequestStatus;
  created_at: number;
  updated_at: number;
  grant_token: string | null;
  denial_partner: string | null;
  denial_signature: string | null;
}

interface RequestView {
  id: string;
  token: string;
  status: RequestStatus;
  payload: RequestPayload;
  grantToken?: string;
  denial?: { partner: string; signature: string };
}

interface JsonObject {
  [key: string]: unknown;
}

interface StoredPushSubscription {
  endpoint_hash: string;
  partner: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  expiration_time: number | null;
}

interface PushSubscriptionInput {
  endpoint: string;
  expirationTime: number | null;
  keys: { p256dh: string; auth: string };
}

const MAX_BODY_BYTES = 64 * 1024;
const MAX_INBOX_SIZE = 50;
const MAX_READ_SKEW_SECS = 120;
const MAX_PUSH_SUBSCRIPTIONS = 8;
const TIMESTAMP_PATTERN = /^\d{1,15}$/;

export default {
  async fetch(request: Request, env: Environment, context: ExecutionContext): Promise<Response> {
    // The Companion PWA is served from this exact origin. Cross-origin callers
    // still receive no CORS permission; authenticated reads and push mutations
    // additionally require a fresh device signature.
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 405,
        headers: { Allow: "GET, POST", "Cache-Control": "no-store" },
      });
    }
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return jsonError("not found", 404);

    try {
      return await routeApi(request, env, context, url);
    } catch (error) {
      if (error instanceof ApiError) return jsonError(error.message, error.status);
      if (error instanceof ProtocolError) return jsonError(error.message, 400);
      console.error(error);
      return jsonError("internal server error", 500);
    }
  },
};

async function routeApi(
  request: Request,
  env: Environment,
  context: ExecutionContext,
  url: URL,
): Promise<Response> {
  const segments = url.pathname.split("/").filter(Boolean);
  if (segments.length === 2 && segments[1] === "health" && request.method === "GET") {
    return jsonResponse({
      service: "breaker-relay",
      protocol: 1,
      relayApi: 2,
      companionApi: 1,
      pushConfigured: pushIsConfigured(env),
    });
  }
  if (segments.length === 3 && segments[1] === "companion" && segments[2] === "config") {
    if (request.method !== "GET") throw new ApiError("method not allowed", 405);
    return jsonResponse({
      companionApi: 1,
      vapidPublicKey: env.VAPID_PUBLIC_KEY ?? null,
      pushConfigured: pushIsConfigured(env),
    });
  }
  if (segments.length === 3 && segments[1] === "companion" && segments[2] === "pairing-qr") {
    if (request.method !== "POST") throw new ApiError("method not allowed", 405);
    return await pairingQr(request);
  }
  if (segments.length === 3 && segments[1] === "push" && segments[2] === "subscriptions") {
    if (request.method === "POST") return await subscribeToPush(request, env.BREAKER_DB);
    if (request.method === "DELETE") return await unsubscribeFromPush(request, env.BREAKER_DB);
    throw new ApiError("method not allowed", 405);
  }

  if (segments.length === 2 && segments[1] === "requests" && request.method === "POST") {
    return await createRequest(request, env, context);
  }
  if (segments.length === 2 && segments[1] === "inbox" && request.method === "GET") {
    const partner = requiredKey(url, "partner");
    await authorizeRead(request, "INBOX", partner, [partner]);
    return await listRequests(env.BREAKER_DB, partner, "partner");
  }
  if (segments.length === 2 && segments[1] === "sync" && request.method === "GET") {
    const requester = requiredKey(url, "requester");
    await authorizeRead(request, "SYNC", requester, [requester]);
    return await listRequests(env.BREAKER_DB, requester, "requester");
  }
  if (segments.length === 3 && segments[1] === "requests" && request.method === "GET") {
    return await getRequest(request, env.BREAKER_DB, segments[2]);
  }
  if (segments.length === 4 && segments[1] === "requests" && request.method === "POST") {
    if (segments[3] === "grant") return await publishGrant(request, env.BREAKER_DB, segments[2]);
    if (segments[3] === "deny") return await denyRequest(request, env.BREAKER_DB, segments[2]);
  }
  throw new ApiError("not found", 404);
}

async function createRequest(
  request: Request,
  env: Environment,
  context: ExecutionContext,
): Promise<Response> {
  const body = await readJson(request);
  const token = stringField(body, "token");
  if (token.length > 32_768) throw new ApiError("request token is too long", 413);
  const verified = await verifyRequestToken(token);
  const now = unixNow();
  if (verified.payload.expires_at <= now) throw new ApiError("request has expired", 410);

  const insertion = await env.BREAKER_DB
    .prepare(
      `INSERT OR IGNORE INTO relay_requests
       (request_id, version, request_token, requester, partner, policy_id, period_start,
        grant_index, max_turns, grant_expiry_secs, issued_at, expires_at, reason,
        status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
    )
    .bind(
      verified.payload.request_id,
      verified.payload.version,
      token,
      verified.payload.requester,
      verified.payload.partner,
      verified.payload.policy_id,
      verified.payload.period_start,
      verified.payload.grant_index,
      verified.payload.max_turns,
      verified.payload.grant_expiry_secs,
      verified.payload.issued_at,
      verified.payload.expires_at,
      verified.payload.reason,
      now,
      now,
    )
    .run();

  const row = await findRequest(env.BREAKER_DB, verified.payload.request_id);
  if (!row) throw new ApiError("request was not stored", 500);
  if (row.request_token !== token) {
    throw new ApiError("request id already belongs to a different signed request", 409);
  }
  if (insertion.meta.changes > 0 && row.status === "pending" && pushIsConfigured(env)) {
    context.waitUntil(notifyPartner(env, row.partner, row.request_id));
  }
  return jsonResponse(requestView(row), row.status === "pending" ? 201 : 200);
}

async function pairingQr(request: Request): Promise<Response> {
  const body = await readJson(request);
  const token = stringField(body, "token");
  if (token.length > 8_192) throw new ApiError("pairing token is too long", 413);
  await verifyPairingToken(token);
  const svg = await QRCode.toString(token, {
    type: "svg",
    errorCorrectionLevel: "M",
    margin: 2,
    width: 360,
    color: { dark: "#20312c", light: "#fffdf8" },
  });
  return secureResponse(svg, 200, "image/svg+xml; charset=utf-8");
}

async function subscribeToPush(request: Request, db: D1Database): Promise<Response> {
  const body = await readJson(request);
  const partner = stringField(body, "partner");
  validatePublicKey(partner);
  const timestamp = stringField(body, "timestamp");
  validateFreshTimestamp(timestamp);
  const subscription = pushSubscriptionField(body, "subscription");
  const endpointHash = await sha256Hex(subscription.endpoint);
  await verifyPushAuthorization(body, "SUBSCRIBE", partner, endpointHash, timestamp);

  const existing = await db
    .prepare("SELECT partner FROM push_subscriptions WHERE endpoint_hash = ?")
    .bind(endpointHash)
    .first<{ partner: string }>();
  if (existing && existing.partner !== partner) {
    throw new ApiError("push subscription belongs to another device identity", 409);
  }
  if (!existing) {
    const count = await db
      .prepare("SELECT COUNT(*) AS count FROM push_subscriptions WHERE partner = ?")
      .bind(partner)
      .first<{ count: number }>();
    if ((count?.count ?? 0) >= MAX_PUSH_SUBSCRIPTIONS) {
      throw new ApiError("device has too many push subscriptions", 409);
    }
  }

  const now = unixNow();
  await db
    .prepare(
      `INSERT INTO push_subscriptions
       (endpoint_hash, partner, endpoint, p256dh, auth, expiration_time, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(endpoint_hash) DO UPDATE SET
         p256dh = excluded.p256dh,
         auth = excluded.auth,
         expiration_time = excluded.expiration_time,
         updated_at = excluded.updated_at`,
    )
    .bind(
      endpointHash,
      partner,
      subscription.endpoint,
      subscription.keys.p256dh,
      subscription.keys.auth,
      subscription.expirationTime,
      now,
      now,
    )
    .run();
  return jsonResponse({ ok: true, endpointHash }, existing ? 200 : 201);
}

async function unsubscribeFromPush(request: Request, db: D1Database): Promise<Response> {
  const body = await readJson(request);
  const partner = stringField(body, "partner");
  validatePublicKey(partner);
  const timestamp = stringField(body, "timestamp");
  validateFreshTimestamp(timestamp);
  const endpoint = stringField(body, "endpoint");
  validatePushEndpoint(endpoint);
  const endpointHash = await sha256Hex(endpoint);
  await verifyPushAuthorization(body, "UNSUBSCRIBE", partner, endpointHash, timestamp);
  await db
    .prepare("DELETE FROM push_subscriptions WHERE endpoint_hash = ? AND partner = ?")
    .bind(endpointHash, partner)
    .run();
  return jsonResponse({ ok: true });
}

async function verifyPushAuthorization(
  body: JsonObject,
  action: "SUBSCRIBE" | "UNSUBSCRIBE",
  partner: string,
  endpointHash: string,
  timestamp: string,
): Promise<void> {
  const signature = decodeSignature(stringField(body, "signature"));
  const message = encodeRelayPushMessage(action, partner, endpointHash, timestamp);
  if (!(await verifyRelaySignature(partner, message, signature))) {
    throw new ApiError("push authorization signature is invalid", 403);
  }
}

function pushSubscriptionField(body: JsonObject, field: string): PushSubscriptionInput {
  const value = body[field];
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new ApiError(`${field} is required`, 400);
  }
  const subscription = value as JsonObject;
  const endpoint = stringField(subscription, "endpoint");
  validatePushEndpoint(endpoint);
  const expiration = subscription.expirationTime;
  if (
    expiration !== null &&
    expiration !== undefined &&
    (typeof expiration !== "number" || !Number.isSafeInteger(expiration) || expiration < 0)
  ) {
    throw new ApiError("push expirationTime is invalid", 400);
  }
  const rawKeys = subscription.keys;
  if (!rawKeys || typeof rawKeys !== "object" || Array.isArray(rawKeys)) {
    throw new ApiError("push subscription keys are required", 400);
  }
  const keys = rawKeys as JsonObject;
  const p256dh = stringField(keys, "p256dh");
  const auth = stringField(keys, "auth");
  if (decodeBase64Url(p256dh).length !== 65 || decodeBase64Url(auth).length !== 16) {
    throw new ApiError("push subscription keys have invalid lengths", 400);
  }
  return { endpoint, expirationTime: (expiration as number | null | undefined) ?? null, keys: { p256dh, auth } };
}

function validatePushEndpoint(endpoint: string): void {
  if (endpoint.length > 2_048) throw new ApiError("push endpoint is too long", 413);
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new ApiError("push endpoint must be a valid URL", 400);
  }
  if (url.protocol !== "https:" || url.username || url.password || url.hash) {
    throw new ApiError("push endpoint must be an HTTPS capability URL", 400);
  }
}

function validateFreshTimestamp(timestamp: string): void {
  if (!TIMESTAMP_PATTERN.test(timestamp)) throw new ApiError("timestamp must be Unix seconds", 400);
  if (Math.abs(unixNow() - Number(timestamp)) > MAX_READ_SKEW_SECS) {
    throw new ApiError(`timestamp is outside the ${MAX_READ_SKEW_SECS}s window`, 401);
  }
}

function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) throw new ApiError("invalid base64url value", 400);
  try {
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "="));
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    throw new ApiError("invalid base64url value", 400);
  }
}

function pushIsConfigured(env: Environment): boolean {
  return Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY && env.VAPID_SUBJECT);
}

export function pushNotificationPayload(requestId: string): string {
  return JSON.stringify({
    type: "breaker-request",
    title: "Breaker",
    body: "A Breaker request is waiting for your decision.",
    tag: `breaker-${requestId}`,
    data: { requestId },
  });
}

async function notifyPartner(env: Environment, partner: string, requestId: string): Promise<void> {
  if (!pushIsConfigured(env)) return;
  webpush.setVapidDetails(env.VAPID_SUBJECT!, env.VAPID_PUBLIC_KEY!, env.VAPID_PRIVATE_KEY!);
  const result = await env.BREAKER_DB
    .prepare(
      `SELECT endpoint_hash, partner, endpoint, p256dh, auth, expiration_time
       FROM push_subscriptions WHERE partner = ? ORDER BY created_at DESC LIMIT ?`,
    )
    .bind(partner, MAX_PUSH_SUBSCRIPTIONS)
    .all<StoredPushSubscription>();
  const payload = pushNotificationPayload(requestId);
  await Promise.all(
    result.results.map(async (stored) => {
      try {
        await webpush.sendNotification(
          {
            endpoint: stored.endpoint,
            expirationTime: stored.expiration_time,
            keys: { p256dh: stored.p256dh, auth: stored.auth },
          },
          payload,
          { TTL: 600, urgency: "high", topic: "breaker-request" },
        );
      } catch (error) {
        const statusCode = error instanceof webpush.WebPushError ? error.statusCode : 0;
        if (statusCode === 404 || statusCode === 410) {
          await env.BREAKER_DB
            .prepare("DELETE FROM push_subscriptions WHERE endpoint_hash = ?")
            .bind(stored.endpoint_hash)
            .run();
          return;
        }
        console.error("push delivery failed", { requestId, statusCode });
      }
    }),
  );
}

function requiredKey(url: URL, field: "partner" | "requester"): string {
  const value = url.searchParams.get(field);
  if (!value) throw new ApiError(`${field} is required`, 400);
  validatePublicKey(value);
  return value;
}

/**
 * Prove the caller holds the private key for the identity whose data they are
 * reading. Credentials travel in headers rather than query parameters so they
 * stay out of request logs — log retention would otherwise stretch the replay
 * window far past MAX_READ_SKEW_SECS.
 *
 * Replay inside the window is structural: ARCHITECTURE.md requires a stateless
 * Worker, so there is no nonce store. That is why the window is kept tight.
 */
async function authorizeRead(
  request: Request,
  scope: RelayReadScope,
  subject: string,
  keys: string[],
): Promise<void> {
  const timestamp = request.headers.get("x-breaker-timestamp");
  if (!timestamp || !TIMESTAMP_PATTERN.test(timestamp)) {
    throw new ApiError("X-Breaker-Timestamp must be a Unix timestamp in seconds", 400);
  }
  if (Math.abs(unixNow() - Number(timestamp)) > MAX_READ_SKEW_SECS) {
    throw new ApiError(
      `X-Breaker-Timestamp is outside the ${MAX_READ_SKEW_SECS}s window; check your system clock`,
      401,
    );
  }
  const encoded = request.headers.get("x-breaker-signature");
  if (!encoded) throw new ApiError("X-Breaker-Signature is required", 400);
  const signature = decodeSignature(encoded);
  const message = encodeRelayReadMessage(scope, subject, timestamp);
  for (const key of keys) {
    if (await verifyRelaySignature(key, message, signature)) return;
  }
  throw new ApiError("read signature is invalid", 403);
}

async function listRequests(
  db: D1Database,
  key: string,
  owner: "partner" | "requester",
): Promise<Response> {
  const column = owner === "partner" ? "partner" : "requester";
  const now = unixNow();
  // Scoped to the authorized caller: an unscoped sweep would be an unauthenticated
  // full-table write reachable from a single GET.
  await db
    .prepare(
      `UPDATE relay_requests SET status = 'expired', updated_at = ?
       WHERE status = 'pending' AND expires_at <= ? AND ${column} = ?`,
    )
    .bind(now, now, key)
    .run();

  const rows = await db
    .prepare(
      `SELECT r.*, g.grant_token
       FROM relay_requests r
       LEFT JOIN relay_grants g ON g.request_id = r.request_id
       WHERE r.${column} = ?
       ORDER BY r.created_at DESC
       LIMIT ?`,
    )
    .bind(key, MAX_INBOX_SIZE)
    .all<RequestRow>();
  return jsonResponse({ requests: rows.results.map(requestView) });
}

async function getRequest(request: Request, db: D1Database, requestId: string): Promise<Response> {
  const row = await findRequest(db, requestId);
  if (!row) throw new ApiError("request not found", 404);
  await authorizeRead(request, "REQUEST", requestId, [row.partner, row.requester]);
  return jsonResponse(requestView(row));
}

async function publishGrant(request: Request, db: D1Database, requestId: string): Promise<Response> {
  const row = await findRequest(db, requestId);
  if (!row) throw new ApiError("request not found", 404);
  const body = await readJson(request);
  const grantToken = stringField(body, "token");
  const verified = await verifyGrantToken(grantToken);
  const grant = verified.payload;
  const now = unixNow();

  if (row.status === "denied") throw new ApiError("request has been denied", 409);
  if (row.status === "granted") {
    if (row.grant_token === grantToken) return jsonResponse(requestView(row));
    throw new ApiError("request already has a different grant", 409);
  }
  if (row.status === "expired" || row.expires_at <= now) {
    await markExpired(db, row.request_id, now);
    throw new ApiError("request has expired", 410);
  }
  validateGrantMatchesRequest(grant, row, now);

  await db.batch([
    db.prepare(
      `INSERT OR IGNORE INTO relay_grants
       (grant_id, request_id, grant_token, requester, issuer, policy_id,
        period_start, grant_index, turns, issued_at, expires_at, created_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE EXISTS (
         SELECT 1 FROM relay_requests
         WHERE request_id = ? AND status = 'pending'
       )`,
    ).bind(
      grant.grant_id,
      grant.request_id,
      grantToken,
      grant.requester,
      grant.issuer,
      grant.policy_id,
      grant.period_start,
      grant.grant_index,
      grant.turns,
      grant.issued_at,
      grant.expires_at,
      now,
      requestId,
    ),
    db.prepare(
      `UPDATE relay_requests SET status = 'granted', updated_at = ?
       WHERE request_id = ? AND status = 'pending'
         AND EXISTS (
           SELECT 1 FROM relay_grants
           WHERE request_id = ? AND grant_token = ?
         )`,
    ).bind(now, requestId, requestId, grantToken),
  ]);

  const updated = await findRequest(db, requestId);
  if (!updated) throw new ApiError("request was not stored", 500);
  if (updated.status === "denied") throw new ApiError("request has been denied", 409);
  if (updated.status === "expired") throw new ApiError("request has expired", 410);
  if (updated.status !== "granted" || updated.grant_token !== grantToken) {
    throw new ApiError("request already has a different grant", 409);
  }
  return jsonResponse(requestView(updated), 201);
}

async function denyRequest(request: Request, db: D1Database, requestId: string): Promise<Response> {
  const row = await findRequest(db, requestId);
  if (!row) throw new ApiError("request not found", 404);
  const body = await readJson(request);
  const partner = stringField(body, "partner");
  const signatureText = stringField(body, "signature");
  const signature = decodeSignature(signatureText);
  if (partner !== row.partner) throw new ApiError("partner does not match request", 403);
  if (!(await verifyRelaySignature(partner, encodeRelayDenyMessage(requestId), signature))) {
    throw new ApiError("deny signature is invalid", 403);
  }
  if (row.status === "granted") throw new ApiError("request already has a grant", 409);
  const now = unixNow();
  if (row.status === "expired" || row.expires_at <= now) {
    await markExpired(db, row.request_id, now);
    throw new ApiError("request has expired", 410);
  }
  await db
    .prepare(
      `UPDATE relay_requests
       SET status = 'denied', denial_partner = ?, denial_signature = ?, updated_at = ?
       WHERE request_id = ? AND status = 'pending'`,
    )
    .bind(partner, signatureText, now, requestId)
    .run();
  const updated = await findRequest(db, requestId);
  if (!updated) throw new ApiError("request was not stored", 500);
  if (
    updated.status !== "denied" ||
    updated.denial_partner !== partner ||
    updated.denial_signature !== signatureText
  ) {
    if (updated.status === "granted") throw new ApiError("request already has a grant", 409);
    if (updated.status === "expired") throw new ApiError("request has expired", 410);
    throw new ApiError("request decision changed", 409);
  }
  return jsonResponse(requestView(updated));
}

function validateGrantMatchesRequest(grant: GrantPayload, request: RequestRow, now: number): void {
  if (grant.request_id !== request.request_id) throw new ApiError("grant request id does not match", 409);
  if (grant.requester !== request.requester) throw new ApiError("grant requester does not match", 409);
  if (grant.issuer !== request.partner) throw new ApiError("grant issuer does not match partner", 403);
  if (grant.policy_id !== request.policy_id) throw new ApiError("grant policy does not match", 409);
  if (grant.period_start !== request.period_start) throw new ApiError("grant period does not match", 409);
  if (grant.grant_index !== request.grant_index) throw new ApiError("grant round does not match", 409);
  if (grant.turns > request.max_turns) throw new ApiError("grant exceeds request maximum", 409);
  if (grant.issued_at > now + 60) throw new ApiError("grant issuance is in the future", 409);
  if (grant.expires_at > grant.issued_at + request.grant_expiry_secs) {
    throw new ApiError("grant expiry exceeds request policy", 409);
  }
  if (grant.expires_at <= now) throw new ApiError("grant has expired", 410);
}

async function findRequest(db: D1Database, requestId: string): Promise<RequestRow | null> {
  return await db
    .prepare(
      `SELECT r.*, g.grant_token
       FROM relay_requests r
       LEFT JOIN relay_grants g ON g.request_id = r.request_id
       WHERE r.request_id = ?`,
    )
    .bind(requestId)
    .first<RequestRow>();
}

async function markExpired(db: D1Database, requestId: string, now: number): Promise<void> {
  await db
    .prepare("UPDATE relay_requests SET status = 'expired', updated_at = ? WHERE request_id = ? AND status = 'pending'")
    .bind(now, requestId)
    .run();
}

function requestView(row: RequestRow): RequestView {
  return {
    id: row.request_id,
    token: row.request_token,
    status: row.status,
    payload: {
      version: row.version,
      request_id: row.request_id,
      requester: row.requester,
      partner: row.partner,
      policy_id: row.policy_id,
      period_start: row.period_start,
      grant_index: row.grant_index,
      max_turns: row.max_turns,
      grant_expiry_secs: row.grant_expiry_secs,
      issued_at: row.issued_at,
      expires_at: row.expires_at,
      reason: row.reason ?? "",
    },
    ...(row.grant_token ? { grantToken: row.grant_token } : {}),
    ...(row.denial_partner && row.denial_signature
      ? { denial: { partner: row.denial_partner, signature: row.denial_signature } }
      : {}),
  };
}

async function readJson(request: Request): Promise<JsonObject> {
  const contentType = request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (contentType !== "application/json") {
    throw new ApiError("Content-Type must be application/json", 415);
  }
  const contentLength = Number(request.headers.get("content-length") ?? 0);
  if (contentLength > MAX_BODY_BYTES) throw new ApiError("request body is too large", 413);
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES) {
    throw new ApiError("request body is too large", 413);
  }
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new ApiError("request body must be valid JSON", 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new ApiError("request body must be a JSON object", 400);
  }
  return body as JsonObject;
}

function stringField(body: JsonObject, field: string): string {
  const value = body[field];
  if (typeof value !== "string" || value.length === 0) throw new ApiError(`${field} is required`, 400);
  return value;
}

function jsonResponse(body: unknown, status = 200): Response {
  return secureResponse(JSON.stringify(body), status, "application/json; charset=utf-8");
}

function jsonError(message: string, status: number): Response {
  return jsonResponse({ error: message }, status);
}

/**
 * Deliberately carries no Access-Control-* header. The hosted Companion is
 * same-origin and every read is signature-authenticated, so permissive CORS
 * would only hand an unrelated page a new attack surface.
 */
function secureResponse(
  body: BodyInit | null,
  status = 200,
  contentType = "application/json; charset=utf-8",
): Response {
  return new Response(body, {
    status,
    headers: {
      "Cache-Control": "no-store",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
      "Content-Type": contentType,
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
    },
  });
}

function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}

class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}
