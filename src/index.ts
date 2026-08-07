import {
  decodeSignature,
  encodeRelayDenyMessage,
  ProtocolError,
  validatePublicKey,
  verifyGrantToken,
  verifyRelaySignature,
  verifyRequestToken,
} from "./protocol";
import type { GrantPayload, RequestPayload } from "./protocol";

interface Environment {
  BREAKER_DB: D1Database;
}

type RequestStatus = "pending" | "denied" | "granted" | "expired";

interface RequestRow extends RequestPayload {
  request_token: string;
  status: RequestStatus;
  created_at: number;
  updated_at: number;
  grant_token: string | null;
}

interface RequestView {
  id: string;
  token: string;
  status: RequestStatus;
  payload: RequestPayload;
  grantToken?: string;
}

interface JsonObject {
  [key: string]: unknown;
}

const MAX_BODY_BYTES = 64 * 1024;
const MAX_INBOX_SIZE = 50;

export default {
  async fetch(request: Request, env: Environment): Promise<Response> {
    if (request.method === "OPTIONS") return corsResponse(null, 204);
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) return jsonError("not found", 404);

    try {
      return await routeApi(request, env.BREAKER_DB, url);
    } catch (error) {
      if (error instanceof ApiError) return jsonError(error.message, error.status);
      if (error instanceof ProtocolError) return jsonError(error.message, 400);
      console.error(error);
      return jsonError("internal server error", 500);
    }
  },
};

async function routeApi(request: Request, db: D1Database, url: URL): Promise<Response> {
  const segments = url.pathname.split("/").filter(Boolean);
  if (segments.length === 2 && segments[1] === "health" && request.method === "GET") {
    return jsonResponse({ service: "breaker-relay", protocol: 1 });
  }

  if (segments.length === 2 && segments[1] === "requests" && request.method === "POST") {
    return await createRequest(request, db);
  }
  if (segments.length === 2 && segments[1] === "inbox" && request.method === "GET") {
    return await listRequests(db, url.searchParams.get("partner"), "partner");
  }
  if (segments.length === 2 && segments[1] === "sync" && request.method === "GET") {
    return await listRequests(db, url.searchParams.get("requester"), "requester");
  }
  if (segments.length === 3 && segments[1] === "requests" && request.method === "GET") {
    return await getRequest(db, segments[2]);
  }
  if (segments.length === 4 && segments[1] === "requests" && request.method === "POST") {
    if (segments[3] === "grant") return await publishGrant(request, db, segments[2]);
    if (segments[3] === "deny") return await denyRequest(request, db, segments[2]);
  }
  throw new ApiError("not found", 404);
}

async function createRequest(request: Request, db: D1Database): Promise<Response> {
  const body = await readJson(request);
  const token = stringField(body, "token");
  if (token.length > 32_768) throw new ApiError("request token is too long", 413);
  const verified = await verifyRequestToken(token);
  const now = unixNow();
  if (verified.payload.expires_at <= now) throw new ApiError("request has expired", 410);

  await db
    .prepare(
      `INSERT OR IGNORE INTO relay_requests
       (request_id, version, request_token, requester, partner, policy_id, period_start,
        grant_index, max_turns, grant_expiry_secs, issued_at, expires_at,
        status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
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
      now,
      now,
    )
    .run();

  const row = await findRequest(db, verified.payload.request_id);
  if (!row) throw new ApiError("request was not stored", 500);
  return jsonResponse(requestView(row), row.status === "pending" ? 201 : 200);
}

async function listRequests(
  db: D1Database,
  key: string | null,
  owner: "partner" | "requester",
): Promise<Response> {
  if (!key) throw new ApiError(`${owner} is required`, 400);
  validatePublicKey(key);
  const now = unixNow();
  await db
    .prepare("UPDATE relay_requests SET status = 'expired', updated_at = ? WHERE status = 'pending' AND expires_at <= ?")
    .bind(now, now)
    .run();

  const column = owner === "partner" ? "partner" : "requester";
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

async function getRequest(db: D1Database, requestId: string): Promise<Response> {
  const row = await findRequest(db, requestId);
  if (!row) throw new ApiError("request not found", 404);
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

  await db
    .prepare(
      `INSERT INTO relay_grants
       (grant_id, request_id, grant_token, requester, issuer, policy_id,
        period_start, grant_index, turns, issued_at, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(request_id) DO NOTHING`,
    )
    .bind(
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
    )
    .run();
  await db
    .prepare("UPDATE relay_requests SET status = 'granted', updated_at = ? WHERE request_id = ? AND status = 'pending'")
    .bind(now, requestId)
    .run();

  const updated = await findRequest(db, requestId);
  if (!updated) throw new ApiError("request was not stored", 500);
  return jsonResponse(requestView(updated), 201);
}

async function denyRequest(request: Request, db: D1Database, requestId: string): Promise<Response> {
  const row = await findRequest(db, requestId);
  if (!row) throw new ApiError("request not found", 404);
  const body = await readJson(request);
  const partner = stringField(body, "partner");
  const signature = decodeSignature(stringField(body, "signature"));
  if (partner !== row.partner) throw new ApiError("partner does not match request", 403);
  if (!(await verifyRelaySignature(partner, encodeRelayDenyMessage(requestId), signature))) {
    throw new ApiError("deny signature is invalid", 403);
  }
  if (row.status === "granted") throw new ApiError("request already has a grant", 409);
  const now = unixNow();
  await db
    .prepare("UPDATE relay_requests SET status = 'denied', updated_at = ? WHERE request_id = ? AND status = 'pending'")
    .bind(now, requestId)
    .run();
  const updated = await findRequest(db, requestId);
  if (!updated) throw new ApiError("request was not stored", 500);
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
    },
    ...(row.grant_token ? { grantToken: row.grant_token } : {}),
  };
}

async function readJson(request: Request): Promise<JsonObject> {
  const contentLength = Number(request.headers.get("content-length") ?? 0);
  if (contentLength > MAX_BODY_BYTES) throw new ApiError("request body is too large", 413);
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) throw new ApiError("request body is too large", 413);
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
  return corsResponse(JSON.stringify(body), status, "application/json; charset=utf-8");
}

function jsonError(message: string, status: number): Response {
  return jsonResponse({ error: message }, status);
}

function corsResponse(body: BodyInit | null, status = 200, contentType = "application/json; charset=utf-8"): Response {
  return new Response(body, {
    status,
    headers: {
      "Access-Control-Allow-Headers": "content-type",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      "Access-Control-Allow-Origin": "*",
      "Cache-Control": "no-store",
      "Content-Type": contentType,
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}

class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}
