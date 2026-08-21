import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import worker, { pushNotificationPayload } from "./index.ts";

const environment = { BREAKER_DB: {} as D1Database };
const context = {
  waitUntil() {},
  passThroughOnException() {},
} as unknown as ExecutionContext;

test("companion config and preflight expose no CORS permission", async () => {
  const config = await worker.fetch(new Request("https://breaker.example/api/companion/config"), environment, context);
  assert.equal(config.status, 200);
  assert.equal(config.headers.has("Access-Control-Allow-Origin"), false);
  assert.equal(config.headers.get("X-Frame-Options"), "DENY");
  assert.deepEqual(await config.json(), { companionApi: 2, vapidPublicKey: null, pushConfigured: false });

  const preflight = await worker.fetch(
    new Request("https://breaker.example/api/inbox", { method: "OPTIONS" }),
    environment,
    context,
  );
  assert.equal(preflight.status, 405);
  assert.equal(preflight.headers.has("Access-Control-Allow-Origin"), false);
});

test("pairing writes reject safelisted content types and the retired QR endpoint is gone", async () => {
  const wrongType = await worker.fetch(
    new Request("https://breaker.example/api/pairing/invitations/resolve", {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: JSON.stringify({ code: "4J7KN2PD8XQH" }),
    }),
    environment,
    context,
  );
  assert.equal(wrongType.status, 415);

  const retired = await worker.fetch(
    new Request("https://breaker.example/api/companion/pairing-qr", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
    environment,
    context,
  );
  assert.equal(retired.status, 404);
  assert.equal(retired.headers.has("Access-Control-Allow-Origin"), false);
});

test("pairing is desktop-issued, phone-accepted, and persisted as a one-time relay handshake", () => {
  const workerSource = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
  const companion = readFileSync(new URL("../companion-src/app.ts", import.meta.url), "utf8");
  const migration = readFileSync(new URL("../migrations/0007_pairing_invitations.sql", import.meta.url), "utf8");
  assert.match(workerSource, /verifyPairingInvitation\(token\)/);
  assert.match(workerSource, /pairingCodeHash\(code\)/);
  assert.match(workerSource, /invitation\.relay_origin !== new URL\(request\.url\)\.origin/);
  assert.match(workerSource, /verifyPairingAcceptance\(token\)/);
  assert.match(workerSource, /acceptance_token IS NULL/);
  assert.match(workerSource, /authorizeRead\(request, "PAIRING", pairingId, \[row\.requester\]\)/);
  assert.match(migration, /acceptance_token TEXT/);
  assert.match(migration, /CHECK \(\s*\(acceptance_token IS NULL AND partner IS NULL/);
  assert.match(companion, /location\.hash\.match\(\/\^#pair/);
  assert.match(companion, /createPairingAcceptance/);
  assert.match(companion, /savePendingPairing/);
  assert.doesNotMatch(companion, /getUserMedia|pairing-qr|createPairingToken/);
});

test("push payload is generic and excludes request content", () => {
  const payload = pushNotificationPayload("req_public_pointer");
  assert.deepEqual(JSON.parse(payload), {
    type: "breaker-request",
    title: "Breaker",
    body: "A Breaker request is waiting for your decision.",
    tag: "breaker-req_public_pointer",
    data: { requestId: "req_public_pointer" },
  });
  for (const forbidden of ["reason", "policy", "brpk_", "turns", "quota", "displayName"]) {
    assert.equal(payload.includes(forbidden), false);
  }
});

test("manifest is installable and static assets carry a restrictive policy", () => {
  const manifest = JSON.parse(
    readFileSync(new URL("../companion-static/manifest.webmanifest", import.meta.url), "utf8"),
  ) as { display?: string; start_url?: string; icons?: Array<{ purpose?: string }> };
  assert.equal(manifest.display, "standalone");
  assert.equal(manifest.start_url, "/#inbox");
  assert.equal(manifest.icons?.some((icon) => icon.purpose === "maskable"), true);
  const headers = readFileSync(new URL("../companion-static/_headers", import.meta.url), "utf8");
  assert.match(headers, /frame-ancestors 'none'/);
  assert.match(headers, /connect-src 'self'/);
});

test("offline shell uses the canonical route and never caches API traffic", () => {
  const serviceWorker = readFileSync(new URL("../companion-src/sw.ts", import.meta.url), "utf8");
  const buildScript = readFileSync(new URL("../scripts/build-companion.mjs", import.meta.url), "utf8");
  assert.match(serviceWorker, /const SHELL = \["\/",/);
  assert.match(serviceWorker, /const CACHE_NAME = __BREAKER_CACHE_NAME__/);
  assert.match(buildScript, /createHash\("sha256"\)/);
  assert.doesNotMatch(serviceWorker, /\/index\.html/);
  assert.match(serviceWorker, /url\.pathname\.startsWith\("\/api\/"\)/);
  assert.match(serviceWorker, /status: 503/);
  assert.match(serviceWorker, /"Cache-Control": "no-store"/);
  assert.match(serviceWorker, /caches\.match\("\/"\)/);
  assert.match(serviceWorker, /有一筆 Breaker 請求正在等你決定/);
  assert.match(serviceWorker, /A Breaker request is waiting for your decision/);
  assert.doesNotMatch(serviceWorker, /trusted contact|已信任的聯絡人/);
});

test("persistent Companion chrome is localized and state icons are real UI, not glyphs", () => {
  const app = readFileSync(new URL("../companion-src/app.ts", import.meta.url), "utf8");
  const html = readFileSync(new URL("../companion-static/index.html", import.meta.url), "utf8");
  assert.match(app, /skipToContent: "跳到主要內容"/);
  assert.match(app, /primaryNavigation: "主要導覽"/);
  assert.match(html, /lang="zh-Hant"/);
  assert.doesNotMatch(app, /text: "[✓↻]"/);
});

test("grant and denial decisions use atomic, mutually exclusive relay writes", () => {
  const workerSource = readFileSync(new URL("./index.ts", import.meta.url), "utf8");
  const migration = readFileSync(new URL("../migrations/0006_decision_invariants.sql", import.meta.url), "utf8");
  assert.match(workerSource, /await db\.batch\(\[/);
  assert.match(workerSource, /WHERE request_id = \? AND status = 'pending'/);
  assert.match(workerSource, /updated\.grant_token !== grantToken/);
  assert.match(workerSource, /updated\.denial_signature !== signatureText/);
  assert.match(workerSource, /row\.status === "expired" \|\| row\.expires_at <= now/);
  assert.match(workerSource, /row\.request_token !== token/);
  assert.match(migration, /DELETE FROM relay_grants/);
  assert.match(migration, /status <> 'denied'/);
});

test("generated production config resolves paths from its ignored directory", () => {
  const generator = readFileSync(new URL("../scripts/write-deploy-config.mjs", import.meta.url), "utf8");
  assert.match(generator, /'"main": "\.\.\/src\/index\.ts"'/);
  assert.match(generator, /'"directory": "\.\.\/dist"'/);
  assert.match(generator, /'"migrations_dir": "\.\.\/migrations"'/);
  assert.match(generator, /pathOccurrences !== 1/);
});
