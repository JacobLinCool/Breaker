import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  decodeSignature,
  encodeRelayDenyMessage,
  encodeRelayReadMessage,
  ProtocolError,
  verifyGrantToken,
  verifyRelaySignature,
  verifyRequestToken,
} from "./protocol.ts";
import type { RelayReadScope } from "./protocol.ts";

interface Vectors {
  requesterPublicKey: string;
  partnerPublicKey: string;
  tokens: Array<{ name: string; kind: string; token: string; payloadHex: string }>;
  relayMessages: Array<{ name: string; message: string; signature: string; signer: string }>;
}

const vectors: Vectors = JSON.parse(
  readFileSync(new URL("../tests/vectors/protocol.json", import.meta.url), "utf8"),
);

function vector(name: string): { token: string; payloadHex: string } {
  const found = vectors.tokens.find((entry) => entry.name === name);
  if (!found) throw new Error(`vector ${name} is missing`);
  return found;
}

const textEncoder = new TextEncoder();

// Minimal CBOR writer, test-only: the relay decodes but never encodes requests,
// so malformed payloads have to be built here.
function cborArray(values: Array<number | string | Uint8Array>): Uint8Array {
  const parts = [head(4, values.length)];
  for (const value of values) {
    if (typeof value === "number") parts.push(head(0, value));
    else if (typeof value === "string") {
      const bytes = textEncoder.encode(value);
      parts.push(head(3, bytes.length), bytes);
    } else parts.push(value);
  }
  return concat(parts);
}

function head(major: number, value: number): Uint8Array {
  const tag = major << 5;
  if (value < 24) return Uint8Array.of(tag | value);
  if (value < 256) return Uint8Array.of(tag | 24, value);
  if (value < 65_536) return Uint8Array.of(tag | 25, value >>> 8, value & 0xff);
  return Uint8Array.of(
    tag | 26,
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  );
}

function concat(parts: Uint8Array[]): Uint8Array {
  const output = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function toToken(payload: Uint8Array): string {
  const bytes = concat([payload, new Uint8Array(64)]);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `BRREQ1-${btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "")}`;
}

/** Positions 0..10, shared by both request versions. */
function requestFields(version: number): Array<number | string> {
  return [
    version,
    "req_vector0000000001",
    vectors.requesterPublicKey,
    vectors.partnerPublicKey,
    "brpol_vector0000000001",
    1_700_000_000,
    1,
    10,
    600,
    1_700_000_042,
    1_700_000_642,
  ];
}

/**
 * Asserts the *specific* failure. Matching only on ProtocolError would be
 * vacuous: these tokens carry a zero signature, so they would throw
 * "request signature is invalid" even if decoding wrongly accepted them.
 */
async function rejects(token: string, expected: RegExp, hint: string): Promise<void> {
  await assert.rejects(
    () => verifyRequestToken(token),
    (error: unknown) => {
      if (!(error instanceof ProtocolError)) {
        throw new Error(`${hint}: expected a ProtocolError, got ${String(error)}`);
      }
      assert.match(error.message, expected, hint);
      return true;
    },
    hint,
  );
}

test("every committed request vector decodes and verifies", async () => {
  for (const entry of vectors.tokens.filter((item) => item.kind === "request")) {
    const verified = await verifyRequestToken(entry.token);
    assert.equal(verified.payload.request_id, "req_vector0000000001", entry.name);
    assert.equal(verified.payload.requester, vectors.requesterPublicKey, entry.name);
    assert.equal(verified.payload.max_turns, 10, entry.name);
    assert.equal(
      Buffer.from(verified.payloadBytes).toString("hex"),
      entry.payloadHex,
      `${entry.name} payload bytes must match the Rust encoder`,
    );
  }
});

test("version 1 vectors carry no reason and version 2 round-trips one", async () => {
  const legacy = await verifyRequestToken(vector("request-v1-no-reason").token);
  assert.equal(legacy.payload.version, 1);
  assert.equal(legacy.payload.reason, "");

  const empty = await verifyRequestToken(vector("request-v2-empty-reason").token);
  assert.equal(empty.payload.version, 2);
  assert.equal(empty.payload.reason, "");

  const full = await verifyRequestToken(vector("request-v2-with-reason").token);
  assert.equal(full.payload.version, 2);
  assert.equal(full.payload.reason, "重構 CBOR 層\n\tstill unsure about the arity");
});

test("the grant vector decodes and verifies", async () => {
  const entry = vector("grant-v1");
  const verified = await verifyGrantToken(entry.token);
  assert.equal(verified.payload.version, 1);
  assert.equal(verified.payload.turns, 5);
  assert.equal(verified.payload.issuer, vectors.partnerPublicKey);
  assert.equal(Buffer.from(verified.payloadBytes).toString("hex"), entry.payloadHex);
});

test("a tampered request token fails signature verification", async () => {
  const token = vector("request-v2-with-reason").token;
  const flipped = `${token.slice(0, -3)}${token.at(-3) === "A" ? "B" : "A"}${token.slice(-2)}`;
  await assert.rejects(() => verifyRequestToken(flipped));
});

test("version must match arity in both directions", async () => {
  await rejects(
    toToken(cborArray([...requestFields(1), "a reason"])),
    /version 1 does not match its 12-element payload/,
    "12 elements declaring version 1",
  );
  await rejects(
    toToken(cborArray(requestFields(2))),
    /version 2 does not match its 11-element payload/,
    "11 elements declaring version 2",
  );
  await rejects(
    toToken(cborArray([...requestFields(3), ""])),
    /version 3 does not match/,
    "unknown version",
  );
  await rejects(
    toToken(cborArray([...requestFields(2), "", 0])),
    /must contain 11 or 12 CBOR elements/,
    "13 elements",
  );
});

test("payload element types are pinned", async () => {
  // An integer in the reason slot used to decode as "" because the reader
  // returned {number, text} for both major types.
  await rejects(
    toToken(cborArray([...requestFields(2), 7])),
    /element 11 must be a text string/,
    "integer in the reason slot",
  );
  const swapped = requestFields(2);
  swapped[5] = "not-a-number";
  await rejects(
    toToken(cborArray([...swapped, ""])),
    /element 5 must be an unsigned integer/,
    "text in the period_start slot",
  );
});

test("reasons that could misrepresent themselves to a human are rejected", async () => {
  await rejects(
    toToken(cborArray([...requestFields(2), "x".repeat(4097)])),
    /reason must not exceed 4096 bytes/,
    "reason over the byte cap",
  );
  for (const [name, code] of [
    ["carriage return", 0x0d],
    ["null", 0x00],
    ["right-to-left override", 0x202e],
    ["left-to-right isolate", 0x2066],
  ] as const) {
    await rejects(
      toToken(cborArray([...requestFields(2), `before${String.fromCharCode(code)}after`])),
      /disallowed control or bidi characters/,
      `reason containing a ${name}`,
    );
  }
  // Tab and newline stay legal: they are ordinary formatting in a written reason.
  // Reaching the signature check proves decoding and validation both accepted it.
  const allowed = toToken(cborArray([...requestFields(2), "line one\n\tline two"]));
  await assert.rejects(() => verifyRequestToken(allowed), /signature is invalid/);
});

test("indefinite-length and reserved CBOR headers are rejected", async () => {
  const definite = cborArray([...requestFields(2), ""]);
  for (const header of [0x9f, 0x9c]) {
    const mutated = definite.slice();
    mutated[0] = header;
    await rejects(
      toToken(mutated),
      /invalid CBOR length/,
      `CBOR array header 0x${header.toString(16)}`,
    );
  }
});

test("relay message literals agree with the Rust implementation", async () => {
  const expectedSigners: Record<string, string> = {
    deny: vectors.partnerPublicKey,
    inbox: vectors.partnerPublicKey,
    sync: vectors.requesterPublicKey,
    request: vectors.partnerPublicKey,
  };
  for (const entry of vectors.relayMessages) {
    assert.equal(
      entry.signer,
      expectedSigners[entry.name],
      `${entry.name} must use the identity authorized for that relay scope`,
    );
    const message =
      entry.name === "deny"
        ? encodeRelayDenyMessage("req_vector0000000001")
        : encodeRelayReadMessage(
            entry.name.toUpperCase() as RelayReadScope,
            entry.message.split(":")[1],
            entry.message.split(":")[2],
          );
    assert.equal(
      Buffer.from(message).toString("utf8"),
      entry.message,
      `${entry.name} message bytes must match Rust`,
    );
    assert.ok(
      await verifyRelaySignature(entry.signer, message, decodeSignature(entry.signature)),
      `${entry.name} signature must verify`,
    );
    const wrongSigner =
      entry.signer === vectors.requesterPublicKey
        ? vectors.partnerPublicKey
        : vectors.requesterPublicKey;
    assert.equal(
      await verifyRelaySignature(wrongSigner, message, decodeSignature(entry.signature)),
      false,
      `${entry.name} signature must not verify as the other identity`,
    );
  }
});

test("a relay signature does not carry across scopes", async () => {
  const inbox = vectors.relayMessages.find((entry) => entry.name === "inbox");
  if (!inbox) throw new Error("the inbox relay vector is missing");
  const [, subject, timestamp] = inbox.message.split(":");
  assert.equal(
    await verifyRelaySignature(
      inbox.signer,
      encodeRelayReadMessage("SYNC", subject, timestamp),
      decodeSignature(inbox.signature),
    ),
    false,
    "an INBOX signature must not authorize a SYNC read",
  );
});
