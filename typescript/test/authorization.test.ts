// The TypeScript reference serializer against the shared golden vectors in tests/vectors/authorization.
// Run: node --test typescript/test/authorization.test.ts (Node.js 24 or later; no dependencies).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import * as A from "../src/authorization.ts";

const VEC = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "tests", "vectors", "authorization");

interface Row {
  [key: string]: string;
}
interface Doc {
  [key: string]: unknown;
  vectors: Row[];
}

function load(name: string): Doc {
  return JSON.parse(readFileSync(join(VEC, name), "ascii")) as Doc;
}

const VALID = load("valid.json");
const BAD_MESSAGES = load("invalid-messages.json").vectors;
const BAD_TEXTS = load("invalid-texts.json").vectors;
const COMMITMENTS = load("commitments.json");
const TR1 = A.fromHex(String(VALID["signerKeyIdentity"]));
const field = (r: Row, k: string): string => {
  const v = r[k];
  assert.equal(typeof v, "string", k);
  return v as string;
};

function codeOf(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    if (e instanceof A.AuthorizationError) return e.code;
    throw e;
  }
  return undefined;
}

test("profile constants match the vector files", () => {
  assert.equal(A.toHex(A.DOMAIN_TAG), VALID["domainTag"]);
  assert.deepEqual({ ...A.CONTEXTS }, VALID["contexts"]);
  assert.equal(COMMITMENTS["policyTag"], A.POLICY_TAG);
  assert.equal(COMMITMENTS["messageTag"], A.MESSAGE_TAG);
});

test("valid vectors: encode, decode, text form, commitments and signing inputs", () => {
  const pairs = new Set<string>();
  for (const v of VALID.vectors) {
    const id = field(v, "id");
    const msg = A.fromHex(field(v, "message"));
    const m = A.fromText(field(v, "text"));
    assert.equal(A.toHex(A.encode(m)), field(v, "message"), id);
    assert.equal(A.toHex(A.encode(m)), A.toHex(A.encode(m)), `${id}: determinism`);
    const d = A.decode(msg);
    assert.equal(A.toText(d), field(v, "text"), id);
    assert.equal(A.toHex(A.encode(d)), field(v, "message"), id);
    assert.equal(A.toHex(A.authorizationId(msg)), field(v, "authorizationId"), id);
    assert.equal(new TextDecoder().decode(A.context(d.messageClass)), field(v, "context"), id);
    assert.equal(A.toHex(A.messagePrime(msg)), field(v, "messagePrime"), id);
    assert.equal(A.toHex(A.mu(TR1, msg)), field(v, "mu"), id);
    pairs.add(`${d.messageClass}/${d.operation}`);
  }
  assert.equal(pairs.size, 6);
});

test("invalid messages are refused with their codes", () => {
  assert.ok(BAD_MESSAGES.length >= 40);
  for (const v of BAD_MESSAGES) {
    assert.equal(codeOf(() => A.decode(A.fromHex(field(v, "message")))), field(v, "error"), field(v, "id"));
  }
});

test("invalid texts are refused with their codes", () => {
  assert.ok(BAD_TEXTS.length >= 40);
  for (const v of BAD_TEXTS) {
    assert.equal(codeOf(() => A.fromText(A.fromHex(field(v, "textHex")))), field(v, "error"), field(v, "id"));
  }
});

test("policy commitments and key identities", () => {
  for (const p of COMMITMENTS["policy"] as Row[]) {
    assert.equal(A.toHex(A.policyCommitment(A.fromHex(field(p, "descriptorHex")))), field(p, "commitment"));
  }
  for (const k of COMMITMENTS["keys"] as Row[]) {
    assert.equal(A.toHex(A.keyIdentity(A.fromHex(field(k, "publicKey")))), field(k, "keyIdentity"));
  }
  assert.equal(codeOf(() => A.keyIdentity(new Uint8Array(1951))), "KEY_LENGTH");
  assert.equal(codeOf(() => A.mu(new Uint8Array(63), A.fromHex(field(VALID.vectors[0] as Row, "message")))), "KEY_IDENTITY");
});

test("the layout partitions every message", () => {
  for (const op of Object.keys(A.BODY_LAYOUT)) {
    let pos = 0;
    for (const [, offset, width] of A.layout(op)) {
      assert.equal(offset, pos);
      assert.ok(width > 0);
      pos += width;
    }
    assert.equal(pos, A.LENGTH);
  }
  assert.equal(codeOf(() => A.layout("ROTATE")), "OPERATION");
  assert.equal(codeOf(() => A.layout("constructor")), "OPERATION");
});

function textMembers(text: string): Map<string, string> {
  return new Map(Object.entries(JSON.parse(text) as Record<string, string>));
}

test("every field is bound to its own bytes and its own text member", () => {
  let accepted = 0;
  for (const v of VALID.vectors) {
    const msg = A.fromHex(field(v, "message"));
    const before = textMembers(field(v, "text"));
    for (const [name, offset, width] of A.layout(A.decode(msg).operation)) {
      if (["domainTag", "schemaVersion", "authorizationVersion", "padding"].includes(name)) continue;
      const mutated = Uint8Array.from(msg);
      mutated[offset + width - 1] = (mutated[offset + width - 1] ?? 0) ^ 0x01;
      let m: A.Message;
      try {
        m = A.decode(mutated);
      } catch {
        continue;
      }
      accepted++;
      assert.equal(A.toHex(A.encode(m)), A.toHex(mutated));
      const after = textMembers(A.toText(m));
      const changed = [...after.keys()].filter((k) => after.get(k) !== before.get(k)).sort();
      const expected = name === "messageClass" && changed.length === 2 ? ["messageClass", "operation"] : [name];
      assert.deepEqual(changed, expected, `${field(v, "id")} ${name}`);
    }
  }
  assert.ok(accepted > 300, `only ${accepted} mutations were accepted`);
});

test("every accepted byte string is the unique encoding of its tuple", () => {
  let state = 0x20261206n;
  const next = (): bigint => {
    state ^= (state << 13n) & 0xffffffffffffffffn;
    state ^= state >> 7n;
    state ^= (state << 17n) & 0xffffffffffffffffn;
    return state;
  };
  let accepted = 0;
  for (const v of VALID.vectors) {
    const msg = A.fromHex(field(v, "message"));
    for (let n = 0; n < 40; n++) {
      const i = Number(next() % BigInt(A.LENGTH));
      const bit = Number(next() % 8n);
      const mutated = Uint8Array.from(msg);
      mutated[i] = (mutated[i] ?? 0) ^ (1 << bit);
      let m: A.Message;
      try {
        m = A.decode(mutated);
      } catch {
        continue;
      }
      accepted++;
      assert.equal(A.toHex(A.encode(m)), A.toHex(mutated));
      assert.equal(A.toText(A.fromText(A.toText(m))), A.toText(m));
    }
  }
  assert.ok(accepted > 100, `only ${accepted} mutations were accepted`);
});

test("classes differ in one byte and one context", () => {
  const byId = (id: string): Uint8Array => A.fromHex(field(VALID.vectors.find((v) => v["id"] === id) as Row, "message"));
  for (const [x, y] of [
    ["M-MIGRATE-NATIVE", "R-RECOVER-NATIVE"],
    ["A-CANCEL", "M-CANCEL"],
    ["M-CANCEL", "R-CANCEL"],
  ] as const) {
    const a = byId(x);
    const b = byId(y);
    const diff = [...a.keys()].filter((i) => a[i] !== b[i]);
    assert.deepEqual(diff, [36]);
    assert.notEqual(A.toHex(A.messagePrime(a)), A.toHex(A.messagePrime(b)));
  }
});

test("the typed encoder refuses what it would have to alter", () => {
  const m = A.decode(A.fromHex(field(VALID.vectors[0] as Row, "message")));
  const cases: Array<[Partial<Record<keyof A.Message, unknown>>, string]> = [
    [{ chainId: 31337 }, "CHAIN_ID"],
    [{ chainId: 1n << 256n }, "CHAIN_ID"],
    [{ chainId: -1n }, "CHAIN_ID"],
    [{ nonce: "0" }, "NONCE"],
    [{ vault: new Uint8Array(21) }, "VAULT"],
    [{ policyCommitment: "0x11" }, "POLICY_COMMITMENT"],
    [{ amount: undefined }, "MEMBERS"],
    [{ amount: null }, "MEMBERS"],
    [{ destinationVault: new Uint8Array(20).fill(0x44) }, "MEMBERS"],
    [{ messageClass: "Authorization" }, "MESSAGE_CLASS"],
    [{ messageClass: "constructor" }, "MESSAGE_CLASS"],
    [{ operation: "MIGRATE" }, "OPERATION"],
    [{ schemaVersion: 2n }, "SCHEMA_VERSION"],
    [{ authorizationVersion: 0n }, "AUTHORIZATION_VERSION"],
    [{ assetKind: "ERC20" }, "ASSET_KIND"],
    [{ assetKind: "toString" }, "ASSET_KIND"],
    [{ expiresAt: 0n }, "EXPIRES_AT"],
  ];
  for (const [change, code] of cases) {
    const changed = { ...m, ...change } as A.Message;
    assert.equal(codeOf(() => A.encode(changed)), code, JSON.stringify(Object.keys(change)));
    assert.equal(codeOf(() => A.toText(changed)), code);
  }
  assert.equal(codeOf(() => A.context("ADMIN")), "MESSAGE_CLASS");
});
