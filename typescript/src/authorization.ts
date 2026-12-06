// Authorization message format 1, lab research profile: the TypeScript reference serializer.
//
// The normative text is research/AUTHORIZATION-MESSAGE-1.md. This module encodes and strictly decodes the
// 371-byte binary message, reads and writes its canonical text form, and computes the SHA-512 commitments
// and the ML-DSA signing inputs (M' and mu). It signs nothing, verifies no signature and makes no
// authorization decision: format correctness is not authorization assurance.
//
// Every refusal throws an AuthorizationError whose `code` is shared with the Python
// (walletwall_quantum.authorization) and Rust (crates/lab-authorization) serializers; the three apply the
// checks in the same order and are tested against tests/vectors/authorization/. The source uses only
// erasable TypeScript syntax and Node.js built-ins, so Node.js 24 runs it without a build step.

import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";

export const LENGTH = 371;
export const BODY_OFFSET = 170;
export const TEXT_MAX_LENGTH = 2048;
export const PROFILE = "walletwall.quantum-lab/authz/1";
export const SCHEMA_VERSION = 1n;
export const AUTHORIZATION_VERSION = 1n;
export const POLICY_TAG = "walletwall.quantum-lab/authz/1/policy";
export const MESSAGE_TAG = "walletwall.quantum-lab/authz/1/message";
export const CONTEXTS: Readonly<Record<string, string>> = {
  AUTHORIZATION: "walletwall.quantum-lab/authz/1/authorization",
  MIGRATION: "walletwall.quantum-lab/authz/1/migration",
  RECOVERY: "walletwall.quantum-lab/authz/1/recovery",
};
// keccak256 of the empty byte string: the code hash of an account without code (EIP-1052).
export const EMPTY_CODE_HASH_HEX = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
export const ML_DSA_65_PUBLIC_KEY_LENGTH = 1952;
export const U64_MAX = (1n << 64n) - 1n;
export const NONCE_MAX = U64_MAX - 1n;

export const CLASS_CODES: Readonly<Record<string, number>> = { AUTHORIZATION: 1, MIGRATION: 2, RECOVERY: 3 };
export const OPERATION_CODES: Readonly<Record<string, Readonly<Record<string, number>>>> = {
  AUTHORIZATION: { TRANSFER: 1, CANCEL: 2 },
  MIGRATION: { MIGRATE: 1, CANCEL: 2 },
  RECOVERY: { RECOVER: 1, CANCEL: 2 },
};
export const ASSET_KIND_CODES: Readonly<Record<string, number>> = { NATIVE: 1, TOKEN: 2 };

const ascii = (s: string): Uint8Array => new TextEncoder().encode(s);

export const DOMAIN_TAG: Uint8Array = (() => {
  const out = new Uint8Array(32);
  out.set(ascii(PROFILE));
  return out;
})();

/** The field tuple of one message; member names are those of the text form. Absent body fields are undefined. */
export interface Message {
  schemaVersion: bigint;
  authorizationVersion: bigint;
  messageClass: string;
  operation: string;
  chainId: bigint;
  vault: Uint8Array;
  policyCommitment: Uint8Array;
  nonce: bigint;
  expiresAt: bigint;
  assetKind?: string;
  assetAddress?: Uint8Array;
  recipient?: Uint8Array;
  amount?: bigint;
  destinationVault?: Uint8Array;
  destinationCodeHash?: Uint8Array;
  destinationKeyId?: Uint8Array;
  destinationPolicyCommitment?: Uint8Array;
}

type Field = keyof Message;

/** A refusal, with a stable `code` shared by the three reference serializers. */
export class AuthorizationError extends Error {
  readonly code: string;
  constructor(code: string, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
    this.name = "AuthorizationError";
  }
}

const HEADER_LAYOUT: ReadonlyArray<readonly [Field, number, number]> = [
  ["schemaVersion", 32, 2],
  ["authorizationVersion", 34, 2],
  ["messageClass", 36, 1],
  ["operation", 37, 1],
  ["chainId", 38, 32],
  ["vault", 70, 20],
  ["policyCommitment", 90, 64],
  ["nonce", 154, 8],
  ["expiresAt", 162, 8],
];
const DESTINATION_LAYOUT: ReadonlyArray<readonly [Field, number, number]> = [
  ["assetKind", 170, 1],
  ["assetAddress", 171, 20],
  ["destinationVault", 191, 20],
  ["destinationCodeHash", 211, 32],
  ["destinationKeyId", 243, 64],
  ["destinationPolicyCommitment", 307, 64],
];
export const BODY_LAYOUT: Readonly<Record<string, ReadonlyArray<readonly [Field, number, number]>>> = {
  TRANSFER: [
    ["assetKind", 170, 1],
    ["assetAddress", 171, 20],
    ["recipient", 191, 20],
    ["amount", 211, 32],
  ],
  CANCEL: [],
  MIGRATE: DESTINATION_LAYOUT,
  RECOVER: DESTINATION_LAYOUT,
};

const UINT_BITS: Partial<Record<Field, bigint>> = {
  schemaVersion: 16n,
  authorizationVersion: 16n,
  chainId: 256n,
  nonce: 64n,
  expiresAt: 64n,
  amount: 256n,
};
const BYTES_WIDTH: Partial<Record<Field, number>> = {
  vault: 20,
  policyCommitment: 64,
  assetAddress: 20,
  recipient: 20,
  destinationVault: 20,
  destinationCodeHash: 32,
  destinationKeyId: 64,
  destinationPolicyCommitment: 64,
};
const COMMON_FIELDS: readonly Field[] = ["schemaVersion", "authorizationVersion", "chainId", "vault", "policyCommitment", "nonce", "expiresAt"];
const OPTIONAL_FIELDS: readonly Field[] = [
  "assetKind",
  "assetAddress",
  "recipient",
  "amount",
  "destinationVault",
  "destinationCodeHash",
  "destinationKeyId",
  "destinationPolicyCommitment",
];
const bodyFields = (op: string): Field[] => (BODY_LAYOUT[op] ?? []).map(([name]) => name);
const own = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

/** The error code of a field: its name in upper snake case. */
export function codeOf(field: string): string {
  return field.replace(/[A-Z]/g, (c) => `_${c}`).toUpperCase();
}

export function toHex(b: Uint8Array): string {
  return Buffer.from(b.buffer, b.byteOffset, b.byteLength).toString("hex");
}

export function fromHex(h: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})*$/.test(h)) throw new TypeError("not lower-case hexadecimal");
  return new Uint8Array(Buffer.from(h, "hex"));
}

function equal(a: Uint8Array, b: Uint8Array | undefined): boolean {
  return b !== undefined && a.length === b.length && a.every((x, i) => x === b[i]);
}

const isZero = (b: Uint8Array): boolean => b.every((x) => x === 0);
const EMPTY_CODE_HASH = fromHex(EMPTY_CODE_HASH_HEX);

function checkField(m: Message, name: Field): void {
  const v: unknown = m[name];
  let ok: boolean;
  const bits = UINT_BITS[name];
  const width = BYTES_WIDTH[name];
  if (bits !== undefined) {
    ok = typeof v === "bigint" && v >= 0n && v < 1n << bits;
    if (ok && typeof v === "bigint") {
      if (name === "schemaVersion") ok = v === SCHEMA_VERSION;
      else if (name === "authorizationVersion") ok = v === AUTHORIZATION_VERSION;
      else if (name === "chainId" || name === "expiresAt" || name === "amount") ok = v >= 1n;
      else if (name === "nonce") ok = v <= NONCE_MAX;
    }
  } else if (name === "assetKind") {
    ok = typeof v === "string" && own(ASSET_KIND_CODES, v);
  } else if (width !== undefined) {
    ok = v instanceof Uint8Array && v.length === width;
    if (ok && v instanceof Uint8Array) {
      if (name === "assetAddress") ok = m.assetKind === "NATIVE" ? isZero(v) : !isZero(v);
      else if (name === "recipient" || name === "destinationVault") ok = !isZero(v) && !equal(v, m.vault);
      else if (name === "destinationCodeHash") ok = !isZero(v) && !equal(v, EMPTY_CODE_HASH);
      else ok = !isZero(v);
    }
  } else {
    ok = false;
  }
  if (!ok) throw new AuthorizationError(codeOf(name));
}

/** Check a field tuple: class, operation, the set of present fields, then every field rule in order. */
export function validate(m: Message): void {
  const cls: unknown = m.messageClass;
  if (typeof cls !== "string" || !own(CLASS_CODES, cls)) throw new AuthorizationError("MESSAGE_CLASS");
  const op: unknown = m.operation;
  const ops = OPERATION_CODES[cls] ?? {};
  if (typeof op !== "string" || !own(ops, op)) throw new AuthorizationError("OPERATION");
  const expected = bodyFields(op);
  for (const f of OPTIONAL_FIELDS) {
    const present = m[f] !== undefined && m[f] !== null;
    if (present !== expected.includes(f)) {
      throw new AuthorizationError("MEMBERS", `${op} has exactly ${expected.join(", ") || "no body fields"}`);
    }
  }
  for (const f of [...COMMON_FIELDS, ...expected]) checkField(m, f);
}

function uintBytes(v: bigint, width: number): Uint8Array {
  const out = new Uint8Array(width);
  let x = v;
  for (let i = width - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
}

function bytesUint(b: Uint8Array): bigint {
  let x = 0n;
  for (const byte of b) x = (x << 8n) | BigInt(byte);
  return x;
}

/** The 371-byte message of a valid field tuple. */
export function encode(m: Message): Uint8Array {
  validate(m);
  const out = new Uint8Array(LENGTH);
  out.set(DOMAIN_TAG, 0);
  for (const [name, offset, width] of [...HEADER_LAYOUT, ...(BODY_LAYOUT[m.operation] ?? [])]) {
    const v = m[name];
    if (name === "messageClass") out[offset] = CLASS_CODES[m.messageClass] ?? 0;
    else if (name === "operation") out[offset] = OPERATION_CODES[m.messageClass]?.[m.operation] ?? 0;
    else if (name === "assetKind") out[offset] = ASSET_KIND_CODES[m.assetKind ?? ""] ?? 0;
    else if (typeof v === "bigint") out.set(uintBytes(v, width), offset);
    else if (v instanceof Uint8Array) out.set(v, offset);
  }
  return out;
}

function nameOf(codes: Readonly<Record<string, number>>, code: number | undefined): string | undefined {
  return Object.keys(codes).find((k) => codes[k] === code);
}

/** Strictly decode a message: length, every constant, every field rule, then every padding byte. */
export function decode(data: Uint8Array): Message {
  const b = Uint8Array.from(data);
  if (b.length !== LENGTH) throw new AuthorizationError("LENGTH", `${b.length} bytes`);
  if (!equal(b.subarray(0, 32), DOMAIN_TAG)) throw new AuthorizationError("DOMAIN_TAG");
  if (bytesUint(b.subarray(32, 34)) !== SCHEMA_VERSION) throw new AuthorizationError("SCHEMA_VERSION");
  if (bytesUint(b.subarray(34, 36)) !== AUTHORIZATION_VERSION) throw new AuthorizationError("AUTHORIZATION_VERSION");
  const cls = nameOf(CLASS_CODES, b[36]);
  if (cls === undefined) throw new AuthorizationError("MESSAGE_CLASS");
  const op = nameOf(OPERATION_CODES[cls] ?? {}, b[37]);
  if (op === undefined) throw new AuthorizationError("OPERATION");
  const values: Record<string, unknown> = { messageClass: cls, operation: op };
  for (const [name, offset, width] of [...HEADER_LAYOUT, ...(BODY_LAYOUT[op] ?? [])]) {
    if (name === "messageClass" || name === "operation") continue;
    const raw = b.slice(offset, offset + width);
    if (UINT_BITS[name] !== undefined) values[name] = bytesUint(raw);
    else if (name === "assetKind") values[name] = nameOf(ASSET_KIND_CODES, raw[0]) ?? raw[0];
    else values[name] = raw;
  }
  const m = values as unknown as Message;
  for (const f of [...COMMON_FIELDS, ...bodyFields(op)]) checkField(m, f);
  const used = (BODY_LAYOUT[op] ?? []).reduce((n, [, , w]) => n + w, 0);
  if (!isZero(b.subarray(BODY_OFFSET + used))) throw new AuthorizationError("PADDING");
  return m;
}

/** The canonical text form: members sorted by name, every value a string, no whitespace. */
export function toText(m: Message): string {
  validate(m);
  const names: Field[] = ["schemaVersion", "authorizationVersion", "messageClass", "operation", ...COMMON_FIELDS.slice(2), ...bodyFields(m.operation)];
  const members = names.map((n): [string, string] => {
    const v = m[n];
    return [n, v instanceof Uint8Array ? `0x${toHex(v)}` : String(v)];
  });
  members.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return `{${members.map(([k, v]) => `"${k}":"${v}"`).join(",")}}`;
}

const isKeyByte = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
const isValueByte = (c: number): boolean => isKeyByte(c) || (c >= 0x30 && c <= 0x39) || c === 0x5f;

function quoted(raw: Uint8Array, i: number, allowed: (c: number) => boolean): [string, number] {
  if (raw[i] !== 0x22) throw new AuthorizationError("TEXT_SYNTAX", `expected a quote at byte ${i}`);
  let j = i + 1;
  while (j < raw.length && allowed(raw[j] ?? 0)) j++;
  if (j === i + 1 || raw[j] !== 0x22) throw new AuthorizationError("TEXT_SYNTAX", `bad string at byte ${i}`);
  return [String.fromCharCode(...raw.subarray(i + 1, j)), j + 1];
}

/** The text-form grammar: '{' member *(',' member) '}', member = key ':' value, both quoted. */
function members(raw: Uint8Array): Array<[string, string]> {
  if (raw[0] !== 0x7b) throw new AuthorizationError("TEXT_SYNTAX", "expected '{'");
  const pairs: Array<[string, string]> = [];
  let i = 1;
  for (;;) {
    const [key, j] = quoted(raw, i, isKeyByte);
    if (raw[j] !== 0x3a) throw new AuthorizationError("TEXT_SYNTAX", `expected ':' at byte ${j}`);
    const [value, k] = quoted(raw, j + 1, isValueByte);
    pairs.push([key, value]);
    if (raw[k] === 0x2c) {
      i = k + 1;
      continue;
    }
    if (raw[k] === 0x7d) {
      i = k + 1;
      break;
    }
    throw new AuthorizationError("TEXT_SYNTAX", `expected ',' or '}' at byte ${k}`);
  }
  if (i !== raw.length) throw new AuthorizationError("TEXT_SYNTAX", "bytes after '}'");
  return pairs;
}

const DECIMAL = /^(?:0|[1-9][0-9]*)$/;

/** Read the canonical text form. Order: length, grammar, member order, class, operation, member set, the
 * syntax of every value, then the field rules (as validate). */
export function fromText(input: Uint8Array | string): Message {
  const raw = typeof input === "string" ? new TextEncoder().encode(input) : Uint8Array.from(input);
  if (raw.length > TEXT_MAX_LENGTH) throw new AuthorizationError("TEXT_LENGTH", `${raw.length} bytes`);
  const pairs = members(raw);
  for (let i = 1; i < pairs.length; i++) {
    if (!((pairs[i - 1]?.[0] ?? "") < (pairs[i]?.[0] ?? ""))) throw new AuthorizationError("TEXT_ORDER");
  }
  const d = new Map(pairs);
  const cls = d.get("messageClass");
  if (cls === undefined) throw new AuthorizationError("MEMBERS", "no messageClass");
  if (!own(CLASS_CODES, cls)) throw new AuthorizationError("MESSAGE_CLASS");
  const op = d.get("operation");
  if (op === undefined) throw new AuthorizationError("MEMBERS", "no operation");
  if (!own(OPERATION_CODES[cls] ?? {}, op)) throw new AuthorizationError("OPERATION");
  const names = [...COMMON_FIELDS, ...bodyFields(op)];
  const expected = new Set<string>(["messageClass", "operation", ...names]);
  if (d.size !== expected.size || [...d.keys()].some((k) => !expected.has(k))) throw new AuthorizationError("MEMBERS");
  const values: Record<string, unknown> = { messageClass: cls, operation: op };
  for (const name of names) {
    const s = d.get(name) ?? "";
    const width = BYTES_WIDTH[name];
    if (UINT_BITS[name] !== undefined) {
      if (!DECIMAL.test(s)) throw new AuthorizationError("TEXT_DECIMAL", name);
      values[name] = BigInt(s);
    } else if (width !== undefined) {
      if (!new RegExp(`^0x[0-9a-f]{${2 * width}}$`).test(s)) throw new AuthorizationError("TEXT_HEX", name);
      values[name] = fromHex(s.slice(2));
    } else {
      values[name] = s;
    }
  }
  const m = values as unknown as Message;
  validate(m);
  return m;
}

function sha512(...parts: Uint8Array[]): Uint8Array {
  const h = createHash("sha512");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

function shake256_64(...parts: Uint8Array[]): Uint8Array {
  const h = createHash("shake256", { outputLength: 64 });
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
}

/** SHA-512( POLICY_TAG || 0x00 || descriptor ): the commitment to a policy descriptor's exact bytes. */
export function policyCommitment(descriptor: Uint8Array): Uint8Array {
  return sha512(ascii(POLICY_TAG), new Uint8Array([0]), descriptor);
}

/** SHA-512( MESSAGE_TAG || 0x00 || message ): the identifier of a valid message, for evidence and logs. */
export function authorizationId(message: Uint8Array): Uint8Array {
  decode(message);
  return sha512(ascii(MESSAGE_TAG), new Uint8Array([0]), message);
}

/** The ML-DSA context string of a message class. */
export function context(messageClass: string): Uint8Array {
  const c = CONTEXTS[messageClass];
  if (c === undefined || !own(CONTEXTS, messageClass)) throw new AuthorizationError("MESSAGE_CLASS");
  return ascii(c);
}

/** FIPS 204 Algorithm 2 line 10: M' = 0x00 || len(ctx) || ctx || message, with the context of the message's class. */
export function messagePrime(message: Uint8Array): Uint8Array {
  const ctx = context(decode(message).messageClass);
  const out = new Uint8Array(2 + ctx.length + message.length);
  out.set([0, ctx.length], 0);
  out.set(ctx, 2);
  out.set(message, 2 + ctx.length);
  return out;
}

/** tr = SHAKE256(pk, 64 bytes) of an ML-DSA-65 public key (FIPS 204 Algorithm 6 line 9). */
export function keyIdentity(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== ML_DSA_65_PUBLIC_KEY_LENGTH) throw new AuthorizationError("KEY_LENGTH", `${publicKey.length} bytes`);
  return shake256_64(publicKey);
}

/** FIPS 204 Algorithm 7 line 6: mu = SHAKE256(tr || M', 64 bytes), for the signer's key identity tr. */
export function mu(tr: Uint8Array, message: Uint8Array): Uint8Array {
  if (tr.length !== 64) throw new AuthorizationError("KEY_IDENTITY", `${tr.length} bytes`);
  return shake256_64(tr, messagePrime(message));
}

/** Every byte range of a message of this operation: the domain tag, the fields, then the padding (if any). */
export function layout(operation: string): Array<[string, number, number]> {
  const body = BODY_LAYOUT[operation];
  if (body === undefined || !own(BODY_LAYOUT, operation)) throw new AuthorizationError("OPERATION");
  const ranges: Array<[string, number, number]> = [["domainTag", 0, 32], ...HEADER_LAYOUT.map(([n, o, w]): [string, number, number] => [n, o, w]), ...body.map(([n, o, w]): [string, number, number] => [n, o, w])];
  const last = ranges[ranges.length - 1];
  const end = last === undefined ? 0 : last[1] + last[2];
  if (end < LENGTH) ranges.push(["padding", end, LENGTH - end]);
  return ranges;
}
