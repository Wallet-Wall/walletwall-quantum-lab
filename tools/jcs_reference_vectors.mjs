// Generates tests/vectors/jcs-ww-reference.json from the WalletWall reference implementation:
// Wallet-Wall/walletwall-copilot packages/mcp/src/canonical.ts (`canonicalize`, default mode) and
// packages/mcp/src/preimage.ts (`domainSeparatedBytes`), hashed with SHA-512 by node:crypto.
// The lab's Rust and Python implementations are tested against these outputs.
//
// Usage: node tools/jcs_reference_vectors.mjs <walletwall-copilot checkout> <out.json>
// Needs Node 23.6+ (TypeScript type stripping). Reads the checkout; writes only <out.json>.
// Escape sequences in the inputs are built from BS = "\" at run time, so this source file stays
// free of literal escape text that an editor could turn into characters.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { execFileSync } from "node:child_process";

const [repo, out] = process.argv.slice(2);
if (!repo || !out) {
  console.error("usage: node tools/jcs_reference_vectors.mjs <copilot checkout> <out.json>");
  process.exit(64);
}
const canonicalPath = join(repo, "packages", "mcp", "src", "canonical.ts");
const preimagePath = join(repo, "packages", "mcp", "src", "preimage.ts");
const { canonicalize } = await import(pathToFileURL(canonicalPath).href);
const { domainSeparatedBytes } = await import(pathToFileURL(preimagePath).href);
const commit = execFileSync("git", ["-C", repo, "rev-parse", "HEAD"]).toString().trim();
const sha512 = (bytes) => createHash("sha512").update(bytes).digest("hex");

const BS = String.fromCharCode(92);
const u = (hex) => BS + "u" + hex;
const deep = (n, inner) => "[".repeat(n) + inner + "]".repeat(n);

const cases = [
  ["empty-object", "{}"],
  ["empty-array", "[]"],
  ["null", "null"],
  ["true", "true"],
  ["false", "false"],
  ["string", '"abc"'],
  ["member-order", '{"b":"1","a":"2","c":{"z":"","y":[]}}'],
  ["utf16-order", '{"' + u("00e9") + '":"1","e":"2","' + u("d83d") + u("de00") + '":"3","' + u("fb01") + '":"4","Z":"5"}'],
  ["case-order", '{"a":"1","A":"2","b":"3","B":"4"}'],
  ["del-before-latin1", '{"' + u("0080") + '":"1","' + u("007f") + '":"2"}'],
  ["astral-before-ffff", '{"' + u("ffff") + '":"1","' + u("d800") + u("dc00") + '":"2"}'],
  ["controls", '["' + u("0000") + u("0001") + u("001f") + u("007f") + BS + "b" + BS + "f" + BS + "n" + BS + "r" + BS + "t" + BS + '"' + BS + BS + '/"]'],
  ["line-separators", '["' + u("2028") + u("2029") + '"]'],
  ["escaped-letters", '"' + u("0061") + u("0062") + '"'],
  ["upper-hex-escape", '"' + BS + "u00C9" + '"'],
  ["escaped-solidus", '"' + BS + '/"'],
  ["empty-key", '{"":"x","a":"y"}'],
  ["whitespace", ' { "a" : [ true , false , null ] } '],
  ["nested", '{"a":{"b":{"c":[true,false,null,"x"]}}}'],
  ["emoji", '"' + u("d83d") + u("de00") + '"'],
  ["long-string", '"' + "x".repeat(1000) + '"'],
  ["depth-64", deep(64, "null")],
  ["depth-65", deep(65, "null")],
  ["depth-65-empty-innermost", deep(65, "")],
  ["depth-66-empty-innermost", deep(66, "")],
  ["number", '{"a":1}'],
  ["number-zero", "[0]"],
  ["number-fraction", '["x",0.5]'],
  ["lone-high-surrogate", '"' + u("d800") + '"'],
  ["lone-low-surrogate", '"' + u("dc00") + '"'],
  ["lone-surrogate-key", '{"' + u("d800") + '":"x"}'],
];

const TAGS = [
  "walletwall.integrity/0.1/manifest",
  "walletwall.quantum-lab/0.1/artifact",
  "walletwall.quantum-lab/0.1/inputs",
  "walletwall.quantum-lab/0.1/results",
];

const vectors = cases.map(([name, input]) => {
  const value = JSON.parse(input);
  let canonical;
  try {
    canonical = canonicalize(value);
  } catch {
    return { name, input, error: "CANONICALIZATION_FAILED" };
  }
  const l1 = Object.fromEntries(TAGS.map((t) => [t, sha512(domainSeparatedBytes(t, canonical))]));
  return { name, input, canonical, l0: sha512(Buffer.from(canonical, "utf8")), l1 };
});

const doc = {
  generator: "tools/jcs_reference_vectors.mjs",
  reference: {
    repository: "Wallet-Wall/walletwall-copilot",
    commit,
    files: {
      "packages/mcp/src/canonical.ts": sha512(readFileSync(canonicalPath)),
      "packages/mcp/src/preimage.ts": sha512(readFileSync(preimagePath)),
    },
  },
  node: process.version,
  vectors,
};

// Keep the file ASCII: escape every non-ASCII code unit (and DEL) inside JSON strings.
const nonAscii = new RegExp("[" + String.fromCharCode(0x7f) + "-" + String.fromCharCode(0xffff) + "]", "g");
const text = JSON.stringify(doc, null, 2).replace(nonAscii, (c) => BS + "u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
writeFileSync(out, text + "\n");
console.log(`wrote ${out}: ${vectors.length} vectors from ${commit}`);
