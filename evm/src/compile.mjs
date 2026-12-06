// Compile a pinned upstream contract with a verified solc binary through standard JSON, the way the vendor's Foundry
// project names its sources: the import closure of the entry file is collected from disk (relative imports and the
// vendor's remappings), passed inline under the vendor's source-unit names, and compiled with the vendor's settings.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { posix } from 'node:path';
import { sha512Hex } from './lib.mjs';

const IMPORT_RE = /^\s*import\s+(?:\{[\s\S]*?\}\s*from\s*|\*\s+as\s+\w+\s+from\s*|\w+\s+from\s*)?["']([^"']+)["']\s*;/gm;

function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\n]*/g, '');
}

function resolveImport(fromUnit, spec, remappings) {
  if (spec.startsWith('./') || spec.startsWith('../')) return posix.normalize(posix.join(posix.dirname(fromUnit), spec));
  let best = null;
  for (const r of remappings) {
    const [prefix, target] = r.split('=');
    if (spec.startsWith(prefix) && (!best || prefix.length > best[0].length)) best = [prefix, target];
  }
  return best ? best[1] + spec.slice(best[0].length) : spec;
}

/** The import closure of `entry` under `root`: { unit -> content }, in discovery order. */
export function importClosure(root, entry, remappings) {
  const sources = {};
  const queue = [entry];
  while (queue.length) {
    const unit = queue.shift();
    if (unit in sources) continue;
    const content = readFileSync(posix.join(root, unit), 'utf8');
    sources[unit] = content;
    for (const m of stripComments(content).matchAll(IMPORT_RE)) queue.push(resolveImport(unit, m[1], remappings));
  }
  return sources;
}

/**
 * Compile `contract` from `sources` (unit -> content). Returns the artefacts, the source digests and solc's
 * warnings. Throws on any compiler error.
 */
export function compileSources({ solc, sources, unit, contract, settings, remappings = [] }) {
  const input = {
    language: 'Solidity',
    sources: Object.fromEntries(Object.entries(sources).map(([u, content]) => [u, { content }])),
    settings: {
      ...settings,
      remappings,
      outputSelection: {
        [unit]: {
          [contract]: [
            'abi',
            'evm.bytecode.object',
            'evm.deployedBytecode.object',
            'evm.deployedBytecode.immutableReferences',
            'evm.methodIdentifiers',
            'metadata',
          ],
        },
      },
    },
  };
  const raw = execFileSync(solc, ['--standard-json'], { input: JSON.stringify(input), maxBuffer: 1 << 30 }).toString();
  const out = JSON.parse(raw);
  const errors = (out.errors ?? []).filter((e) => e.severity === 'error');
  if (errors.length) throw new Error(`${unit}:${contract}: ` + errors.map((e) => e.formattedMessage).join('\n'));
  const c = out.contracts?.[unit]?.[contract];
  if (!c) throw new Error(`no ${contract} in ${unit}`);
  const metadata = JSON.parse(c.metadata);
  const metaUnits = Object.keys(metadata.sources).sort();
  const given = Object.keys(sources).sort();
  if (JSON.stringify(metaUnits) !== JSON.stringify(given)) {
    throw new Error(`closure mismatch: metadata lists ${metaUnits.join(',')} but ${given.join(',')} were given`);
  }
  return {
    abi: c.abi,
    bytecode: '0x' + c.evm.bytecode.object,
    deployedBytecode: '0x' + c.evm.deployedBytecode.object,
    immutableReferences: c.evm.deployedBytecode.immutableReferences ?? {},
    methodIdentifiers: c.evm.methodIdentifiers,
    compilerVersion: metadata.compiler.version,
    settings: { ...settings, remappings },
    sourceSha512: Object.fromEntries(given.map((u) => [u, sha512Hex(sources[u])])),
    warnings: (out.errors ?? []).filter((e) => e.severity !== 'error').map((e) => e.formattedMessage.split('\n')[0]),
  };
}

/** Split a runtime into code and its CBOR metadata tail (the last two bytes give the CBOR length). */
export function splitCbor(runtimeHex) {
  const h = runtimeHex.replace(/^0x/, '');
  const len = parseInt(h.slice(-4), 16);
  const cut = h.length - 4 - len * 2;
  return { code: '0x' + h.slice(0, cut), cborBytes: len + 2 };
}
