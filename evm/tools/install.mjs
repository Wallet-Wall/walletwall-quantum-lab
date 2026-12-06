// The harness's only supported way to install its dependencies: verify the lockfile (tools/verify_lock.mjs) and, only if
// every check passes, run `npm ci --ignore-scripts` (no dependency install scripts). A failed check installs nothing.
// Usage: node tools/install.mjs (--source-dir DIR | --fetch) [--evidence DIR] [--npm PATH]
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { EVM_DIR, LockVerificationError, loadSource, readPins, verifyLock } from './verify_lock.mjs';

export const NPM_CI_ARGS = ['ci', '--ignore-scripts', '--no-audit', '--no-fund'];

/** Verify, then install. `spawn` is injectable for tests; it is never reached when verification fails. */
export async function install({ evmDir = EVM_DIR, sourceDir, fetchSource = false, evidenceDir, npm = 'npm', spawn = spawnSync } = {}) {
  const source = await loadSource(readPins(evmDir), { sourceDir, fetchSource });
  const passed = verifyLock({ evmDir, source, evidenceDir });
  const r = spawn(npm, NPM_CI_ARGS, { cwd: evmDir, stdio: 'inherit' });
  if (r.status !== 0) throw new Error(`npm ci failed (status ${r.status})`);
  return passed;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const argv = process.argv.slice(2);
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--source-dir') o.sourceDir = argv[++i];
    else if (argv[i] === '--fetch') o.fetchSource = true;
    else if (argv[i] === '--evidence') o.evidenceDir = argv[++i];
    else if (argv[i] === '--npm') o.npm = argv[++i];
    else {
      console.error(`unknown argument ${argv[i]}`);
      process.exit(2);
    }
  }
  install(o).then(
    (passed) => console.log(`lockfile verified (${passed.length} checks); dependencies installed with npm ${NPM_CI_ARGS.join(' ')}`),
    (e) => {
      console.error(e instanceof LockVerificationError ? `${e.message}; nothing was installed` : e?.stack ?? e);
      process.exit(1);
    },
  );
}
