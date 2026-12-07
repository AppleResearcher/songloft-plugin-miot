// GT security: explicit, hash-attested repair of npm-installed JSC execute bit.
// This never alters the protected build output and never trusts chmod alone.
// Keep SHA-256 pins synchronized with independently verified vendor binaries.
import { constants } from 'node:fs';
import { access, chmod, lstat, readFile, realpath } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { getJscBinaryPath } from '@songloft/jsc';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PINS = Object.freeze({
  'darwin-arm64': 'd62e67121598ff64003975ea90ec16c21247607bb740ba0e0275b9456c6c0fad',
  'linux-arm64': '91a49633009b02b552a9fec2dcb1e2de48f0549e9c13299b21752207988b50d2',
});
const VERSION = '2.22.0';

function blocked(message) { throw new Error('BLOCKED: ' + message); }

// root/platform/arch are injection points only for isolated test fixtures.
// The command entry point below *never* accepts user-supplied roots or paths.
export async function checkTrustedJsc({
  root = ROOT, platform = process.platform, arch = process.arch, repair = false,
} = {}) {
  const triple = platform + '-' + arch;
  const pin = PINS[triple];
  if (!pin) blocked('JSC platform not yet attested: ' + triple);
  const base = resolve(root);
  const packageDir = join(base, 'node_modules', '@songloft');
  const jscPkg = JSON.parse(await readFile(join(packageDir, 'jsc', 'package.json'), 'utf8'));
  const platformPkg = JSON.parse(await readFile(join(packageDir, 'jsc-' + triple, 'package.json'), 'utf8'));
  if (jscPkg.version !== VERSION || platformPkg.version !== VERSION)
    blocked('JSC package version differs from pinned ' + VERSION);
  const binary = join(packageDir, 'jsc-' + triple, 'bin', 'jsc');
  if (base === ROOT) {
    const advertised = resolve(getJscBinaryPath());
    if (advertised !== binary) blocked('JSC runtime path mismatches pinned package location');
  }
  const file = await lstat(binary);
  if (!file.isFile() || file.isSymbolicLink()) blocked('JSC binary is not a regular file');
  const actual = await realpath(binary);
  if (actual !== binary) blocked('JSC binary resolves through an unexpected symbolic link');
  if (file.mode & 0o022) blocked('JSC binary has group/other write permissions');
  const actualSha = createHash('sha256').update(await readFile(binary)).digest('hex');
  if (actualSha !== pin) blocked('JSC binary hash mismatch (no chmod performed)');
  const hadExec = Boolean(file.mode & 0o111);
  if (!hadExec) {
    if (!repair) blocked('JSC is not executable; run explicit npm run prepare:jsc');
    if (typeof process.getuid === 'function' && process.getuid() === 0)
      blocked('do not repair vendor binaries as root');
    await chmod(binary, (file.mode & 0o777) | 0o111);
  }
  await access(binary, constants.X_OK);
  const after = await lstat(binary);
  if (!after.isFile() || after.isSymbolicLink()) blocked('JSC binary changed type during repair');
  const rehash = createHash('sha256').update(await readFile(binary)).digest('hex');
  if (rehash !== pin) blocked('JSC binary changed during repair');
  return { platform: triple, version: VERSION, sha256: pin, repaired: !hadExec };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.some(arg => arg !== '--repair')) {
    console.error('[GT JSC] BLOCKED: only --repair is supported');
    process.exitCode = 2;
  } else {
    try {
      const result = await checkTrustedJsc({ repair: args.includes('--repair') });
      console.log('[GT JSC] PASS ' + result.platform + ' v' + result.version +
        ' SHA256=' + result.sha256 + ' chmod=' + (result.repaired ? 'verified-and-repaired' : 'not-needed'));
    } catch (error) {
      console.error('[GT JSC] ' + error.message);
      process.exitCode = 1;
    }
  }
}
