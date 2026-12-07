import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { constants } from 'node:fs';
import { access, appendFile, chmod, copyFile, lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkTrustedJsc } from '../scripts/gt-jsc-preflight.mjs';

const realRoot = resolve(fileURLToPath(new URL('../', import.meta.url)));
const triple = process.platform + '-' + process.arch;

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'gt-jsc-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const platformDir = join(root, 'node_modules', '@songloft', 'jsc-' + triple);
  const pkgDir = join(root, 'node_modules', '@songloft', 'jsc');
  await mkdir(join(platformDir, 'bin'), { recursive: true });
  await mkdir(pkgDir, { recursive: true });
  await writeFile(join(pkgDir, 'package.json'), JSON.stringify({ version: '2.22.0' }));
  await writeFile(join(platformDir, 'package.json'), JSON.stringify({ version: '2.22.0' }));
  const binary = join(platformDir, 'bin', 'jsc');
  await copyFile(join(realRoot, 'node_modules', '@songloft', 'jsc-' + triple, 'bin', 'jsc'), binary);
  await chmod(binary, 0o644);
  return { root, binary, pkgDir };
}

test('JSC permission repair requires explicit opt-in and the attested SHA', async t => {
  const f = await fixture(t);
  await assert.rejects(checkTrustedJsc({ root: f.root }), /not executable/);
  assert.equal((await lstat(f.binary)).mode & 0o777, 0o644);
  const result = await checkTrustedJsc({ root: f.root, repair: true });
  assert.equal(result.repaired, true);
  assert.equal((await lstat(f.binary)).mode & 0o777, 0o755);
  await access(f.binary, constants.X_OK);
  assert.equal((await checkTrustedJsc({ root: f.root })).repaired, false);
});

test('JSC byte tampering is denied without chmod', async t => {
  const f = await fixture(t);
  await appendFile(f.binary, 'synthetic-tamper');
  await assert.rejects(checkTrustedJsc({ root: f.root, repair: true }), /hash mismatch/);
  assert.equal((await lstat(f.binary)).mode & 0o777, 0o644);
});

test('JSC symlink is denied without altering target', async t => {
  const f = await fixture(t);
  const target = join(f.root, 'outside');
  await copyFile(f.binary, target);
  await rm(f.binary);
  await symlink(target, f.binary);
  await assert.rejects(checkTrustedJsc({ root: f.root, repair: true }), /regular file/);
  assert.equal((await lstat(target)).mode & 0o777, 0o644);
});

test('JSC package version mismatch is denied', async t => {
  const f = await fixture(t);
  await writeFile(join(f.pkgDir, 'package.json'), JSON.stringify({ version: '2.22.1' }));
  await assert.rejects(checkTrustedJsc({ root: f.root, repair: true }), /version differs/);
  assert.equal((await lstat(f.binary)).mode & 0o777, 0o644);
});

test('Unattested platforms are denied', async t => {
  const f = await fixture(t);
  await assert.rejects(checkTrustedJsc({ root: f.root, platform: 'win32', arch: 'x64', repair: true }), /not yet attested/);
});

test('JSC group-writable binary is denied without repair', async t => {
  const f = await fixture(t);
  await chmod(f.binary, 0o664);
  await assert.rejects(checkTrustedJsc({ root: f.root, repair: true }), /write permissions/);
  assert.equal((await lstat(f.binary)).mode & 0o777, 0o664);
});


test('Executable but altered vendor binary is denied by builder preflight', async t => {
  const f = await fixture(t);
  await chmod(f.binary, 0o755);
  await appendFile(f.binary, 'synthetic-append');
  await assert.rejects(checkTrustedJsc({ root: f.root }), /hash mismatch/);
  assert.equal((await lstat(f.binary)).mode & 0o777, 0o755);
});
