import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, writeFile, chmod, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import JSZip from 'jszip';
import { assertJscExecutable, verifySecurePackage } from '../scripts/secure-build.mjs';

const sha = data => createHash('sha256').update(data).digest('hex');
const fixture = async (t, { plaintext = false, corruptedHash = false } = {}) => {
  const root = await mkdtemp(join(tmpdir(), 'gt-miot-security-test-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const build = join(root, '_build');
  await mkdir(build);
  const binary = Buffer.from('QuickJS-compiled-fixture');
  await writeFile(join(build, 'main.jsc'), binary);
  const name = plaintext ? 'main.js' : 'main.jsc';
  const source = plaintext ? Buffer.from('console.log("unsafe")') : binary;
  const entryHash = corruptedHash ? '0'.repeat(64) : sha(binary);
  const zipped = new JSZip();
  zipped.file(name, source);
  const digest = createHash('sha256');
  digest.update(`${name}\n${sha(source)}\n`);
  const manifest = { name: 'test', entryPath: 'miot', main: name, permissions: ['storage'], entryHash, zipHash: digest.digest('hex') };
  zipped.file('plugin.json', JSON.stringify(manifest));
  const zip = join(root, 'miot.jsplugin.zip');
  await writeFile(zip, await zipped.generateAsync({ type: 'nodebuffer' }));
  return { zip, build };
};

test('rejects non-executable JSC compiler before build', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'gt-jsc-check-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const fake = join(dir, 'jsc');
  await writeFile(fake, '#!/bin/sh\nexit 0\n');
  await chmod(fake, 0o644);
  await assert.rejects(() => assertJscExecutable(fake), /EACCES|permission denied/i);
  await chmod(fake, 0o755);
  assert.equal(await assertJscExecutable(fake), fake);
});

test('accepts bytecode-only package with matching hashes', async t => {
  const { zip, build } = await fixture(t);
  const result = await verifySecurePackage(zip, build);
  assert.equal(result.manifest.main, 'main.jsc');
  assert.equal(result.zipSHA256.length, 64);
});

test('rejects plaintext main.js fallback even if ZIP has hashes', async t => {
  const { zip, build } = await fixture(t, { plaintext: true });
  await assert.rejects(() => verifySecurePackage(zip, build), /FAIL-CLOSED/);
});

test('rejects tampered entry hash', async t => {
  const { zip, build } = await fixture(t, { corruptedHash: true });
  await assert.rejects(() => verifySecurePackage(zip, build), /entry hash mismatch/);
});
