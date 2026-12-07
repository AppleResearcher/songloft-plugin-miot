import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { requirePreparedFrontend } from '../scripts/gt-frontend-preflight.mjs';

async function rootFixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'gt-frontend-preflight-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const frontend = join(root, 'frontend');
  await mkdir(frontend);
  await writeFile(join(frontend, 'package.json'), JSON.stringify({ name: 'synthetic-frontend', version: '0.0.0' }));
  await writeFile(join(frontend, 'package-lock.json'), JSON.stringify({ name: 'synthetic-frontend', version: '0.0.0', lockfileVersion: 3 }));
  return { root, frontend };
}

test('Reject missing installed frontend instead of network-fetching at build time', async t => {
  const { root } = await rootFixture(t);
  await assert.rejects(requirePreparedFrontend(root), /npm ci first/);
});

test('Reject symlinked frontend node_modules', async t => {
  const { root, frontend } = await rootFixture(t);
  const outside = join(root, 'target');
  await mkdir(outside);
  await symlink(outside, join(frontend, 'node_modules'));
  await assert.rejects(requirePreparedFrontend(root), /real installed directory/);
});

test('Reject untracked frontend node_modules without npm hidden lock', async t => {
  const { root, frontend } = await rootFixture(t);
  await mkdir(join(frontend, 'node_modules'));
  await assert.rejects(requirePreparedFrontend(root), /hidden lock/);
});

test('Reject invalid frontend hidden lock', async t => {
  const { root, frontend } = await rootFixture(t);
  const installed = join(frontend, 'node_modules');
  await mkdir(installed);
  await writeFile(join(installed, '.package-lock.json'), JSON.stringify({ name: 'other-frontend', lockfileVersion: 3, packages: { x: {} } }));
  await assert.rejects(requirePreparedFrontend(root), /not a valid npm ci/);
});

test('Accept a verified synthetic frontend lock state', async t => {
  const { root, frontend } = await rootFixture(t);
  const installed = join(frontend, 'node_modules');
  await mkdir(installed);
  await writeFile(join(installed, '.package-lock.json'), JSON.stringify({ name: 'synthetic-frontend', version: '0.0.0', lockfileVersion: 3, packages: { 'node_modules/fixture': {} } }));
  const res = await requirePreparedFrontend(root);
  assert.equal(res.frontendName, 'synthetic-frontend');
  assert.equal(res.modules, 1);
});


test('Accept unversioned package.json when installed lockfile gives a pinned version', async t => {
  const { root, frontend } = await rootFixture(t);
  await writeFile(join(frontend, 'package.json'), JSON.stringify({ name: 'synthetic-frontend' }));
  const installed = join(frontend, 'node_modules');
  await mkdir(installed);
  await writeFile(join(installed, '.package-lock.json'), JSON.stringify({ name: 'synthetic-frontend', version: '0.0.0', lockfileVersion: 3, packages: { 'node_modules/fake': {} } }));
  assert.equal((await requirePreparedFrontend(root)).modules, 1);
});
