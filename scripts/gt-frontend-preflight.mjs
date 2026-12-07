// Prevent the upstream plugin-builder from silently running npm install
// against unverified live registry dependencies during a secured build.
// Explicit npm ci is a separate, auditable prerequisite.
import { lstat, readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const parse = async f => JSON.parse(await readFile(f, 'utf8'));

export async function requirePreparedFrontend(root = ROOT) {
  const dir = join(root, 'frontend');
  const manifest = await parse(join(dir, 'package.json'));
  const lock = await parse(join(dir, 'package-lock.json'));
  if (lock.lockfileVersion !== 3 || lock.name !== manifest.name ||
      (manifest.version !== undefined && lock.version !== manifest.version)) {
    throw new Error('BLOCKED: frontend package and package-lock disagree');
  }
  const installed = join(dir, 'node_modules');
  let info;
  try {
    info = await lstat(installed);
  } catch (err) {
    if (err.code === 'ENOENT') throw new Error('BLOCKED: install locked frontend dependencies with npm ci first');
    throw err;
  }
  if (!info.isDirectory() || info.isSymbolicLink())
    throw new Error('BLOCKED: frontend node_modules must be a real installed directory');
  let hidden;
  try {
    hidden = await parse(join(installed, '.package-lock.json'));
  } catch {
    throw new Error('BLOCKED: frontend npm ci hidden lock missing or invalid');
  }
  if (hidden.lockfileVersion !== 3 || hidden.name !== lock.name || hidden.version !== lock.version ||
      !hidden.packages || Object.keys(hidden.packages).length === 0) {
    throw new Error('BLOCKED: frontend node_modules metadata is not a valid npm ci installation');
  }
  return { frontendName: manifest.name, modules: Object.keys(hidden.packages).length };
}
