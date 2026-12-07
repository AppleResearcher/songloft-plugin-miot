// GT fail-closed plugin build. Upstream builder 2.22.0 can silently ship main.js
// when JSC fails, so all unverified output stays outside the publish directory.
import { constants } from 'node:fs';
import { access, copyFile, cp, mkdir, mkdtemp, readFile, rename, rm, stat } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildPlugin } from '@songloft/plugin-builder';
import { getJscBinaryPath } from '@songloft/jsc';
import { checkTrustedJsc } from './gt-jsc-preflight.mjs';
import { requirePreparedFrontend } from './gt-frontend-preflight.mjs';
import JSZip from 'jszip';

const sha256 = data => createHash('sha256').update(data).digest('hex');
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export async function assertJscExecutable(path) {
  const info = await stat(path);
  if (!info.isFile()) throw new Error('JSC is not a regular executable file');
  await access(path, constants.X_OK);
  return path;
}

export async function verifySecurePackage(zipPath, expectedBuildDir) {
  const zipBytes = await readFile(zipPath);
  const zip = await JSZip.loadAsync(zipBytes, { checkCRC32: true });
  const files = Object.values(zip.files).filter(file => !file.dir);
  const paths = files.map(file => file.name);
  if (paths.some(path => path.startsWith('/') || path.split('/').includes('..'))) {
    throw new Error('Insecure ZIP file path');
  }
  if (!paths.includes('main.jsc') || paths.includes('main.js')) {
    throw new Error('FAIL-CLOSED: bytecode main.jsc missing or plaintext main.js present');
  }
  const manifestFile = zip.file('plugin.json');
  if (!manifestFile) throw new Error('FAIL-CLOSED: plugin.json missing');
  const manifest = JSON.parse(await manifestFile.async('string'));
  if (manifest.main !== 'main.jsc') throw new Error('FAIL-CLOSED: manifest.main must be main.jsc');
  if (!/^[a-z0-9_-]+$/i.test(manifest.entryPath || '')) throw new Error('Invalid entryPath');
  if (manifest.permissions?.includes('command')) throw new Error('Unexpected command permission');
  const entry = await zip.file('main.jsc').async('nodebuffer');
  if (!entry.length || manifest.entryHash !== sha256(entry)) throw new Error('main.jsc entry hash mismatch');
  const staged = await readFile(join(expectedBuildDir, 'main.jsc'));
  if (sha256(staged) !== manifest.entryHash) throw new Error('Staged main.jsc differs from ZIP');
  const entries = [];
  for (const file of files) {
    if (file.name === 'plugin.json') continue;
    const content = await file.async('nodebuffer');
    entries.push({ path: file.name, hash: sha256(content) });
  }
  entries.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  const digest = createHash('sha256');
  for (const { path, hash } of entries) digest.update(`${path}\n${hash}\n`);
  if (digest.digest('hex') !== manifest.zipHash) throw new Error('Canonical ZIP hash mismatch');
  return { manifest, zipSHA256: sha256(zipBytes), byteCount: zipBytes.length };
}

export async function secureBuild() {
  // Preflight before the upstream builder writes files; never auto-chmod vendor tools.
  await checkTrustedJsc(); // Hash-attest compiler before invoking upstream builder.
  await requirePreparedFrontend(); // Deny implicit frontend npm install during the build.
  const jscPath = await assertJscExecutable(getJscBinaryPath());
  const isolated = await mkdtemp(join(tmpdir(), 'gt-miot-verified-'));
  let stagedDir;
  let preserveStaged = false;
  try {
    const built = await buildPlugin({ cwd: root, outDir: isolated });
    const verified = await verifySecurePackage(built.zipPath, join(isolated, '_build'));
    const destDir = join(root, 'dist');
    await mkdir(destDir, { recursive: true });
    stagedDir = await mkdtemp(join(destDir, '.gt-secure-stage-'));
    await cp(join(isolated, '_build'), join(stagedDir, '_build'), { recursive: true });
    const zipName = `${verified.manifest.entryPath}.jsplugin.zip`;
    await copyFile(built.zipPath, join(stagedDir, zipName));
    // Move both previous outputs to private staging, for rollback if swap fails.
    const previous = [];
    const installed = [];
    const next = ['_build', zipName];
    try {
      for (const name of next) {
        const target = join(destDir, name);
        try { await stat(target); await rename(target, join(stagedDir, `previous-${name}`)); previous.push(name); }
        catch (error) { if (error.code !== 'ENOENT') throw error; }
      }
      for (const name of next) {
        await rename(join(stagedDir, name), join(destDir, name));
        installed.push(name);
      }
    } catch (error) {
      try {
        // Only move outputs installed by this attempt; untouched previous files stay put.
        for (const name of installed.reverse()) await rename(join(destDir, name), join(stagedDir, `invalid-${name}`));
        for (const name of previous) await rename(join(stagedDir, `previous-${name}`), join(destDir, name));
      } catch (restoreError) {
        preserveStaged = true;
        console.error(`[GT SECURE BUILD] Recovery files preserved: ${stagedDir}`);
        throw new AggregateError([error, restoreError], 'Build publish swap and rollback both failed');
      }
      throw error;
    }
    console.log(`[GT SECURE BUILD] verified main.jsc via ${jscPath}`);
    console.log(`[GT SECURE BUILD] ${zipName}: ${verified.byteCount} bytes SHA256 ${verified.zipSHA256}`);
    return verified;
  } finally {
    if (stagedDir && !preserveStaged) await rm(stagedDir, { recursive: true, force: true });
    await rm(isolated, { recursive: true, force: true });
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  secureBuild().catch(error => { console.error('[GT SECURE BUILD] BLOCKED:', error.message); process.exitCode = 1; });
}
