import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';

const manifest = JSON.parse(readFileSync(new URL('../plugin.json', import.meta.url), 'utf8'));

test('GT MIoT must not declare unrestricted host command execution permission', () => {
  assert.equal(manifest.permissions.includes('command'), false);
  assert.equal(manifest.permissions.includes('jsenv'), false);
  assert.equal(manifest.permissions.includes('fs'), false);
});

test('current plugin source does not require command APIs', () => {
  const base = new URL('../src/', import.meta.url).pathname;
  const forbidden = /songloft\.command|command\.(exec|start|download|stop|exists)/;
  const inspect = (dir) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      if (statSync(path).isDirectory()) inspect(path);
      else if (/\.(ts|tsx|js|mjs)$/.test(name))
        assert.doesNotMatch(readFileSync(path, 'utf8'), forbidden, path);
    }
  };
  inspect(base);
});


test('GT source manifest does not auto-update from unreviewed upstream or claim stale upstream hashes', () => {
  assert.equal(manifest.updateUrl, '', 'automatic external update URL must be disabled');
  assert.equal(manifest.download_url, '', 'automatic upstream release download must be disabled');
  assert.equal(manifest.entryHash, '', 'source must not claim old upstream compiled entry hash');
  assert.equal(manifest.zipHash, '', 'source must not claim old upstream zip hash');
  assert.equal(manifest.releaseSource, '', 'source must not claim old upstream commit');
});
