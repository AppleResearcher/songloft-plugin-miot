import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MASKED_SECRET, maskSecret, restoreSecret, maskSecretHeaders,
  restoreSecretHeaders, maskConfigCredentials,
} from '../src/config/security.ts';

test('API never returns raw AI API key or authentication headers', () => {
  const config = {
    enabled: true, api_key: 'synthetic-secret',
    custom_headers: { Authorization: 'Bearer synthetic-secret2', 'X-Api-Key': 'synthetic-secret3' },
    model: 'test', timeout: 10,
  };
  const safe = maskConfigCredentials(config);
  const response = JSON.stringify(safe);
  for (const literal of ['synthetic-secret', 'synthetic-secret2', 'synthetic-secret3'])
    assert.equal(response.includes(literal), false);
  assert.equal(safe.api_key, MASKED_SECRET);
  assert.equal(safe.custom_headers.Authorization, MASKED_SECRET);
  assert.equal(config.api_key, 'synthetic-secret', 'internal config must not be changed by reading');
});

test('saving unchanged masked key or header preserves private values', () => {
  assert.equal(restoreSecret(MASKED_SECRET, 'stored-secret'), 'stored-secret');
  assert.equal(restoreSecret('replacement', 'stored-secret'), 'replacement');
  assert.equal(restoreSecret('', 'stored-secret'), '', 'empty explicitly clears key');
  assert.deepEqual(restoreSecretHeaders(
    { Authorization: MASKED_SECRET, 'X-New': 'new-key' },
    { Authorization: 'old-secret', 'X-Removed': 'remove-me' },
  ), { Authorization: 'old-secret', 'X-New': 'new-key' });
  assert.deepEqual(restoreSecretHeaders({'x-custom-header':MASKED_SECRET},{'X-Custom-Header':'stable-private-value'}),{'x-custom-header':'stable-private-value'});
  assert.deepEqual(maskSecretHeaders({a:'test',b:''}),{a:MASKED_SECRET,b:''});
});

test('external-search source tokens can be masked and restored independently', () => {
  const sources = [{ id: 'a', token: 'first-secret' }, { id: 'b', token: 'second-secret' }];
  const visible = sources.map(s => ({...s, token: maskSecret(s.token)}));
  assert.equal(JSON.stringify(visible).includes('first-secret'), false);
  const saved = visible.map(s => ({
    ...s, token: restoreSecret(s.token, sources.find(prev => prev.id === s.id)?.token),
  }));
  assert.deepEqual(saved, sources);
});
