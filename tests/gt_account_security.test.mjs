import assert from 'node:assert/strict';
import test from 'node:test';
import { publicAccount, scrubAccountPasswords } from '../src/account/security.ts';

const source = () => ({
  id: 'fake',
  account: 'example@invalid.local',
  auth_type: 'qrcode',
  login_method: 'qrcode',
  user_id: '123',
  password: 'synthetic-password-DO-NOT-STORE',
  pass_token: 'synthetic-pass-token-DO-NOT-EXPOSE',
  services: {
    micoapi: {
      service_token: 'synthetic-service-token-DO-NOT-EXPOSE',
      ssecurity: 'synthetic-service-security-DO-NOT-EXPOSE',
      expires_at: 123456,
      future_token: 'synthetic-future-field-DO-NOT-EXPOSE',
    },
  },
  devices: [],
  last_selected_device_id: '',
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
  future_secret: 'synthetic-unknown-secret-DO-NOT-EXPOSE',
});

test('account API returns only public fields and redacts all current or unknown secrets', () => {
  const account = source();
  const result = publicAccount(account);
  const body = JSON.stringify(result);
  for (const secret of [
    account.password, account.pass_token, account.services.micoapi.service_token,
    account.services.micoapi.ssecurity, account.services.micoapi.future_token,
    account.future_secret,
  ]) assert.equal(body.includes(secret), false);
  assert.equal(result.pass_token, '***');
  assert.equal(result.password, '***');
  assert.equal(result.services.micoapi.service_token, '***');
  assert.equal(result.services.micoapi.ssecurity, '***');
  assert.equal(result.services.micoapi.expires_at, 123456);
  assert.equal('future_secret' in result, false);
  assert.equal('future_token' in result.services.micoapi, false);
  assert.equal(account.pass_token.startsWith('synthetic-'), true, 'source account not mutated by view');
});

test('password migration scrubs plaintext without losing token refresh or device data', () => {
  const account = source();
  const accounts = [account];
  assert.equal(scrubAccountPasswords(accounts), true);
  assert.equal(accounts[0].password, '');
  assert.equal(accounts[0].pass_token, 'synthetic-pass-token-DO-NOT-EXPOSE');
  assert.equal(accounts[0].services.micoapi.expires_at, 123456);
  assert.equal(scrubAccountPasswords(accounts), false);
});

test('empty secret fields remain empty in API response', () => {
  const account = source();
  account.password = '';
  account.pass_token = '';
  account.services.micoapi.service_token = '';
  account.services.micoapi.ssecurity = '';
  const publicView = publicAccount(account);
  assert.equal(publicView.password, '');
  assert.equal(publicView.pass_token, '');
  assert.equal(publicView.services.micoapi.service_token, '');
  assert.equal(publicView.services.micoapi.ssecurity, '');
});
