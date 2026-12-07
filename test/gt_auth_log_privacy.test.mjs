import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const authSource = new URL('../src/auth/service.ts', import.meta.url);
const minaSource = new URL('../src/mina/auth.ts', import.meta.url);

test('Xiaomi verification and captcha URLs never enter auth log statements', async () => {
  const auth = await readFile(authSource, 'utf8');
  const mina = await readFile(minaSource, 'utf8');
  const loggerLines = (file) => file.split(/\r?\n/).filter(line =>
    /console\.(log|warn|error)/.test(line));
  const authLogs = loggerLines(auth).join('\n');
  const minaLogs = loggerLines(mina).join('\n');
  assert.doesNotMatch(authLogs, /verifyUrl|result\.error|result\.tokenInfo\.user_id/);
  assert.doesNotMatch(minaLogs, /captchaUrl|result\['description'\]|getCaptchaImage failed:|fetching image url=/);
  assert.match(mina, /return new URL\(url\)\.origin;/);
  assert.doesNotMatch(authLogs, /account=\$\{account/);
});

test('Untrusted authentication responses are not echoed as raw errors', async () => {
  const mina = await readFile(minaSource, 'utf8');
  const auth = await readFile(authSource, 'utf8');
  assert.match(mina, /parse response failed \(body withheld\)/);
  assert.doesNotMatch(mina, /jsonStr\.slice/);
  assert.match(mina, /获取验证码图片失败，请重新尝试/);
  assert.doesNotMatch(auth, /post-processing error \(non-critical\):/);
});
