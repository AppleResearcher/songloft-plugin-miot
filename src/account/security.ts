// 账号安全边界：HTTP 响应默认拒绝输出未知字段，存储不再保留密码。
import type { AccountConfig } from '../types';

export function publicAccount(account: AccountConfig) {
  return {
    id: account.id,
    account: account.account,
    auth_type: account.auth_type,
    login_method: account.login_method,
    user_id: account.user_id,
    devices: account.devices,
    last_selected_device_id: account.last_selected_device_id,
    created_at: account.created_at,
    updated_at: account.updated_at,
    password: account.password ? '***' : '',
    pass_token: account.pass_token ? '***' : '',
    services: Object.fromEntries(
      Object.entries(account.services || {}).map(([name, token]) => [
        name,
        {
          service_token: token.service_token ? '***' : '',
          ssecurity: token.ssecurity ? '***' : '',
          expires_at: token.expires_at,
        },
      ]),
    ),
  };
}

// 凭据不能以可逆明文形式写入插件存储。令牌续期失败后须由用户重新扫码授权。
export function scrubAccountPasswords(accounts: AccountConfig[]): boolean {
  let changed = false;
  for (const account of accounts) {
    if (account.password) {
      account.password = '';
      changed = true;
    }
  }
  return changed;
}
