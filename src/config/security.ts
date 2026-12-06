// 统一保护配置 API 的凭据：前端只收到占位符，未更改时回写仍保留原凭据。
export const MASKED_SECRET = '••••••••';

export function maskSecret(secret: string | undefined | null): string {
  return secret ? MASKED_SECRET : '';
}

export function restoreSecret(submitted: string, existing: string | undefined | null): string {
  return submitted === MASKED_SECRET ? (existing || '') : submitted;
}

export function maskSecretHeaders(headers: Record<string, string> | undefined): Record<string, string> {
  return Object.fromEntries(Object.entries(headers || {}).map(([key, value]) => [key, maskSecret(value)]));
}

export function restoreSecretHeaders(
  submitted: Record<string, string>,
  existing: Record<string, string> | undefined,
): Record<string, string> {
  // HTTP header names are case-insensitive; validation normalizes keys to lower case.
  const byLowerName = new Map(
    Object.entries(existing || {}).map(([key, value]) => [key.toLowerCase(), value]),
  );
  return Object.fromEntries(
    Object.entries(submitted).map(([key, value]) => [
      key, restoreSecret(value, byLowerName.get(key.toLowerCase())),
    ]),
  );
}

export function maskConfigCredentials<T extends { api_key: string; custom_headers?: Record<string, string> }>(config: T): T {
  return {
    ...config,
    api_key: maskSecret(config.api_key),
    ...(config.custom_headers !== undefined ? { custom_headers: maskSecretHeaders(config.custom_headers) } : {}),
  };
}
