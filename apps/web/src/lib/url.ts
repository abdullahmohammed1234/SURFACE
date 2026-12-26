/**
 * Return a safe http(s) URL for an external link, or null. Only http and https
 * references are rendered as links; javascript:, data: and relative values are
 * shown as plain text instead.
 */
export function safeExternalUrl(value: unknown): string | null {
  if (typeof value !== 'string' || value.trim().length === 0) return null;
  try {
    const url = new URL(value.trim());
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    return url.toString();
  } catch {
    return null;
  }
}
