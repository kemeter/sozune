/** Relative time for a refresh-meta line. `null` gives an empty string so
 *  callers can bind it directly without guarding. */
export function timeAgo(d: Date | null): string {
  if (!d) {
    return '';
  }
  const s = Math.floor((Date.now() - d.getTime()) / 1000);
  if (s < 5) {
    return 'just now';
  }
  if (s < 60) {
    return `${s}s ago`;
  }
  return `${Math.floor(s / 60)}m ago`;
}

/** When a query last answered, success or failure: `null` before the first. */
export function lastAnswer(q: { dataUpdatedAt: number; errorUpdatedAt: number }): Date | null {
  const at = Math.max(q.dataUpdatedAt, q.errorUpdatedAt);
  return at ? new Date(at) : null;
}
