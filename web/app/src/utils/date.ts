/** True when `date` (any Date.parse format) lies in the past. */
export function isPast(date?: string | null): boolean {
  if (!date) return false;
  const ts = Date.parse(date);
  return !Number.isNaN(ts) && ts < Date.now();
}

/** Whole days until `date` (negative: past); null without a readable date. */
export function daysLeft(date?: string | null): number | null {
  const ts = date ? Date.parse(date) : NaN;
  return Number.isNaN(ts) ? null : Math.floor((ts - Date.now()) / 86400e3);
}
