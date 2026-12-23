// Where the user last pressed (or, from the keyboard, the element they
// activated). Modals grow from here when they are not given an origin, and
// from the exact press point when given the element that was pressed.
const RECENT_MS = 1500;
let last: { x: number; y: number; t: number } | null = null;

if (typeof document !== 'undefined') {
  document.addEventListener('pointerdown', (e) => { last = { x: e.clientX, y: e.clientY, t: performance.now() }; }, true);
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const el = document.activeElement;
    if (!el || el === document.body) return;
    const r = el.getBoundingClientRect();
    last = { x: r.left + r.width / 2, y: r.top + r.height / 2, t: performance.now() };
  }, true);
}

/** The last press, if it was a moment ago. */
export function recentPress(): { x: number; y: number } | undefined {
  return last && performance.now() - last.t < RECENT_MS ? { x: last.x, y: last.y } : undefined;
}

/** The last press, if it was a moment ago and inside `r`. */
export function recentPressIn(r: { left: number; top: number; right: number; bottom: number }): { x: number; y: number } | undefined {
  const p = recentPress();
  return p && p.x >= r.left && p.x <= r.right && p.y >= r.top && p.y <= r.bottom ? p : undefined;
}
