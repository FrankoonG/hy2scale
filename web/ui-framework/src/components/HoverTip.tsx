import {
  cloneElement, createContext, isValidElement, useCallback, useContext, useEffect, useLayoutEffect, useRef, useState,
  type CSSProperties, type KeyboardEvent as ReactKeyboardEvent, type MutableRefObject, type ReactElement, type ReactNode, type Ref,
} from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion } from 'framer-motion';

/*
 * Hover overlays anchored to a control: HoverTip (a short label for an icon
 * button) and HoverCard (an interactive panel, and with `menu` every menu
 * behind a button). Both open after a delay and
 * grow out of the side of the control they belong to. Once one is open, a
 * neighbour opens at once and without the entrance (the row is "warm"),
 * so scanning a row of icons does not wait at every one.
 */

export type HoverSide = 'bottom' | 'top' | 'right' | 'left';

const OPEN_DELAY = 450;
// a control that only opens a menu does so soon
const MENU_DELAY = 150;
// a click this soon after hovering opened the menu meant to open it
const JUST_OPENED = 500;
// the label and the panels shown now: a new label shuts the last one at
// once, a new panel those of its depth and deeper (a panel opened from
// inside another leaves that one be)
const shown: { label: (() => void) | null; panels: ((() => void) | undefined)[] } = { label: null, panels: [] };
const Depth = createContext(0);
const WARM_FOR = 500;
let lastClosed = 0;
const warm = () => performance.now() - lastClosed < WARM_FOR;

interface Placed { style: CSSProperties; origin: string }

/** Centres the panel on the trigger's side, flips and clamps it into view. */
function place(trigger: DOMRect, w: number, h: number, side: HoverSide, gap: number): Placed {
  const vw = window.innerWidth, vh = window.innerHeight, pad = 8;
  let s = side;
  // beside the trigger, on the other side when only that has the room; on a
  // screen too narrow for either, under it
  if (s === 'right' || s === 'left') {
    const right = trigger.right + gap + w <= vw - pad, left = trigger.left - gap - w >= pad;
    if (!right && !left) s = 'bottom';
    else if (s === 'right' ? !right : !left) s = s === 'right' ? 'left' : 'right';
  }
  const below = vh - pad - (trigger.bottom + gap), above = trigger.top - gap - pad;
  // flip only to a side where it fits; when neither does, stay and be kept in view below
  if (s === 'bottom' && h > below && h <= above) s = 'top';
  else if (s === 'top' && h > above && h <= below) s = 'bottom';
  const clamp = (v: number, max: number) => Math.min(Math.max(v, pad), Math.max(pad, max - pad));
  let x: number, y: number;
  if (s === 'bottom' || s === 'top') {
    x = clamp(trigger.left + trigger.width / 2 - w / 2, vw - w);
    y = s === 'bottom' ? trigger.bottom + gap : trigger.top - gap - h;
    y = Math.max(pad, Math.min(y, vh - pad - h));
  } else {
    y = clamp(trigger.top + trigger.height / 2 - h / 2, vh - h);
    x = s === 'right' ? trigger.right + gap : trigger.left - gap - w;
  }
  const cx = trigger.left + trigger.width / 2 - x, cy = trigger.top + trigger.height / 2 - y;
  const origin = s === 'bottom' ? `${cx}px 0px` : s === 'top' ? `${cx}px ${h}px` : s === 'right' ? `0px ${cy}px` : `${w}px ${cy}px`;
  return { style: { left: Math.round(x), top: Math.round(y) }, origin };
}

function setRef<T>(ref: Ref<T> | undefined, value: T) {
  if (typeof ref === 'function') ref(value);
  else if (ref) (ref as MutableRefObject<T>).current = value;
}

/** Open/close timing shared by both overlays. */
function useHoverOpen(delay: number, closeDelay: number, disabled?: boolean, quick = true) {
  const [open, setOpen] = useState(false);
  const [instant, setInstant] = useState(false);
  const depth = useContext(Depth);
  const openedAt = useRef(0);
  const timer = useRef<number>();
  // hovering has opened the panel since the pointer came: clicks may then
  // open and shut it (before that a click is the control's own)
  const armed = useRef(false);
  const enter = useCallback(() => {
    if (disabled) return;
    window.clearTimeout(timer.current);
    if (open) return;
    // a label right after another opens at once; a panel always waits
    if (quick && warm()) { setInstant(true); setOpen(true); armed.current = true; return; }
    setInstant(false);
    timer.current = window.setTimeout(() => { setOpen(true); armed.current = true; }, delay);
  }, [delay, disabled, open, quick]);
  const leave = useCallback(() => {
    window.clearTimeout(timer.current);
    if (!open) { armed.current = false; return; }
    timer.current = window.setTimeout(() => { setOpen(false); armed.current = false; lastClosed = performance.now(); }, closeDelay);
  }, [closeDelay, open]);
  const close = useCallback(() => { window.clearTimeout(timer.current); if (open) lastClosed = performance.now(); setOpen(false); }, [open]);
  const show = useCallback(() => { window.clearTimeout(timer.current); setInstant(false); setOpen(true); }, []);
  // one panel at a time: opening shuts the one shown, without its delay
  useEffect(() => {
    if (!open) return;
    openedAt.current = performance.now();
    const shut = () => { window.clearTimeout(timer.current); armed.current = false; setOpen(false); };
    if (quick) {
      shown.label?.();
      shown.label = shut;
      return () => { if (shown.label === shut) shown.label = null; };
    }
    for (const other of shown.panels.splice(depth)) other?.();
    shown.panels[depth] = shut;
    return () => { if (shown.panels[depth] === shut) shown.panels[depth] = undefined; };
  }, [open, quick, depth]);
  // a dialog opening covers the controls: drop what is shown or pending
  useEffect(() => {
    const drop = () => { window.clearTimeout(timer.current); armed.current = false; setOpen(false); };
    window.addEventListener('hy-overlay-open', drop);
    return () => window.removeEventListener('hy-overlay-open', drop);
  }, []);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  useEffect(() => { if (disabled) setOpen(false); }, [disabled]);
  return { open, instant, enter, leave, close, show, armed, openedAt };
}

interface PanelProps {
  anchor: HTMLElement | null;
  side: HoverSide;
  gap: number;
  instant: boolean;
  className: string;
  role?: string;
  onEnter?: () => void;
  onLeave?: () => void;
  /** a press inside the panel or a panel opened from it */
  onPress?: () => void;
  /** a menu: the arrow keys move through it, Tab leaves it */
  menu?: boolean;
  /** opened from the keyboard: the first choice takes the focus */
  focusFirst?: boolean;
  onExit?: () => void;
  children: ReactNode;
}

const CHOICES = 'button:not(:disabled),input:not(:disabled),a[href]';

function Panel({ anchor, side, gap, instant, className, role, onEnter, onLeave, onPress, menu, focusFirst, onExit, children }: PanelProps) {
  const ref = useRef<HTMLDivElement>(null);
  const depth = useContext(Depth);
  const [placed, setPlaced] = useState<Placed | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!anchor || !el) return;
    const update = () => setPlaced(place(anchor.getBoundingClientRect(), el.offsetWidth, el.offsetHeight, side, gap));
    update();
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(update) : null;
    ro?.observe(el);
    window.addEventListener('resize', update);
    return () => { ro?.disconnect(); window.removeEventListener('resize', update); };
  }, [anchor, side, gap]);
  const ready = !!placed;
  useLayoutEffect(() => {
    if (ready && focusFirst) ref.current?.querySelector<HTMLElement>(CHOICES)?.focus();
  }, [ready, focusFirst]);
  const keys = (e: ReactKeyboardEvent) => {
    if (!ref.current?.contains(e.target as Node)) return; // from a panel opened inside
    if (e.key === 'Tab') { onExit?.(); return; }
    const list = [...ref.current.querySelectorAll<HTMLElement>(CHOICES)];
    const at = list.indexOf(document.activeElement as HTMLElement);
    const to = e.key === 'ArrowDown' ? at + 1 : e.key === 'ArrowUp' ? at - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? list.length - 1 : null;
    if (to === null || !list.length) return;
    e.preventDefault();
    list[(to + list.length) % list.length].focus();
  };
  const from = instant ? { opacity: 1, scale: 1 } : { opacity: 0, scale: 0.85 };
  return (
    <motion.div ref={ref} role={role} className={className}
      style={{ position: 'fixed', ...(placed?.style ?? { left: -9999, top: -9999 }), transformOrigin: placed?.origin, visibility: placed ? 'visible' : 'hidden' }}
      initial={from} animate={{ opacity: 1, scale: 1 }} exit={{ opacity: 0, scale: 0.9, transition: { duration: 0.1 } }}
      transition={{ scale: { duration: 0.22, ease: [0.16, 1, 0.3, 1] }, opacity: { duration: 0.14 } }}
      onMouseEnter={onEnter} onMouseLeave={onLeave} onPointerDownCapture={onPress} onKeyDown={menu ? keys : undefined}>
      <Depth.Provider value={depth + 1}>{children}</Depth.Provider>
    </motion.div>
  );
}

type Child = ReactElement<Record<string, unknown>> & { ref?: Ref<HTMLElement> };

/** Wires the overlay's handlers and ref into a single child element. */
function useTrigger(child: Child, on: {
  enter: () => void; leave: () => void; press?: () => void; click?: (e: MouseEvent) => void;
  /** set for a menu's button: only Enter and Space open it, not the focus alone */
  menu?: { open: boolean };
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const props = child.props;
  const call = (name: string, e: unknown) => { const f = props[name]; if (typeof f === 'function') f(e); };
  const element = cloneElement(child, {
    ref: (el: HTMLElement | null) => { setAnchor(el); setRef(child.ref, el); },
    onMouseEnter: (e: unknown) => { call('onMouseEnter', e); on.enter(); },
    onMouseLeave: (e: unknown) => { call('onMouseLeave', e); on.leave(); },
    onFocus: (e: unknown) => { call('onFocus', e); if (!on.menu && (e as { target: Element }).target.matches?.(':focus-visible')) on.enter(); },
    onBlur: (e: unknown) => { call('onBlur', e); if (!on.menu && !(e as { currentTarget: Element }).currentTarget.matches(':hover')) on.leave(); },
    onMouseDown: (e: unknown) => { call('onMouseDown', e); on.press?.(); },
    onClick: (e: unknown) => { call('onClick', e); on.click?.(e as MouseEvent); },
    ...(on.menu && {
      'aria-haspopup': 'menu', 'aria-expanded': on.menu.open,
      // a finger's mousedown comes only after it is lifted
      onPointerDown: (e: unknown) => { call('onPointerDown', e); on.press?.(); },
    }),
  });
  return { element, anchor };
}

export interface HoverTipProps {
  /** The label; nothing shows when empty. */
  label: ReactNode;
  /** A single element (a button) that takes a ref. */
  children: ReactElement;
  side?: HoverSide;
  delay?: number;
  disabled?: boolean;
  /**
   * An interactive panel shown instead of the label (as HoverCard does).
   * Switching between label and panel keeps the control itself: a button
   * that sometimes has a menu is not rebuilt when it gains or loses it.
   */
  card?: (close: () => void) => ReactNode;
  cardClassName?: string;
}

/** A short label shown after hovering (or keyboard focus) on a control, or a panel with `card`. */
export function HoverTip({ label, children, side = 'bottom', delay = OPEN_DELAY, disabled, card, cardClassName }: HoverTipProps) {
  const h = useHoverOpen(delay, card ? 180 : 0, disabled || (!label && !card), !card);
  const { element, anchor } = useTrigger(children as Child, card
    ? { enter: h.enter, leave: h.leave, click: h.close }
    : { enter: h.enter, leave: h.leave, press: h.close });
  useEffect(() => {
    if (!h.open) return;
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') h.close(); };
    window.addEventListener('keydown', esc);
    return () => window.removeEventListener('keydown', esc);
  }, [h.open, h.close]);
  return (
    <>
      {isValidElement(children) ? element : children}
      {createPortal(
        <AnimatePresence>
          {h.open && card && (
            <Panel anchor={anchor} side={side} gap={8} instant={h.instant} className={['hy-hovercard', cardClassName].filter(Boolean).join(' ')}
              onEnter={h.enter} onLeave={h.leave}>{card(h.close)}</Panel>
          )}
          {h.open && !card && label && (
            <Panel anchor={anchor} side={side} gap={6} instant={h.instant} className="hy-hovertip" role="tooltip">{label}</Panel>
          )}
        </AnimatePresence>,
        document.body,
      )}
    </>
  );
}

export interface HoverCardProps {
  /** The panel; it may hold controls. Gets close() to shut after a choice. */
  content: ReactNode | ((close: () => void) => ReactNode);
  children: ReactElement;
  side?: HoverSide;
  delay?: number;
  disabled?: boolean;
  className?: string;
  /** once hovering has brought the panel up, a click on the control shuts
   *  it when open and opens it when shut; before that a click is only the
   *  control's own (otherwise a click only shuts the panel) */
  clickToggles?: boolean;
  /** a click on the control leaves the panel as it is (a control that
   *  steps through the choices the panel lists) */
  clickKeeps?: boolean;
  /** the control only opens this panel (a "more" button, a picker): it
   *  opens sooner, and a click, a tap or Enter opens it at once; another
   *  click, a press elsewhere, Escape or Tab shuts it */
  menu?: boolean;
}

/** An interactive panel opened by hovering a control; it stays open while the pointer is on either. */
export function HoverCard({ content, children, side = 'bottom', menu, delay = menu ? MENU_DELAY : OPEN_DELAY, disabled, className, clickToggles, clickKeeps }: HoverCardProps) {
  const h = useHoverOpen(delay, 180, disabled, false);
  const depth = useContext(Depth);
  const [byKey, setByKey] = useState(false);
  const pressed = useRef(0);
  const press = () => { pressed.current = performance.now(); };
  const menuClick = (e: MouseEvent) => {
    setByKey(e.detail === 0);
    if (!h.open) h.show();
    else if (performance.now() - h.openedAt.current > JUST_OPENED) h.close();
  };
  // a click on the control itself does its own thing: the panel goes
  const { element, anchor } = useTrigger(children as Child, {
    enter: h.enter, leave: h.leave, press, menu: menu ? { open: h.open } : undefined,
    // with clickToggles a click opens or shuts the panel once hovering has
    // brought it up; before that the click is only the control's own
    click: menu ? menuClick : clickKeeps ? undefined : clickToggles ? () => { if (h.open) h.close(); else if (h.armed.current) h.show(); } : h.close,
  });
  const { open, close } = h;
  useEffect(() => { if (!open) setByKey(false); }, [open]);
  useEffect(() => {
    if (!open) return;
    // Escape shuts the innermost panel only
    const esc = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || shown.panels.slice(depth + 1).some(Boolean)) return;
      close();
      if (byKey) anchor?.focus();
    };
    // React tells of a press in the panel, or in one opened from it, after
    // the window hears of it
    const away = () => {
      const at = performance.now();
      window.setTimeout(() => { if (pressed.current < at) close(); });
    };
    window.addEventListener('keydown', esc);
    if (menu) window.addEventListener('pointerdown', away, true);
    return () => { window.removeEventListener('keydown', esc); window.removeEventListener('pointerdown', away, true); };
  }, [open, close, menu, byKey, anchor, depth]);
  return (
    <>
      {element}
      {createPortal(
        <AnimatePresence>
          {h.open && (
            <Panel anchor={anchor} side={side} gap={8} instant={h.instant} className={['hy-hovercard', className].filter(Boolean).join(' ')}
              onEnter={h.enter} onLeave={h.leave} onPress={press} menu={menu} role={menu ? 'menu' : undefined}
              focusFirst={byKey} onExit={() => { h.close(); anchor?.focus(); }}>
              {typeof content === 'function' ? content(h.close) : content}
            </Panel>
          )}
        </AnimatePresence>,
        document.body,
      )}
    </>
  );
}

/** The element's own text already says it, in full. */
function saysItself(el: HTMLElement, text: string) {
  if (!(el.innerText ?? '').replace(/\s+/g, ' ').includes(text.replace(/\s+/g, ' ').trim())) return false;
  const cut = (x: Element) => x.scrollWidth > x.clientWidth + 1 && getComputedStyle(x).overflowX !== 'visible';
  for (let x: Element | null = el, n = 0; x && n < 3; x = x.parentElement, n++) if (cut(x)) return false;
  return ![...el.querySelectorAll('*')].some(cut);
}

interface Held { el: HTMLElement; text: string; named: boolean; open: boolean }

/**
 * Shows every `title` in the document as a HoverTip shows its label, in
 * place of the browser's own tooltip. Mount it once. The attribute is away
 * from its element only while the pointer (or the focus) is on it.
 */
export function TitleTips() {
  const [tip, setTip] = useState<{ el: HTMLElement; text: string; instant: boolean } | null>(null);
  useEffect(() => {
    let cur: Held | null = null;
    let timer = 0, watch = 0;
    const seen = new MutationObserver(() => {
      const text = cur?.el.getAttribute('title');
      if (!cur || !text) return; // the change is our own
      cur.el.removeAttribute('title');
      cur.text = text;
      if (cur.named) cur.el.setAttribute('aria-label', text);
      if (cur.open) setTip((v) => v && { ...v, text });
    });
    const hide = () => {
      window.clearTimeout(timer);
      if (!cur?.open) return;
      cur.open = false;
      lastClosed = performance.now();
      if (shown.label === hide) shown.label = null;
      setTip(null);
    };
    const release = () => {
      if (!cur) return;
      hide();
      seen.disconnect();
      window.clearInterval(watch);
      if (!cur.el.hasAttribute('title')) cur.el.setAttribute('title', cur.text);
      if (cur.named) cur.el.removeAttribute('aria-label');
      cur = null;
    };
    const take = (el: HTMLElement) => {
      const text = el.getAttribute('title') || '';
      const mine: Held = { el, text, named: !el.hasAttribute('aria-label') && !el.textContent?.trim(), open: false };
      cur = mine;
      el.removeAttribute('title');
      if (mine.named) el.setAttribute('aria-label', text);
      seen.observe(el, { attributes: true, attributeFilter: ['title'] });
      watch = window.setInterval(() => { if (!el.isConnected) release(); }, 300);
      const instant = warm();
      timer = window.setTimeout(() => {
        if (cur !== mine || saysItself(el, mine.text)) return;
        shown.label?.();
        shown.label = hide;
        mine.open = true;
        setTip({ el, text: mine.text, instant });
      }, instant ? 0 : OPEN_DELAY);
    };
    const at = (target: EventTarget | null) => {
      const from = target instanceof Element ? target : null;
      const el = from?.closest<HTMLElement>('[title]:not([title=""])') ?? null;
      // still on the one held: an outer title does not take over
      if (cur && from && cur.el.contains(from) && (!el || !cur.el.contains(el))) return;
      release();
      if (el instanceof HTMLElement && el.tagName !== 'IFRAME') take(el);
    };
    const over = (e: PointerEvent) => { if (e.pointerType !== 'touch') at(e.target); };
    const focus = (e: FocusEvent) => { if (e.target instanceof Element && e.target.matches(':focus-visible') && e.target.matches('[title]')) at(e.target); };
    const blur = (e: FocusEvent) => { if (cur && e.target === cur.el && !cur.el.matches(':hover')) release(); };
    const esc = (e: KeyboardEvent) => { if (e.key === 'Escape') hide(); };
    const root = document.documentElement;
    document.addEventListener('pointerover', over);
    root.addEventListener('pointerleave', release);
    document.addEventListener('pointerdown', hide, true);
    document.addEventListener('focusin', focus);
    document.addEventListener('focusout', blur);
    window.addEventListener('keydown', esc);
    window.addEventListener('hy-overlay-open', hide);
    return () => {
      release();
      document.removeEventListener('pointerover', over);
      root.removeEventListener('pointerleave', release);
      document.removeEventListener('pointerdown', hide, true);
      document.removeEventListener('focusin', focus);
      document.removeEventListener('focusout', blur);
      window.removeEventListener('keydown', esc);
      window.removeEventListener('hy-overlay-open', hide);
    };
  }, []);
  return createPortal(
    <AnimatePresence>
      {tip && (
        <Panel key="title" anchor={tip.el} side={tip.el.closest('.con-panel,.hy-sidebar') ? 'right' : 'bottom'} gap={6} instant={tip.instant}
          className="hy-hovertip hy-titletip" role="tooltip">{tip.text}</Panel>
      )}
    </AnimatePresence>,
    document.body,
  );
}
