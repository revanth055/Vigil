import { useEffect, useRef, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { GlassRenderer } from "./renderer";

type Variant = "primary" | "clear" | "quiet";

interface Props extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  children: ReactNode;
}

const PAD = 10; // room around the button for the shadow and the press bulge

/*
  A button whose surface is drawn by a WebGL2 shader: bevelled glass with a highlight that
  follows the pointer, a squash-and-spring on press, and a ripple from the click point.
  It renders only while something is changing, then stops.
*/
export function GlassButton({ variant = "clear", className = "", children, ...rest }: Props) {
  const btnRef = useRef<HTMLButtonElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [hasGl, setHasGl] = useState(true);

  useEffect(() => {
    const btn = btnRef.current;
    const cvs = canvasRef.current;
    const ctx = cvs?.getContext("2d");
    if (!btn || !cvs || !GlassRenderer.get() || !ctx) {
      setHasGl(false);
      return;
    }

    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
    const s = {
      w: 0,
      h: 0,
      dpr: 1,
      hover: 0,
      hoverT: 0,
      press: 0,
      pressV: 0,
      pressT: 0,
      px: 0,
      py: 0,
      pxT: 0,
      pyT: 0,
      rx: 0,
      ry: 0,
      rippleStart: -1,
      raf: 0,
      last: 0
    };

    const frame = (now: number) => {
      const dt = s.last ? Math.min((now - s.last) / 1000, 0.05) : 1 / 60;
      s.last = now;
      const instant = reduce.matches;
      const k = (rate: number) => (instant ? 1 : 1 - Math.exp(-rate * dt));

      s.hover += (s.hoverT - s.hover) * k(14);
      s.px += (s.pxT - s.px) * k(18);
      s.py += (s.pyT - s.py) * k(18);
      if (instant) {
        s.press = s.pressT;
        s.pressV = 0;
      } else {
        // Under-damped spring: a press squashes, the release overshoots a little and settles.
        const acc = -380 * (s.press - s.pressT) - 20 * s.pressV;
        s.pressV += acc * dt;
        s.press += s.pressV * dt;
      }

      let age = -1;
      if (s.rippleStart >= 0 && !instant) {
        age = (now - s.rippleStart) / 1000;
        if (age > 0.9) {
          s.rippleStart = -1;
          age = -1;
        }
      }

      const live = GlassRenderer.get();
      if (!live) {
        // Context lost mid-session: switch this button to its CSS look rather than going blank.
        s.raf = 0;
        setHasGl(false);
        return;
      }
      const appear = variant === "quiet" ? Math.min(1, Math.max(s.hover, s.press * 0.6, 0)) : 1;
      live.draw(ctx, {
        canvasW: s.w + PAD * 2,
        canvasH: s.h + PAD * 2,
        dpr: s.dpr,
        shapeW: s.w,
        shapeH: s.h,
        pointer: [s.px, s.py],
        hover: s.hover,
        press: s.press,
        appear,
        ripple: [s.rx, s.ry, age],
        variant: variant === "primary" ? 1 : 0,
        time: now / 1000
      });

      const settled =
        Math.abs(s.hover - s.hoverT) < 0.002 &&
        Math.abs(s.px - s.pxT) < 0.1 &&
        Math.abs(s.py - s.pyT) < 0.1 &&
        Math.abs(s.press - s.pressT) < 0.002 &&
        Math.abs(s.pressV) < 0.01 &&
        s.rippleStart < 0;
      if (settled) {
        s.raf = 0;
        s.last = 0;
      } else {
        s.raf = requestAnimationFrame(frame);
      }
    };

    const kick = () => {
      if (!s.raf) s.raf = requestAnimationFrame(frame);
    };

    const resize = () => {
      const r = btn.getBoundingClientRect();
      if (!r.width || !r.height) return;
      s.w = r.width;
      s.h = r.height;
      s.dpr = Math.min(window.devicePixelRatio || 1, 2);
      cvs.width = Math.ceil((s.w + PAD * 2) * s.dpr);
      cvs.height = Math.ceil((s.h + PAD * 2) * s.dpr);
      cvs.style.width = `${s.w + PAD * 2}px`;
      cvs.style.height = `${s.h + PAD * 2}px`;
      kick();
    };

    const local = (e: PointerEvent): [number, number] => {
      const r = btn.getBoundingClientRect();
      return [e.clientX - r.left - r.width / 2, e.clientY - r.top - r.height / 2];
    };

    const onEnter = (e: PointerEvent) => {
      if (btn.disabled) return;
      [s.pxT, s.pyT] = local(e);
      if (s.hover < 0.01) {
        s.px = s.pxT;
        s.py = s.pyT;
      }
      s.hoverT = 1;
      kick();
    };
    const onMove = (e: PointerEvent) => {
      [s.pxT, s.pyT] = local(e);
      kick();
    };
    const onLeave = () => {
      s.hoverT = btn.matches(":focus-visible") ? 0.7 : 0;
      s.pressT = 0;
      kick();
    };
    const onDown = (e: PointerEvent) => {
      if (btn.disabled) return;
      [s.rx, s.ry] = local(e);
      s.pressT = 1;
      kick();
    };
    const release = () => {
      if (s.pressT === 1) {
        s.pressT = 0;
        s.rippleStart = performance.now();
      }
      kick();
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.key === "Enter" || e.key === " ") && !e.repeat && !btn.disabled) {
        s.rx = 0;
        s.ry = 0;
        s.pressT = 1;
        kick();
      }
    };
    const onKeyUp = (e: KeyboardEvent) => {
      if (e.key === "Enter" || e.key === " ") release();
    };
    const onFocus = () => {
      if (btn.matches(":focus-visible")) {
        s.pxT = 0;
        s.pyT = 0;
        s.hoverT = Math.max(s.hoverT, 0.7);
        kick();
      }
    };
    const onBlur = () => {
      if (!btn.matches(":hover")) {
        s.hoverT = 0;
        kick();
      }
    };

    const ro = new ResizeObserver(resize);
    ro.observe(btn);
    btn.addEventListener("pointerenter", onEnter);
    btn.addEventListener("pointermove", onMove);
    btn.addEventListener("pointerleave", onLeave);
    btn.addEventListener("pointerdown", onDown);
    btn.addEventListener("pointerup", release);
    btn.addEventListener("keydown", onKeyDown);
    btn.addEventListener("keyup", onKeyUp);
    btn.addEventListener("focus", onFocus);
    btn.addEventListener("blur", onBlur);
    return () => {
      ro.disconnect();
      btn.removeEventListener("pointerenter", onEnter);
      btn.removeEventListener("pointermove", onMove);
      btn.removeEventListener("pointerleave", onLeave);
      btn.removeEventListener("pointerdown", onDown);
      btn.removeEventListener("pointerup", release);
      btn.removeEventListener("keydown", onKeyDown);
      btn.removeEventListener("keyup", onKeyUp);
      btn.removeEventListener("focus", onFocus);
      btn.removeEventListener("blur", onBlur);
      if (s.raf) cancelAnimationFrame(s.raf);
    };
  }, [variant]);

  return (
    <button
      ref={btnRef}
      className={`glass glass-${variant} ${hasGl ? "" : "glass-nogl"} ${className}`.trim()}
      {...rest}
    >
      <canvas ref={canvasRef} className="glass-canvas" aria-hidden="true" />
      <span className="glass-label">{children}</span>
    </button>
  );
}
