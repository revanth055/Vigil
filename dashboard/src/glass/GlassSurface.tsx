import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { GlassRenderer } from "./renderer";

const dprOf = () => Math.min(window.devicePixelRatio || 1, 2);

function sizeCanvas(cvs: HTMLCanvasElement, w: number, h: number, pad: number, dpr: number) {
  cvs.width = Math.ceil((w + pad * 2) * dpr);
  cvs.height = Math.ceil((h + pad * 2) * dpr);
  cvs.style.width = `${w + pad * 2}px`;
  cvs.style.height = `${h + pad * 2}px`;
  cvs.style.left = `${-pad}px`;
  cvs.style.top = `${-pad}px`;
}

/*
  A static glass slab that fills its parent (the parent needs position and isolation).
  variant 2 = recessed track, 3 = floating panel. Redraws only when the parent resizes.
*/
export function GlassSurface({ variant, radius, pad = 12 }: { variant: 2 | 3; radius: number; pad?: number }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const [ok, setOk] = useState(true);

  useEffect(() => {
    const cvs = ref.current;
    const host = cvs?.parentElement;
    const ctx = cvs?.getContext("2d");
    if (!cvs || !host || !ctx || !GlassRenderer.get()) {
      setOk(false);
      return;
    }
    const draw = () => {
      const r = GlassRenderer.get();
      if (!r) {
        setOk(false);
        return;
      }
      const w = host.clientWidth;
      const h = host.clientHeight;
      if (!w || !h) return;
      const dpr = dprOf();
      sizeCanvas(cvs, w, h, pad, dpr);
      r.draw(ctx, { canvasW: w + pad * 2, canvasH: h + pad * 2, dpr, shapeW: w, shapeH: h, radius, variant });
    };
    const ro = new ResizeObserver(draw);
    ro.observe(host);
    return () => ro.disconnect();
  }, [variant, radius, pad]);

  if (!ok) return <span className={`glass-surface-fallback glass-surface-v${variant}`} aria-hidden="true" />;
  return <canvas ref={ref} className="glass-surface" aria-hidden="true" />;
}

/*
  A glass lens that springs to whichever child matches `selector` and stretches along its
  direction of travel, like a drop of liquid sliding between stops.
*/
export function GlassLens({
  selector,
  watch,
  radius = -1,
  pad = 8
}: {
  selector: string;
  watch: unknown;
  radius?: number;
  pad?: number;
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  const fallbackRef = useRef<HTMLSpanElement>(null);
  const [ok, setOk] = useState(true);
  const api = useRef<{ measure: () => void } | null>(null);

  useEffect(() => {
    const cvs = ref.current;
    const host = (cvs ?? fallbackRef.current)?.parentElement;
    if (!host) return;
    const ctx = cvs?.getContext("2d") ?? null;
    const gl = ctx ? GlassRenderer.get() : null;
    if (cvs && !gl) setOk(false);

    const reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
    const s = { x: 0, y: 0, w: 0, h: 0, vx: 0, vy: 0, tx: 0, ty: 0, tw: 0, th: 0, hw: 0, hh: 0, dpr: 1, first: true, raf: 0, last: 0 };

    const draw = () => {
      const r = GlassRenderer.get();
      if (!ctx || !cvs || !r) return;
      r.draw(ctx, {
        canvasW: s.hw + pad * 2,
        canvasH: s.hh + pad * 2,
        dpr: s.dpr,
        center: [s.x - s.hw / 2, s.y - s.hh / 2],
        shapeW: s.w,
        shapeH: s.h,
        radius,
        stretch: [Math.max(-7, Math.min(7, s.vx * 0.012)), Math.max(-5, Math.min(5, s.vy * 0.012))],
        variant: 0
      });
    };

    const frame = (now: number) => {
      const dt = s.last ? Math.min((now - s.last) / 1000, 0.05) : 1 / 60;
      s.last = now;
      if (reduce.matches) {
        Object.assign(s, { x: s.tx, y: s.ty, w: s.tw, h: s.th, vx: 0, vy: 0 });
      } else {
        // Slightly under-damped so the lens overshoots a touch and settles.
        const ax = 300 * (s.tx - s.x) - 26 * s.vx;
        const ay = 300 * (s.ty - s.y) - 26 * s.vy;
        s.vx += ax * dt;
        s.vy += ay * dt;
        s.x += s.vx * dt;
        s.y += s.vy * dt;
        const k = 1 - Math.exp(-18 * dt);
        s.w += (s.tw - s.w) * k;
        s.h += (s.th - s.h) * k;
      }
      draw();
      const settled =
        Math.abs(s.tx - s.x) < 0.05 &&
        Math.abs(s.ty - s.y) < 0.05 &&
        Math.abs(s.vx) < 0.5 &&
        Math.abs(s.vy) < 0.5 &&
        Math.abs(s.tw - s.w) < 0.05 &&
        Math.abs(s.th - s.h) < 0.05;
      if (settled) {
        Object.assign(s, { x: s.tx, y: s.ty, w: s.tw, h: s.th, vx: 0, vy: 0, raf: 0, last: 0 });
        draw();
      } else {
        s.raf = requestAnimationFrame(frame);
      }
    };

    const measure = () => {
      const target = host.querySelector<HTMLElement>(selector);
      const hr = host.getBoundingClientRect();
      s.hw = host.clientWidth;
      s.hh = host.clientHeight;
      if (!target || !s.hw || !s.hh) return;
      const tr = target.getBoundingClientRect();
      s.tx = tr.left - hr.left + tr.width / 2;
      s.ty = tr.top - hr.top + tr.height / 2;
      s.tw = tr.width;
      s.th = tr.height;

      const fb = fallbackRef.current;
      if (fb) {
        fb.style.width = `${s.tw}px`;
        fb.style.height = `${s.th}px`;
        fb.style.transform = `translate(${s.tx - s.tw / 2}px, ${s.ty - s.th / 2}px)`;
        return;
      }
      if (!cvs || !gl) return;
      s.dpr = dprOf();
      const wantW = Math.ceil((s.hw + pad * 2) * s.dpr);
      const wantH = Math.ceil((s.hh + pad * 2) * s.dpr);
      if (cvs.width !== wantW || cvs.height !== wantH) sizeCanvas(cvs, s.hw, s.hh, pad, s.dpr);
      if (s.first) {
        Object.assign(s, { x: s.tx, y: s.ty, w: s.tw, h: s.th, first: false });
        draw();
        return;
      }
      if (!s.raf) s.raf = requestAnimationFrame(frame);
    };

    api.current = { measure };
    const ro = new ResizeObserver(() => {
      s.first = true;
      measure();
    });
    ro.observe(host);
    document.fonts?.ready.then(() => {
      s.first = true;
      measure();
    });
    return () => {
      ro.disconnect();
      if (s.raf) cancelAnimationFrame(s.raf);
      api.current = null;
    };
  }, [selector, radius, pad, ok]);

  useLayoutEffect(() => {
    api.current?.measure();
  }, [watch]);

  if (!ok) return <span ref={fallbackRef} className="glass-lens-fallback" aria-hidden="true" />;
  return <canvas ref={ref} className="glass-surface" aria-hidden="true" />;
}
