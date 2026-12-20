/*
  One WebGL2 context renders every glass surface. Browsers cap live WebGL contexts per page,
  so each surface owns a plain 2D canvas and copies its frame out of this shared one.
*/

const VERT = `#version 300 es
in vec2 aPos;
out vec2 vUv;
void main() {
  vUv = aPos * 0.5 + 0.5;
  gl_Position = vec4(aPos, 0.0, 1.0);
}`;

/*
  Note: never pow() a value that can be negative. GLSL leaves it undefined; desktop GPUs
  (ANGLE on Direct3D) return NaN, which blanks the whole surface. Use sq() instead.
*/
const FRAG = `#version 300 es
precision highp float;
in vec2 vUv;
out vec4 outColor;

uniform vec2 uCanvas;   // canvas size in CSS px
uniform vec2 uCenter;   // shape centre, CSS px from the canvas centre, y down
uniform vec2 uHalf;     // shape half-size in CSS px
uniform float uRadius;  // corner radius in CSS px; negative = pill
uniform vec2 uStretch;  // velocity stretch in CSS px (liquid lens)
uniform vec2 uPointer;  // pointer in CSS px from the shape centre, y down
uniform float uHover;
uniform float uPress;
uniform float uAppear;
uniform float uTime;
uniform vec3 uRipple;   // centre xy in CSS px, age in seconds (negative = none)
uniform int uVariant;   // 0 clear, 1 tinted metal, 2 recessed track, 3 floating panel
uniform vec3 uTint;

float sq(float x) { return x * x; }

float sdRound(vec2 p, vec2 b, float r) {
  vec2 q = abs(p) - b + r;
  return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}

void main() {
  vec2 p = (vUv - 0.5) * uCanvas;
  p.y = -p.y;
  p -= uCenter;

  // Morph: squash on press, stretch along motion, lean toward the pointer, grow in from it.
  vec2 b = uHalf * vec2(1.0 + 0.025 * uPress, 1.0 - 0.07 * uPress);
  b += abs(uStretch);
  b.y -= min(abs(uStretch.x) * 0.25, b.y * 0.2);
  b.x -= min(abs(uStretch.y) * 0.25, b.x * 0.2);
  b *= mix(0.82, 1.0, uAppear);
  vec2 c = uPointer * (0.03 * uHover + 0.35 * (1.0 - uAppear));
  vec2 q = p - c;
  float r = uRadius < 0.0 ? min(b.x, b.y) : min(uRadius, min(b.x, b.y));
  float d = sdRound(q, b, r);
  float fw = max(fwidth(d), 1e-3);
  float inside = 1.0 - smoothstep(-fw, fw, d);

  float shadowAmt = uVariant == 2 ? 0.0 : (uVariant == 3 ? 0.07 : mix(0.12, 0.07, uPress));
  float ds = sdRound(q - vec2(0.0, 2.0 + 1.5 * (1.0 - uPress)), b, r);
  float shadow = (1.0 - smoothstep(-2.0, uVariant == 3 ? 14.0 : 7.0, ds)) * shadowAmt * uAppear;

  // Lens normal: a rounded bevel that tilts toward the edge.
  vec2 e = vec2(0.5, 0.0);
  vec2 g = vec2(sdRound(q + e.xy, b, r) - sdRound(q - e.xy, b, r),
                sdRound(q + e.yx, b, r) - sdRound(q - e.yx, b, r));
  g /= max(length(g), 1e-4);
  float bevelW = min(9.0, max(r, 4.0));
  float bevel = clamp(-d / bevelW, 0.0, 1.0);
  float h = sqrt(max(1.0 - sq(1.0 - bevel), 0.0));
  vec3 n = normalize(vec3(g * (1.0 - h) * 1.8, h + 0.05));

  if (uRipple.z >= 0.0) {
    vec2 rp = q - uRipple.xy;
    float rd = length(rp);
    float ring = exp(-sq((rd - uRipple.z * 260.0) / 7.0)) * exp(-uRipple.z * 5.0);
    n = normalize(n + vec3(rp / max(rd, 1e-3) * ring * 0.7, 0.0));
  }

  vec2 lp = mix(vec2(-0.45, -0.75), clamp(uPointer / uHalf, -1.0, 1.0) * vec2(0.6, 0.8), uHover * 0.6);
  vec3 L = normalize(vec3(lp, 0.85));
  float spec = pow(max(dot(reflect(-L, n), vec3(0.0, 0.0, 1.0)), 0.0), 60.0);
  float fres = pow(max(1.0 - n.z, 0.0), 2.2);
  float top = clamp(0.5 - q.y / (2.0 * b.y), 0.0, 1.0);
  vec2 dp = q - uPointer;
  float glow = exp(-dot(dp, dp) / (2.0 * sq(max(b.y * 1.6, 14.0)))) * uHover;

  vec3 col;
  float a;
  if (uVariant == 1) {
    col = uTint * (0.78 + 0.42 * top);
    float rim = exp(-sq((d + 1.6) / 1.3));
    vec3 irid = 0.5 + 0.5 * cos(6.2831 * (vec3(0.0, 0.33, 0.67) + q.x / (2.0 * b.x) * 0.6 + uTime * 0.05));
    col = mix(col, mix(vec3(0.82, 0.88, 0.98), irid, 0.14), rim * 0.45);
    col += vec3(0.55, 0.68, 0.95) * fres * 0.35;
    col += spec * 0.85 + glow * 0.16;
    col += vec3(0.45, 0.6, 0.95) * pow(1.0 - bevel, 4.0) * smoothstep(0.0, b.y, q.y) * 0.4;
    a = 1.0;
  } else if (uVariant == 2) {
    // Recessed track: a shallow groove, shaded at the top edge, lit along the bottom.
    col = vec3(0.935);
    col -= vec3(0.07) * (1.0 - bevel) * smoothstep(0.2 * b.y, -b.y, q.y);
    col += vec3(0.05) * (1.0 - bevel) * smoothstep(0.2 * b.y, b.y, q.y);
    col -= vec3(0.18) * exp(-sq((d + 0.5) / 0.6)) * 0.4;
    a = 1.0;
  } else if (uVariant == 3) {
    // Floating panel: a pale slab, faint rim, highlight along the top edge.
    col = vec3(0.968 + 0.018 * top);
    col -= vec3(0.10, 0.095, 0.09) * fres * 0.5;
    col -= vec3(0.22) * exp(-sq((d + 0.5) / 0.6)) * 0.35;
    col += vec3(0.04) * exp(-sq((d + 2.5) / 1.2)) * smoothstep(0.0, -b.y, q.y);
    col.b += 0.04 * exp(-sq((d + 3.0) / 1.0));
    col += spec * 0.25;
    a = 0.96;
  } else {
    col = vec3(0.955 + 0.045 * top);
    col -= vec3(0.16, 0.15, 0.14) * fres * 0.75;
    col -= vec3(0.25) * exp(-sq((d + 0.6) / 0.7)) * 0.5;
    col.r += 0.08 * exp(-sq((d + 2.0) / 0.9));
    col.b += 0.10 * exp(-sq((d + 3.2) / 0.9));
    col += spec * 0.7 + glow * 0.05;
    a = mix(0.78, 1.0, fres);
  }
  a *= uAppear;
  vec4 body = vec4(clamp(col, 0.0, 1.0) * a, a) * inside;
  outColor = body + vec4(0.0, 0.0, 0.0, shadow) * (1.0 - inside);
}`;

export interface GlassFrame {
  canvasW: number; // CSS px
  canvasH: number;
  dpr: number;
  center?: [number, number];
  shapeW: number;
  shapeH: number;
  radius?: number; // negative = pill
  stretch?: [number, number];
  pointer?: [number, number];
  hover?: number;
  press?: number;
  appear?: number;
  ripple?: [number, number, number];
  variant: 0 | 1 | 2 | 3;
  tint?: [number, number, number];
  time?: number;
}

const UNIFORMS = [
  "uCanvas",
  "uCenter",
  "uHalf",
  "uRadius",
  "uStretch",
  "uPointer",
  "uHover",
  "uPress",
  "uAppear",
  "uTime",
  "uRipple",
  "uVariant",
  "uTint"
] as const;

const NAVY: [number, number, number] = [0x1b / 255, 0x36 / 255, 0x5d / 255];

export class GlassRenderer {
  private static instance: GlassRenderer | null | undefined;

  static get(): GlassRenderer | null {
    if (GlassRenderer.instance === undefined) {
      try {
        GlassRenderer.instance = new GlassRenderer();
      } catch (err) {
        console.warn("[vigil] glass disabled, using CSS buttons:", err);
        GlassRenderer.instance = null;
      }
    }
    return GlassRenderer.instance;
  }

  private canvas: HTMLCanvasElement;
  private gl: WebGL2RenderingContext;
  private loc = {} as Record<(typeof UNIFORMS)[number], WebGLUniformLocation | null>;

  private constructor() {
    this.canvas = document.createElement("canvas");
    const gl = this.canvas.getContext("webgl2", {
      alpha: true,
      premultipliedAlpha: true,
      antialias: false,
      preserveDrawingBuffer: true
    });
    if (!gl) throw new Error("WebGL2 unavailable");
    this.gl = gl;

    const prog = gl.createProgram()!;
    for (const [type, src] of [
      [gl.VERTEX_SHADER, VERT],
      [gl.FRAGMENT_SHADER, FRAG]
    ] as const) {
      const sh = gl.createShader(type)!;
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      if (!gl.getShaderParameter(sh, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(sh) ?? "shader");
      gl.attachShader(prog, sh);
    }
    gl.linkProgram(prog);
    if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(prog) ?? "link");
    gl.useProgram(prog);

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
    const aPos = gl.getAttribLocation(prog, "aPos");
    gl.enableVertexAttribArray(aPos);
    gl.vertexAttribPointer(aPos, 2, gl.FLOAT, false, 0, 0);

    for (const name of UNIFORMS) this.loc[name] = gl.getUniformLocation(prog, name);
    this.selfTest();

    this.canvas.addEventListener("webglcontextlost", () => {
      GlassRenderer.instance = null;
    });
  }

  /* Render one primary and one clear frame and read the centre back. If a driver produces an
     empty or non-finite result, refuse to run so callers fall back to CSS. */
  private selfTest() {
    const gl = this.gl;
    for (const variant of [1, 0] as const) {
      this.render({ canvasW: 48, canvasH: 32, dpr: 1, shapeW: 40, shapeH: 24, variant });
      const px = new Uint8Array(4);
      gl.readPixels(24, 16, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
      if (px[3] < 128) throw new Error(`self-test failed for variant ${variant}: alpha ${px[3]}`);
    }
  }

  private render(f: GlassFrame): [number, number] {
    const { gl, loc } = this;
    const W = Math.ceil(f.canvasW * f.dpr);
    const H = Math.ceil(f.canvasH * f.dpr);
    if (this.canvas.width < W) this.canvas.width = W;
    if (this.canvas.height < H) this.canvas.height = H;

    gl.viewport(0, 0, W, H);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    const center = f.center ?? [0, 0];
    const stretch = f.stretch ?? [0, 0];
    const pointer = f.pointer ?? [0, 0];
    const ripple = f.ripple ?? [0, 0, -1];
    const tint = f.tint ?? NAVY;
    gl.uniform2f(loc.uCanvas, f.canvasW, f.canvasH);
    gl.uniform2f(loc.uCenter, center[0], center[1]);
    gl.uniform2f(loc.uHalf, f.shapeW / 2, f.shapeH / 2);
    gl.uniform1f(loc.uRadius, f.radius ?? -1);
    gl.uniform2f(loc.uStretch, stretch[0], stretch[1]);
    gl.uniform2f(loc.uPointer, pointer[0], pointer[1]);
    gl.uniform1f(loc.uHover, f.hover ?? 0);
    gl.uniform1f(loc.uPress, f.press ?? 0);
    gl.uniform1f(loc.uAppear, f.appear ?? 1);
    gl.uniform1f(loc.uTime, f.time ?? 0);
    gl.uniform3f(loc.uRipple, ripple[0], ripple[1], ripple[2]);
    gl.uniform1i(loc.uVariant, f.variant);
    gl.uniform3f(loc.uTint, tint[0], tint[1], tint[2]);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    return [W, H];
  }

  draw(target: CanvasRenderingContext2D, f: GlassFrame) {
    const [W, H] = this.render(f);
    target.clearRect(0, 0, target.canvas.width, target.canvas.height);
    // GL draws from the bottom-left corner of its canvas.
    target.drawImage(this.canvas, 0, this.canvas.height - H, W, H, 0, 0, W, H);
  }
}
