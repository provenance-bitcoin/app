"use strict";
(function () {
  const FRAG = `#version 300 es
precision highp float;
uniform vec2 u_res; uniform float u_t, u_speed, u_zoom, u_wA, u_wB, u_light, u_fill;
uniform int u_style;
uniform vec4 P[33]; uniform float A[33];
out vec4 fragColor;
const float TAU = 6.2831853;
const vec3 GOLD = vec3(.949,.639,.227), GOLDHI = vec3(1.,.839,.549), GOLDLO = vec3(.541,.353,.078);
const vec3 PEARL = vec3(.945,.929,.894), BGC = vec3(.027,.035,.047), DEEP = vec3(.165,.094,.020);
float wv(int off, int n, vec2 p, float tt) {
  float s = 0.;
  for (int i = 0; i < 7; i++) { if (i >= n) break; vec4 q = P[off + i]; s += A[off + i] * sin(q.x * p.x + q.y * p.y + q.z + q.w * tt); }
  return s;
}
vec3 ramp(float t) {
  t = clamp(t, 0., 1.);
  if (t < .16) return mix(BGC, DEEP, t / .16);
  if (t < .36) return mix(DEEP, GOLDLO, (t - .16) / .20);
  if (t < .58) return mix(GOLDLO, GOLD, (t - .36) / .22);
  if (t < .80) return mix(GOLD, GOLDHI, (t - .58) / .22);
  return mix(GOLDHI, PEARL, (t - .80) / .20);
}
vec3 metal(vec3 n, float rot, out float env) {
  float rx = 2. * n.z * n.x, ry = 2. * n.z * n.y, rz = 2. * n.z * n.z - 1.;
  float c = cos(rot), s = sin(rot);
  float x = c * rx - s * ry, y = s * rx + c * ry;
  env = .06 + .22 * (y * .5 + .5)
      + .90 * exp(-(pow((x + .55) / .42, 2.) + pow((y + .55) / .42, 2.)))
      + .75 * exp(-(pow((x - .62) / .30, 2.) + pow((y - .35) / .30, 2.)))
      + .55 * exp(-(pow((x - .05) / .22, 2.) + pow((y - .80) / .22, 2.)))
      + .35 * pow(clamp(rz, 0., 1.), 3.);
  env = max(env, 1e-4);
  env = pow(env, 1.6) * 1.1;
  float fres = pow(1. - clamp(n.z, 0., 1.), 2.);
  return ramp(env * .92 + .2 * fres);
}
float liquidH(vec2 p, float tt) {
  vec2 a = p + u_wA * vec2(wv(0, 5, p, tt), wv(5, 5, p, tt));
  vec2 q = a + u_wB * vec2(wv(10, 5, a, tt), wv(15, 5, a, tt));
  float f = wv(20, 7, q, tt);
  return (f + .45 * sin(5. * f + 1.3) + .15 * wv(27, 6, q * 1.5, tt)) * .5;
}
float marbleF(vec2 p, float tt) {
  vec2 a = p + u_wA * vec2(wv(0, 5, p, tt), wv(5, 5, p, tt));
  vec2 q = a + u_wB * 1.2 * vec2(wv(10, 5, a, tt), wv(15, 5, a, tt));
  return wv(20, 7, q, tt) * 3.2 + wv(27, 6, q, tt) * 1.5;
}
vec3 liquidCol(vec2 uv, float tt) {
  const float e = .0015;
  float h0 = liquidH(uv * u_zoom, tt);
  float hx = liquidH((uv + vec2(e, 0.)) * u_zoom, tt);
  float hy = liquidH((uv + vec2(0., e)) * u_zoom, tt);
  vec2 g = vec2(hx - h0, hy - h0) / e * 5.5;
  vec3 n = normalize(vec3(-g, 1.));
  float env; vec3 col = metal(n, u_light, env);
  vec3 L = normalize(vec3(-.45, -.55, .70));
  vec3 hv = normalize(L + vec3(0., 0., 1.));
  col += pow(clamp(dot(n, hv), 0., 1.), 140.) * PEARL * .9;
  return col;
}
float veinH(vec2 p, float tt) {
  float v = 1. - abs(sin(marbleF(p, tt)));
  v = max(v, 1e-4);
  return pow(v, 38.) * .8 + pow(v, 9.) * .35;
}
vec3 marbleCol(vec2 uv, float tt) {
  const float e = .0016; float z = u_zoom * 1.15;
  float f = marbleF(uv * z, tt);
  float vein = max(1. - abs(sin(f)), 1e-4);
  float core = pow(vein, 38.), body = pow(vein, 9.);
  float h0 = veinH(uv * z, tt), hx = veinH((uv + vec2(e, 0.)) * z, tt), hy = veinH((uv + vec2(0., e)) * z, tt);
  vec2 g = vec2(hx - h0, hy - h0) / e * 2.4;
  vec3 n = normalize(vec3(-g, 1.));
  float env; vec3 met = metal(n, u_light, env);
  vec3 col = BGC * .8 + body * body * GOLDLO * .28 + met * core * 1.4 + core * GOLDHI * .5;
  col += ramp(.3 + .5 * body) * pow(body, 3.) * .35;
  return col;
}
vec3 finish(vec3 c, vec2 pix) {
  vec2 q = pix / u_res;
  float d = length(vec2((q.x - .5) * 1.25, q.y - .5));
  float lum = dot(c, vec3(.3333));
  c += GOLDHI * pow(max(lum - .6, 0.), 1.5) * .18;
  c *= 1. - .6 * pow(clamp(d * 1.25, 0., 1.), 2.2);
  c = 1. - exp(-c * 1.45);
  return c / (1. - exp(-1.45));
}
float hash(vec2 p) { return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453); }
void main() {
  vec2 pix = vec2(gl_FragCoord.x, u_res.y - gl_FragCoord.y);
  float ar = u_res.x / u_res.y;
  vec2 uv = vec2((pix.x / u_res.x - .5) * ar, pix.y / u_res.y - .5);
  float tt = TAU * u_t * u_speed;
  vec3 c = u_style == 1 ? marbleCol(uv, tt) : liquidCol(uv, tt);
  c = finish(c, pix);
  if (u_fill < 0.999) {
    float x = pix.x / u_res.x;
    float edge = u_fill + (hash(vec2(floor(pix.y * .5), 3.)) - .5) * .004;
    float m = smoothstep(edge + .004, edge - .004, x);
    float wob = .006 * sin(pix.y / u_res.y * 9. + u_t * TAU * 2.) + .004 * sin(pix.y / u_res.y * 23. - u_t * TAU * 3.);
    m = smoothstep(u_fill + wob + .004, u_fill + wob - .004, x);
    vec3 vessel = vec3(.055, .06, .07);
    c = mix(vessel, c, m);
    c += exp(-abs(x - (u_fill + wob)) * 90.) * .22 * step(.001, u_fill);
    c += step(.996, fract(x * 10.)) * .05;
  }
  float lm = dot(c, vec3(.3333));
  float gn = (hash(pix + fract(u_t * 17.) * 91.) + hash(pix * 1.37 + 7. + fract(u_t * 13.) * 53.) - 1.) * .039 * (.4 + lm * .6);
  c += gn;
  fragColor = vec4(clamp(c, 0., 1.), 1.);
}`;

  function mulberry32(a) {
    return () => { a |= 0; a = a + 0x6D2B79F5 | 0; let t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; };
  }

  function makeParams(seed, detail) {
    const rnd = mulberry32(seed * 2654435761 >>> 0), U = (a, b) => a + (b - a) * rnd();
    const P = new Float32Array(33 * 4), A = new Float32Array(33);
    let at = 0;
    const waves = (n, kmin, kmax) => {
      let sum = 0; const amps = [];
      for (let i = 0; i < n; i++) { amps.push(1 / (1 + .5 * i)); sum += amps[i]; }
      for (let i = 0; i < n; i++) {
        const a = U(0, Math.PI * 2), k = U(kmin, kmax);
        P.set([k * Math.cos(a), k * Math.sin(a), U(0, Math.PI * 2), rnd() < .5 ? -1 : 1], (at + i) * 4);
        A[at + i] = amps[i] / sum;
      }
      at += n;
    };
    const light = U(0, Math.PI * 2), zoom = U(1.9, 2.8) / detail;
    waves(5, 2.2, 5); waves(5, 2.2, 5); waves(5, 2.2, 5); waves(5, 2.2, 5); waves(7, 1.2, 3.4); waves(6, 1.5, 4);
    return { P, A, light, zoom, wA: U(.5, .9), wB: U(.35, .7) };
  }

  function mount(canvas, opts) {
    const o = Object.assign({ style: "liquid", seed: 7, scale: 1, fill: 1, loop: 14, speed: 1 }, opts || {});
    const gl = canvas.getContext("webgl2", { antialias: false, alpha: false, powerPreference: "low-power" });
    if (!gl) return null;
    const sh = (t, s) => { const x = gl.createShader(t); gl.shaderSource(x, s); gl.compileShader(x); return gl.getShaderParameter(x, gl.COMPILE_STATUS) ? x : null; };
    const vs = sh(gl.VERTEX_SHADER, "#version 300 es\nvoid main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);gl_Position=vec4(p*2.-1.,0.,1.);}");
    const fs = sh(gl.FRAGMENT_SHADER, FRAG);
    if (!vs || !fs) return null;
    const pr = gl.createProgram();
    gl.attachShader(pr, vs); gl.attachShader(pr, fs); gl.linkProgram(pr);
    if (!gl.getProgramParameter(pr, gl.LINK_STATUS)) return null;
    gl.useProgram(pr);
    const loc = {};
    const U = (k) => loc[k] || (loc[k] = gl.getUniformLocation(pr, k));
    const p = makeParams(o.seed, 1);
    gl.uniform4fv(U("P[0]"), p.P); gl.uniform1fv(U("A[0]"), p.A);
    gl.uniform1f(U("u_zoom"), p.zoom); gl.uniform1f(U("u_wA"), p.wA); gl.uniform1f(U("u_wB"), p.wB); gl.uniform1f(U("u_light"), p.light);
    gl.uniform1f(U("u_speed"), o.speed); gl.uniform1i(U("u_style"), o.style === "marble" ? 1 : 0);
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    let fill = o.fill, stopped = false, raf = 0, last = 0;
    const t0 = performance.now();
    const draw = () => {
      if (stopped || !canvas.isConnected) return;
      const now = performance.now();
      if (!still && last && now - last < 32) { raf = requestAnimationFrame(draw); return; }
      last = now;
      const dpr = Math.min(window.devicePixelRatio || 1, 2) * o.scale;
      const w = Math.max(2, Math.round(canvas.clientWidth * dpr)), h = Math.max(2, Math.round(canvas.clientHeight * dpr));
      if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
      gl.viewport(0, 0, w, h);
      gl.uniform2f(U("u_res"), w, h);
      gl.uniform1f(U("u_t"), (((performance.now() - t0) / 1000) / o.loop) % 1);
      gl.uniform1f(U("u_fill"), fill);
      gl.drawArrays(gl.TRIANGLES, 0, 3);
      if (!still) raf = document.hidden ? setTimeout(draw, 500) : requestAnimationFrame(draw);
    };
    draw();
    return {
      setFill(v) { fill = v; if (still) draw(); },
      stop() { stopped = true; cancelAnimationFrame(raf); clearTimeout(raf); const e = gl.getExtension("WEBGL_lose_context"); if (e) e.loseContext(); },
    };
  }

  window.HOBLiquid = { mount };
})();
