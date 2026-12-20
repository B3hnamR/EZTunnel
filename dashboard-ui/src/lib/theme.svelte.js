// The colours of the dashboard: a theme is a few numbers, turned into every colour the page uses.
// Lightness is fixed here, so a theme changes the character but stays readable. Shape, spacing and
// the place of the menu are the same for everyone and live in app.css.
import { ui } from "./i18n.svelte.js";

const D = { m: "dark", b: 1, c: 0, h: 0, ah: 255, ac: 1, cb: 0, p: 0 };
// `p` paints the whole dashboard: the menu, the backdrop and the streams take the theme's colour.
export const THEMES = {
  night: ["EZ Night", "شب", { ...D, c: 0.4, h: 75, ah: 222, ac: 0.72 }],
  day: ["EZ Day", "روز", { ...D, m: "light", b: 0, c: 0.4, h: 85, ah: 232, ac: 0.8 }],
  black: ["Black", "سیاه", { ...D, b: 0 }],
  white: ["White", "سفید", { ...D, m: "light", ah: 258 }],
  ocean: ["Ocean", "اقیانوس", { ...D, c: 4.2, h: 252, ah: 225, ac: 0.85, cb: 1, p: 1 }],
  emerald: ["Emerald", "زمرد", { ...D, c: 3, h: 166, ah: 158, ac: 0.9, cb: 1, p: 1 }],
  pomegranate: ["Pomegranate", "انار", { ...D, c: 3.8, h: 8, ah: 2, ac: 0.85, cb: 1, p: 1 }],
  lagoon: ["Lagoon", "فیروزه", { ...D, m: "light", b: 0, c: 1.5, h: 205, ah: 205, ac: 0.7, cb: 1, p: 1 }],
  saffron: ["Saffron", "زعفران", { ...D, m: "light", b: 0, c: 2.2, h: 82, ah: 58, ac: 0.75, cb: 1, p: 1 }],
  pistachio: ["Pistachio", "پسته", { ...D, m: "light", b: 0, c: 2, h: 128, ah: 140, ac: 0.75, cb: 1, p: 1 }],
};
export const ACCENTS = [258, 235, 195, 155, 80, 45, 22, 350, 305];
const KEYS = ["b", "c", "h", "ah", "ac", "cb", "p"];
const MOST = { b: 1, c: 6, h: 360, ah: 360, ac: 1, cb: 1, p: 1 };

/** A theme from storage: every value present and in range, or null. */
function valid(x) {
  if (!x || !["dark", "light"].includes(x.m)) return null;
  const out = { m: x.m };
  for (const k of KEYS) {
    const v = x[k];
    if (typeof v !== "number" || !(v >= 0 && v <= MOST[k])) return null;
    out[k] = v;
  }
  return out;
}

const read = (key) => { try { return JSON.parse(localStorage.getItem(key)); } catch { return null; } };
const write = (key, value) => { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private window */ } };

const first = valid(read("ez-look")) ?? (ui.theme === "light" ? THEMES.day[2] : THEMES.night[2]);
export const look = $state({ ...first });

export function vars(x) {
  const dark = x.m === "dark";
  const tint = 0.011 * x.c;
  const o = (l, k = 1) => `oklch(${l} ${(tint * k).toFixed(4)} ${x.h})`;
  const p = (l, c, h) => `oklch(${l} ${c.toFixed(4)} ${h})`;
  const s = dark && x.b ? 0.165 : 0;
  const v = dark
    ? {
        page: o(s), chrome: o(s ? s - 0.04 : 0), surface: o(s ? s + 0.03 : 0.145), deep: o(s ? s + 0.015 : 0.11), solid: o(s ? 0.215 : 0.17), raised: o(s ? 0.235 : 0.21), seg: o(s ? 0.285 : 0.265),
        line: o(s ? 0.285 : 0.255), "line-2": o(s ? 0.4 : 0.37), text: o(0.95, 0.5), "text-2": o(0.735, 0.8), "text-3": o(0.685, 0.8), bar: o(0.58),
        accent: p(0.72, 0.16 * x.ac, x.ah), "accent-soft": p(0.27, 0.05 * x.ac, x.ah), "on-accent": "#000",
        ok: p(0.74, 0.16, 152), warn: p(0.8, 0.145, 78), bad: p(0.72, 0.17, 23), "bad-fill": p(0.55, 0.2, 25),
        "ok-soft": p(0.25, 0.045, 152), "warn-soft": p(0.25, 0.04, 78), "bad-soft": p(0.24, 0.06, 23),
        edge: "inset 0 1px 0 rgb(255 255 255/.045)", shade: "0 8px 24px rgb(0 0 0/.5)", float: "0 24px 64px rgb(0 0 0/.6)", scrim: "rgb(0 0 0/.6)",
      }
    : {
        page: x.b ? o(1) : o(0.985), chrome: o(0.955), surface: o(x.b ? 1 : 0.998, 0.5), deep: o(0.98), solid: o(1), raised: o(0.955), seg: o(0.925),
        line: o(0.912), "line-2": o(0.8), text: o(0.205), "text-2": o(0.47), "text-3": o(0.51), bar: o(0.5),
        accent: p(0.5, 0.18 * x.ac, x.ah), "accent-soft": p(0.955, 0.025 * x.ac, x.ah), "on-accent": "#fff",
        ok: p(0.52, 0.14, 150), warn: p(0.52, 0.115, 65), bad: p(0.52, 0.2, 26), "bad-fill": p(0.55, 0.21, 26),
        "ok-soft": p(0.96, 0.03, 150), "warn-soft": p(0.965, 0.035, 85), "bad-soft": p(0.96, 0.02, 20),
        edge: "0 1px 2px rgb(0 0 0/.04)", shade: "0 8px 24px rgb(0 0 0/.1)", float: "0 24px 64px rgb(0 0 0/.18)", scrim: "rgb(0 0 0/.4)",
      };
  // The menu's own colours: the page's, or a deep wash of the theme's with light text on it.
  const own = { text: v.text, "text-2": v["text-2"], "text-3": v["text-3"], raised: v.raised, seg: v.seg, line: v.line, "line-2": v["line-2"] };
  if (x.p) {
    const l = dark ? 0 : 0.1, q = (n, c) => p(n, c * Math.min(1, 0.4 + x.ac), dark ? x.h : x.ah);
    v.chrome = q(0.21 + l, 0.055 + l * 0.2);
    Object.assign(own, { text: q(0.98, 0.012), "text-2": q(0.84, 0.035), "text-3": q(0.84, 0.035), raised: q(0.27 + l, 0.06 + l * 0.2), seg: q(0.34 + l, 0.075 + l * 0.15), line: q(0.32 + l, 0.06), "line-2": q(0.46 + l, 0.07) });
  }
  for (const [k, c] of Object.entries(own)) v[`m-${k}`] = c;
  v.field = x.p && x.ac ? v.accent : v.text;
  const coloured = x.cb && x.ac;
  v.fill = coloured ? (dark ? v.accent : p(0.5, 0.17 * x.ac, x.ah)) : v.text;
  v["on-fill"] = coloured ? (dark ? "#000" : "#fff") : v.page;
  return v;
}

export function applyLook() {
  const root = document.documentElement;
  for (const [k, v] of Object.entries(vars(look))) root.style.setProperty(`--${k}`, v);
  root.dataset.theme = look.m;
  root.dataset.paint = look.p;
  ui.theme = look.m;
}

/** Changes some or all of the look, shows it at once and remembers it in this browser. */
export function setLook(change) {
  Object.assign(look, change);
  write("ez-look", $state.snapshot(look));
  applyLook();
}

/** Light to dark and back: a ready theme goes to its partner, a reader's own keeps its colours. */
const PAIRS = [["night", "day"], ["black", "white"], ["ocean", "lagoon"], ["emerald", "pistachio"], ["pomegranate", "saffron"]];
export function flipMode() {
  for (const [a, b] of PAIRS) {
    if (sameLook(THEMES[a][2])) return setLook(THEMES[b][2]);
    if (sameLook(THEMES[b][2])) return setLook(THEMES[a][2]);
  }
  setLook({ m: look.m === "dark" ? "light" : "dark", b: 1 });
}

export const sameLook = (x) => ["m", ...KEYS].every((k) => look[k] === x[k]);
