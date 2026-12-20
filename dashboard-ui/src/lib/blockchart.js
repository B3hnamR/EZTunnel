// Charts drawn from the logo's blocks: a lit crest on each column, the light thinning out below it.
export const PITCH = 6;
const BLOCK = 4;
const ORDER = [0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54, 22, 3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29, 53, 21];

/** A round number at or above `v`, for the top of a scale. */
export const nice = (v) => { const p = 10 ** Math.floor(Math.log10(v)); return [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map((m) => m * p).find((m) => m >= v * 0.9999); };

/** `values` spread over `count` columns: the mean of what falls in each, null where nothing was recorded. */
export function columns(values, count) {
  return [...Array(count)].map((_, i) => {
    const from = Math.floor((i * values.length) / count);
    const part = values.slice(from, Math.max(from + 1, Math.floor(((i + 1) * values.length) / count))).filter((v) => v != null);
    return part.length ? part.reduce((a, b) => a + b, 0) / part.length : null;
  });
}

/** Sizes the canvas to its box and clears it; null while it has no size. */
function open(canvas) {
  const w = canvas.clientWidth, h = canvas.clientHeight, k = Math.min(2, devicePixelRatio || 1);
  if (!w || !h) return null;
  const W = Math.round(w * k), H = Math.round(h * k);
  if (canvas.width !== W || canvas.height !== H) { canvas.width = W; canvas.height = H; }
  const g = canvas.getContext("2d");
  g.setTransform(k, 0, 0, k, 0, 0);
  g.clearRect(0, 0, w, h);
  const css = getComputedStyle(canvas);
  const colour = (name) => css.getPropertyValue(`--${name}`).trim();
  return { g, w, h, colour, cols: Math.floor(w / PITCH), rows: Math.floor(h / PITCH) };
}

/** Columns of `main` with `under` (the smaller series) lit in the text colour at their foot.
 *  `width` cells per value leaves one empty cell between wide bars. `lit`: the column pointed at. */
export function drawBlocks(canvas, { main, under = [], max, bars = false, lit = null }) {
  const view = open(canvas);
  if (!view) return;
  const { g, h, colour, cols, rows } = view;
  const accent = colour("accent"), text = colour("text"), quiet = colour("line-2");
  const a = bars ? null : columns(main, cols), b = bars || !under.length ? null : columns(under, cols);
  const cells = (v) => (v > 0 ? Math.max(1, Math.round((v / max) * rows)) : 0);
  for (let c = 0; c < cols; c++) {
    const at = Math.min(main.length - 1, Math.floor((c * main.length) / cols));
    if (bars && cols >= main.length * 2 && Math.floor(((c + 1) * main.length) / cols) !== at) continue;
    const value = bars ? main[at] : a[c], x = c * PITCH;
    const pointed = lit != null && (bars ? at === lit : c === lit);
    if (value == null) {
      // Nothing was recorded then: a sparse weave the full height, unlike any amount of traffic.
      g.fillStyle = quiet;
      for (let r = 0; r < rows; r++) if ((c + r) % 4 === 0) { g.globalAlpha = pointed ? 1 : 0.5; g.fillRect(x + 1, h - (r + 1) * PITCH + 1, 2, 2); }
      continue;
    }
    const top = cells(value), foot = b ? cells(b[c] ?? 0) : 0;
    const now = bars && at === main.length - 1;
    for (let r = 0; r < Math.max(top, 1); r++) {
      const y = h - (r + 1) * PITCH + 1;
      if (!top) { g.globalAlpha = 0.6; g.fillStyle = quiet; g.fillRect(x, y, BLOCK, BLOCK); continue; }
      const depth = (top - 1 - r) / Math.max(6, rows * 0.75), crest = r === top - 1;
      if (r < foot) {
        g.fillStyle = text;
        g.globalAlpha = pointed ? 1 : r === foot - 1 ? 0.8 : 0.4;
      } else {
        // Below the crest, blocks drop out in the same ordered pattern as the page's backdrop.
        if (!crest && !pointed && (1 - depth * 0.85) * 64 <= ORDER[(r % 8) * 8 + (c % 8)]) continue;
        g.fillStyle = bars && !now && !pointed ? text : accent;
        g.globalAlpha = pointed ? 1 : crest ? 1 : Math.max(0.16, 0.62 - depth * 0.6) * (bars && !now ? 0.75 : 1);
      }
      g.fillRect(x, y, BLOCK, BLOCK);
    }
  }
}

/** One column of blocks per sample (see Bars.svelte). */
export function drawBars(canvas, { values, below, count, max, levels }) {
  const view = open(canvas);
  if (!view) return;
  const { g, w, h, colour, rows } = view;
  const c1 = { base: colour("bar"), now: colour("accent"), busy: colour("warn"), hot: colour("bad"), quiet: colour("line-2") };
  const known = [...values, ...(below ?? [])].filter((v) => v != null);
  const top = max ?? nice(Math.max(1e-9, ...known));
  const slots = Math.max(1, count), half = below ? Math.floor((rows - 1) / 2) : rows;
  const axis = below ? half : rows;
  // Every sample gets the same width, whatever the card's; with no room for all, the newest stay.
  const shown = Math.min(slots, Math.floor(w / PITCH)), pitch = w / shown, wide = Math.max(3, Math.floor(pitch) - 2);
  for (let c = 0; c < shown; c++) {
    const slot = slots - shown + c, x = Math.round(c * pitch);
    for (const [list, side] of [[values, 1], [below, -1]]) {
      if (!list) continue;
      const i = slot - (slots - list.length), v = i < 0 ? null : list[i];
      const y = (r) => (side > 0 ? axis - 1 - r : axis + 1 + r) * PITCH + 1 + (h - rows * PITCH);
      if (v == null) { g.globalAlpha = 0.7; g.fillStyle = c1.quiet; g.fillRect(x + Math.floor(wide / 2) - 1, y(0) + 1, 2, 2); continue; }
      const n = Math.max(1, Math.round((Math.min(v, top) / top) * half)), newest = i === list.length - 1;
      const tone = newest ? c1.now : levels && v >= 85 ? c1.hot : levels && v >= 60 ? c1.busy : c1.base;
      for (let r = 0; r < n; r++) {
        g.fillStyle = tone;
        g.globalAlpha = r === n - 1 ? 1 : Math.max(0.28, 0.75 - ((n - 1 - r) / Math.max(6, half)) * 0.6) * (side < 0 ? 0.7 : 1);
        g.fillRect(x, y(r), wide, 4);
      }
    }
  }
}
