// What the blocks of a traffic stream say: received, sent or lost, each in its real share.
export const CELL = 7;
/** Below this (bytes per second) a tunnel carries nothing worth showing as movement. */
export const IDLE = 125;
/** How strong a stream looks for its traffic (bytes per second), 0 to 1: the same scale for every
 *  tunnel and page, so more traffic always looks like more. 1 Mb/s is 0.4, 100 Mb/s 0.8, 1 Gb/s 1. */
export const strength = (total) => Math.min(1, Math.max(0.05, Math.log10(Math.max(1, total * 8) / 1e4) / 5));
/** Cells a stream moves in one step: about 1 a second when quiet, over 30 at 1 Gb/s. */
export const pace = (share) => 0.08 + 2.1 * share ** 3;
export const hash = (a, b, c = 0) => { let n = Math.imul(a, 374761393) + Math.imul(b, 668265263) + Math.imul(c, 2147483647); n = Math.imul(n ^ (n >>> 13), 1274126177); return ((n ^ (n >>> 16)) >>> 0) / 4294967296; };

/** The colours in use, read from the theme. */
export function streamColours(node) {
  const s = getComputedStyle(node), get = (n) => s.getPropertyValue(`--${n}`).trim();
  return { recv: get("accent"), sent: get("text"), lost: get("bad"), quiet: get("line-2"), idle: get("text-3") };
}

/** How many of `rows` rows are sent traffic: its share, and never hidden while there is room. */
export function sentRows(rows, down, up) {
  if (up < IDLE) return 0;
  if (down < IDLE) return rows;
  if (rows < 2) return up > down ? rows : 0;
  return Math.min(rows - 1, Math.max(1, Math.round((rows * up) / (down + up))));
}

/** Draws one column of a stream. Received blocks run toward this server, sent ones the other way. */
export function drawColumn(g, colours, { c, half, y, moved, id, share, sent, loss, fade = 1, reach = half }) {
  const rows = half * 2 + 1;
  for (let j = -half; j <= half; j++) {
    if (Math.abs(j) > reach) continue;
    const up = j + half >= rows - sent;
    const at = up ? c - moved : c + moved;
    const p = hash(at, j + 31, id), fill = (0.46 + share * 0.4) * (1 - Math.abs(j) / (half + 2));
    if (p > fill) continue;
    const lost = loss > 0 && hash(at, j + 97, id + 5) < loss / 100;
    g.globalAlpha = lost ? 1 : fade * (0.4 + 0.6 * (1 - p / fill));
    g.fillStyle = lost ? colours.lost : up ? colours.sent : colours.recv;
    g.fillRect(c * CELL, y(j), 4, 4);
  }
}
