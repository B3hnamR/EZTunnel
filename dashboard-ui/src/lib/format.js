import { num } from "./i18n.svelte.js";

/** [value, unit] for bytes per second: Kb/s while a link is nearly idle, so it never reads 0.0. */
export function speed(bps) {
  const bits = (bps ?? 0) * 8;
  if (bits < 1e6) return [num(bits / 1000, bits > 0 && bits < 10_000 ? 1 : 0), "Kb/s"];
  if (bits < 1e9) return [num(bits / 1e6, bits < 1e7 ? 1 : 0), "Mb/s"];
  return [num(bits / 1e9, 2), "Gb/s"];
}
export const speedText = (bps) => (bps == null ? "-" : speed(bps).join(" "));
