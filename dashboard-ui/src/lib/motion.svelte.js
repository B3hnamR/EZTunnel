// Whether the live streams move. The choice is kept in this browser; until one is made, the
// system's reduced-motion setting decides.
const KEY = "ez_motion";
const saved = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
const calm = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
export const motion = $state({ on: saved() ? saved() === "1" : !calm });
export function flipMotion() {
  motion.on = !motion.on;
  try { localStorage.setItem(KEY, motion.on ? "1" : "0"); } catch { /* this visit only */ }
}
