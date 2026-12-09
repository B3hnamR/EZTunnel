// The live history the monitor draws: each server's figures from the snapshots seen while the
// page is open (one every 2 seconds here, every few seconds from a joined server). Kept while
// moving between pages; starts empty after a reload.
const KEEP = 150;
const SERIES = ["cpu", "mem", "iowait", "read", "write", "rx", "tx", "swap"];

export const monitorHist = $state({});

function push(list, value) {
  list.push(value ?? null);
  if (list.length > KEEP) list.splice(0, list.length - KEEP);
}

/** Records one snapshot's host figures for `server`, once per snapshot. */
export function recordHost(server, at, host) {
  if (!host || !at) return;
  const h = (monitorHist[server] ??= { at: 0, ...Object.fromEntries(SERIES.map((s) => [s, []])) });
  if (at === h.at) return;
  h.at = at;
  push(h.cpu, host.cpu_pct);
  push(h.mem, host.mem_pct);
  push(h.iowait, host.iowait_pct);
  push(h.read, host.disk_read_bps);
  push(h.write, host.disk_write_bps);
  push(h.rx, host.rx_bps);
  push(h.tx, host.tx_bps);
  push(h.swap, host.swap_total ? (host.swap_used / host.swap_total) * 100 : null);
}

/** Replaces `server`'s live history with the one the dashboard kept (`points` from the history's
 *  live view, oldest first), so the view has the last minutes after a reload too. `currentAt` is
 *  the snapshot already in it: the next one is added after it, not that one again. */
export function seedHost(server, points, currentAt) {
  if (!points?.length) return;
  const h = Object.fromEntries(SERIES.map((s) => [s, []]));
  for (const p of points.slice(-KEEP)) {
    h.cpu.push(p.cpu_pct ?? null);
    h.mem.push(p.mem_pct ?? null);
    h.iowait.push(p.iowait_pct ?? null);
    h.read.push(p.disk_read_bps ?? null);
    h.write.push(p.disk_write_bps ?? null);
    h.rx.push(p.rx_bps ?? null);
    h.tx.push(p.tx_bps ?? null);
    h.swap.push(p.swap_total ? ((p.swap_used ?? 0) / p.swap_total) * 100 : null);
  }
  monitorHist[server] = { at: currentAt ?? 0, ...h };
}

/** `values` folded into at most `count` bars, each the mean or the highest of its group, from the
 *  newest back (the newest bar is always one sample). Missing values stay missing. */
export function fold(values, count, how = "mean") {
  if (values.length <= count) return values.slice();
  const size = Math.ceil(values.length / count);
  const out = [];
  for (let end = values.length; end > 0 && out.length < count; end -= size) {
    const group = values.slice(Math.max(0, end - size), end).filter((v) => v != null);
    out.unshift(group.length ? (how === "max" ? Math.max(...group) : group.reduce((a, b) => a + b, 0) / group.length) : null);
  }
  return out;
}
