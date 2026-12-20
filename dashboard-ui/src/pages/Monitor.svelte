<script>
  // One server's load as a monitor: processor, memory, disk and network, each with its history as
  // bars, then the processes using the most. Live shows the last two minutes from the snapshots;
  // 24 hours to 30 days come from the stored history (processor, memory, disk space, network).
  import Bars from "../lib/Bars.svelte";
  import Meter from "../lib/Meter.svelte";
  import RangeTabs from "../lib/RangeTabs.svelte";
  import ServerPicker from "../lib/ServerPicker.svelte";
  import { untrack } from "svelte";
  import { monitorHist, fold, seedHost } from "../lib/monitor.svelte.js";
  import { getHistory } from "../lib/api.js";
  import { history, load, key } from "../lib/history.svelte.js";
  import { live } from "../lib/live.svelte.js";
  import { fleet, LOCAL, localName } from "../lib/servers.svelte.js";
  import { t, num, pct, amount } from "../lib/i18n.svelte.js";

  import { speed, speedText } from "../lib/format.js";

  let { server = LOCAL } = $props();
  const LIVE_BARS = 60;
  const RANGE_BARS = 72;

  const remote = $derived(server !== LOCAL);
  const place = $derived(remote ? fleet.list.find((s) => s.id === server) : null);
  const snapshot = $derived(remote ? place?.snapshot : live.snapshot);
  const host = $derived(snapshot?.host ?? null);
  const online = $derived(!remote || Boolean(place?.online));
  /** A server on an older version sends only the basic figures. */
  const basic = $derived(Boolean(host) && host.load == null && !host.core_pct?.length);

  let range = $state("live");
  $effect(() => {
    if (range !== "live") load(range, "host", false, server);
  });

  // The dashboard keeps the last minutes itself: they fill the live view at once, also after a
  // reload. A dashboard of an older version has no live view and the browser's own one stays.
  $effect(() => {
    const s = server;
    const request = new AbortController();
    getHistory("live", "host", s, request.signal)
      .then(({ status, data }) => {
        const have = untrack(() => monitorHist[s]?.cpu.length ?? 0);
        if (status === 200 && (data?.points?.length ?? 0) > have) seedHost(s, data.points, untrack(() => snapshot?.at));
      })
      .catch(() => {});
    return () => request.abort();
  });
  const stored = $derived(range === "live" ? null : history[key(range, "host", server)]);
  const points = $derived(stored?.data?.points ?? []);
  const bucketSec = $derived(stored?.data?.bucket_sec ?? 60);

  const mine = $derived(monitorHist[server]);
  /** The history for one figure: live samples, or the stored buckets folded to fit. */
  function series(name) {
    if (range === "live") return (mine?.[name] ?? []).slice(-LIVE_BARS);
    const pick = {
      cpu: (p) => p.cpu,
      mem: (p) => p.mem,
      disk: (p) => p.disk,
      rx: (p) => (p.down == null ? null : p.down / bucketSec),
      tx: (p) => (p.up == null ? null : p.up / bucketSec),
    }[name];
    if (!pick) return [];
    const first = points.findIndex((p) => p.down != null);
    return first < 0 ? [] : fold(points.slice(first).map(pick), RANGE_BARS);
  }
  const bars = $derived(range === "live" ? LIVE_BARS : RANGE_BARS);
  const peak = (list) => {
    const known = list.filter((v) => v != null);
    return known.length ? Math.max(...known) : null;
  };
  const cpuPeak = $derived(range === "live" ? peak(series("cpu")) : peak(points.map((p) => p.cpu_max ?? null)));

  const size = (b) => (b == null ? "-" : amount(b).join(" "));
  const perSec = (b) => (b == null ? "-" : `${amount(b).join(" ")}/s`);
  const figure = (v) => (v == null ? "-" : num(Math.round(v)));
  const free = $derived(host?.mem_total != null && host?.mem_used != null ? host.mem_total - host.mem_used : null);
  const diskFree = $derived(host?.disk_total != null && host?.disk_used != null ? host.disk_total - host.disk_used : null);
  const swapPct = $derived(host?.swap_total ? (host.swap_used / host.swap_total) * 100 : null);

  let sortBy = $state("cpu");
  const procs = $derived(
    [...(host?.procs ?? [])].sort((a, b) => (sortBy === "cpu" ? b.cpu_pct - a.cpu_pct || b.mem - a.mem : b.mem - a.mem)).slice(0, 8),
  );
  const memTop = $derived(Math.max(1, ...procs.map((p) => p.mem)));
  const rangeNote = $derived(range === "live" ? t("monLiveNote") : t("monRangeNote", t({ "24h": "h24", "7d": "d7", "30d": "d30" }[range])));
</script>

{#if fleet.list.length}<ServerPicker value={server} route="monitor" />{/if}

<div class="mon-head">
  <div class="mon-who">
    <span class="eyebrow"><span class="mark {online ? 'ok' : 'bad'}"></span>{online ? t("online") : t("offline")}</span>
    <b class="ltr">{remote ? (place?.name ?? server) : localName(host?.hostname)}</b>
  </div>
  <RangeTabs value={range} onchange={(r) => (range = r)} label={t("monRange")} />
</div>
<p class="muted small m0 mb16">{rangeNote}</p>

{#if !host}
  <div class="note warn" role="note"><span>{remote && !online ? t("monOffline") : t("monWaiting")}</span></div>
{:else}
  {#if basic}<div class="note info mb16" role="note"><span>{t("monOld")}</span></div>{/if}
  {#if range !== "live" && stored?.loading && !points.length}<p class="muted small">{t("monLoading")}</p>{/if}

  <div class="mon-grid">
    <section class="panel mon-card wide" aria-labelledby="mon-cpu">
      <header class="mon-top">
        <span class="mon-big num">{figure(host.cpu_pct)}<small>%</small></span>
        <h2 id="mon-cpu">{t("monCpu")}</h2>
        {#if cpuPeak != null}<span class="mon-peak small muted">{t("monPeak", pct(cpuPeak, 0))}</span>{/if}
      </header>
      <Bars values={series("cpu")} count={bars} max={100} levels label={t("monCpu")} />
      <p class="mon-foot small">
        <span>{t("coresN", num(host.cores))}</span>
        {#if host.load}<span class="ltr">{t("monLoad")} {host.load.map((l) => num(l, 2)).join(" · ")}</span>{/if}
        {#if host.iowait_pct != null}<span class:warn-t={host.iowait_pct >= 10}>{t("monIowait", pct(host.iowait_pct, 1))}</span>{/if}
        {#if host.steal_pct != null && host.steal_pct >= 1}<span class:warn-t={host.steal_pct >= 5}>{t("monSteal", pct(host.steal_pct, 1))}</span>{/if}
      </p>
      {#if host.core_pct?.length > 1}
        <div class="mon-cores" role="list" aria-label={t("monCores")}>
          {#each host.core_pct as c, i}
            <div class="mon-core" role="listitem" title="{t('monCore', i + 1)} {pct(c, 0)}">
              <Meter value={c} segments={16} label="{t('monCore', i + 1)} {pct(c, 0)}" />
              <span class="num small muted">{i + 1}</span>
            </div>
          {/each}
        </div>
      {/if}
    </section>

    <section class="panel mon-card" aria-labelledby="mon-mem">
      <header class="mon-top">
        <span class="mon-big num">{figure(host.mem_pct)}<small>%</small></span>
        <h2 id="mon-mem">{t("monMem")}</h2>
      </header>
      <Bars values={series("mem")} count={bars} max={100} levels label={t("monMem")} />
      <Meter value={host.mem_pct} label={t("monMem")} />
      <p class="mon-foot small">
        <span class="ltr">{size(host.mem_used)} / {size(host.mem_total)}</span>
        {#if free != null}<span>{t("monFree", size(free))}</span>{/if}
      </p>
      <div class="mon-sub">
        <span class="small">{t("monSwap")}</span>
        {#if host.swap_total}
          <Meter value={swapPct} segments={20} label={t("monSwap")} />
          <span class="small ltr" class:warn-t={swapPct >= 50}>{size(host.swap_used)} / {size(host.swap_total)}</span>
        {:else if host.swap_total === 0}
          <span class="small muted">{t("monNoSwap")}</span>
        {:else}
          <span class="small muted">-</span>
        {/if}
      </div>
    </section>

    <section class="panel mon-card" aria-labelledby="mon-disk">
      <header class="mon-top">
        <span class="mon-big num">{figure(host.disk_pct)}<small>%</small></span>
        <h2 id="mon-disk">{t("monDisk")}</h2>
      </header>
      {#if range === "live"}
        <Bars values={(mine?.read ?? []).slice(-LIVE_BARS)} below={(mine?.write ?? []).slice(-LIVE_BARS)} count={bars} label={t("monDiskIo")} />
        <p class="mon-foot small">
          <span><i class="key-dot rd" aria-hidden="true"></i>{t("monRead")} <b class="ltr">{perSec(host.disk_read_bps)}</b></span>
          <span><i class="key-dot wr" aria-hidden="true"></i>{t("monWrite")} <b class="ltr">{perSec(host.disk_write_bps)}</b></span>
        </p>
      {:else}
        <Bars values={series("disk")} count={bars} max={100} levels label={t("monDisk")} />
        <p class="mon-foot small muted">{t("monIoLive")}</p>
      {/if}
      <Meter value={host.disk_pct} label={t("monDisk")} />
      <p class="mon-foot small">
        <span class="ltr">{size(host.disk_used)} / {size(host.disk_total)}</span>
        {#if diskFree != null}<span class:warn-t={host.disk_pct >= 90}>{t("monFree", size(diskFree))}</span>{/if}
      </p>
    </section>

    <section class="panel mon-card wide" aria-labelledby="mon-net">
      <header class="mon-top">
        <span class="mon-big num">{host.rx_bps == null ? "-" : speed(host.rx_bps)[0]}<small>{host.rx_bps == null ? "" : speed(host.rx_bps)[1]}</small></span>
        <h2 id="mon-net">{t("monNet")}</h2>
      </header>
      <Bars values={series("rx")} below={series("tx")} count={bars} label={t("monNet")} />
      <p class="mon-foot small">
        <span><i class="key-dot rx" aria-hidden="true"></i>{t("monRx")} <b class="ltr">{speedText(host.rx_bps)}</b></span>
        <span><i class="key-dot tx" aria-hidden="true"></i>{t("monTx")} <b class="ltr">{speedText(host.tx_bps)}</b></span>
      </p>
    </section>
  </div>

  {#if procs.length}
    <section class="panel mon-procs" aria-labelledby="mon-procs-h">
      <header class="mon-procs-h">
        <h2 id="mon-procs-h">{t("monProcs")}</h2>
        <div class="seg" role="group" aria-label={t("monSort")}>
          <button type="button" aria-pressed={sortBy === "cpu"} onclick={() => (sortBy = "cpu")}>{t("monCpu")}</button>
          <button type="button" aria-pressed={sortBy === "mem"} onclick={() => (sortBy = "mem")}>{t("monMem")}</button>
        </div>
      </header>
      <table class="mon-table">
        <thead><tr><th>{t("monProc")}</th><th class="num">PID</th><th class="num">{t("monCpu")}</th><th class="num">{t("monMem")}</th></tr></thead>
        <tbody>
          {#each procs as p (p.pid)}
            <tr>
              <td class="ltr mono">{p.name}</td>
              <td class="num muted">{p.pid}</td>
              <td class="num"><svg class="cell-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="track" width="100" height="6" rx="3" /><rect class="fill cpu" class:busy={p.cpu_pct >= 60} width={Math.max(p.cpu_pct > 0 ? 2 : 0, Math.min(100, p.cpu_pct))} height="6" rx="3" /></svg>{pct(p.cpu_pct, 1)}</td>
              <td class="num"><svg class="cell-bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="track" width="100" height="6" rx="3" /><rect class="fill mem" width={Math.max(2, (p.mem / memTop) * 100)} height="6" rx="3" /></svg><span class="ltr">{size(p.mem)}</span></td>
            </tr>
          {/each}
        </tbody>
      </table>
      <p class="muted small m0">{t("monProcsNote")}</p>
    </section>
  {/if}
{/if}
