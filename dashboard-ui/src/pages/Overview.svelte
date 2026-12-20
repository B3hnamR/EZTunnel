<script>
  // What needs a look first, then the traffic of this server, the tunnels on every server and the
  // load of this one.
  import { untrack } from "svelte";
  import Icon from "../lib/Icon.svelte";
  import AreaChart from "../lib/AreaChart.svelte";
  import BarChart from "../lib/BarChart.svelte";
  import RangeTabs from "../lib/RangeTabs.svelte";
  import { speed, speedText } from "../lib/format.js";
  import DayBars from "../lib/DayBars.svelte";
  import Flow from "../lib/Flow.svelte";
  import { otherEnds } from "../lib/actions.svelte.js";
  import { history, load, key, trimmed, summary, today } from "../lib/history.svelte.js";
  import Strip from "./Strip.svelte";
  import Empty from "./Empty.svelte";
  import State from "./State.svelte";
  import { live } from "../lib/live.svelte.js";
  import { t, ui, num, pct, rate, amount, dateText } from "../lib/i18n.svelte.js";
  import { tunnelState, transportLabel, shownTransport, isUp, own } from "../lib/view.js";
  import { fleet, LOCAL, localName, serverName } from "../lib/servers.svelte.js";

  const reduced = typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  // Under reduced motion the chart starts still; Resume makes it follow the data.
  let paused = $state(reduced);
  let frozen = $state([]);

  const snap = $derived(live.snapshot);
  const tunnels = $derived(snap?.tunnels ?? []);
  const places = $derived([
    { id: LOCAL, name: localName(snap?.host?.hostname), tunnels },
    ...fleet.list.filter((s) => s.online).map((s) => ({ id: s.id, name: s.name, tunnels: s.snapshot?.tunnels ?? [] })),
  ]);
  const rows = $derived(places.flatMap((p) => p.tunnels.map((x) => ({ x, p }))));
  const tunnelHref = (name, server) => `#/tunnel?t=${encodeURIComponent(name)}${server && server !== LOCAL ? `&s=${encodeURIComponent(server)}` : ""}`;

  // Trouble on every server: this one's, each joined server's, and joined servers that went quiet.
  const issues = $derived([
    ...(snap?.issues ?? []),
    ...fleet.list.flatMap((s) =>
      s.online
        ? (s.snapshot?.issues ?? []).map((i) => ({ ...i, server: s.name, serverId: s.id }))
        : [{ level: "bad", kind: "server_offline", server: s.name, serverId: s.id }],
    ),
    // Drift: a joined server running another program version than this one.
    ...fleet.list
      .filter((s) => s.online && s.snapshot?.version && snap?.version && s.snapshot.version !== snap.version)
      .map((s) => ({ level: "warn", kind: "server_version", server: s.name, serverId: s.id, value: s.snapshot.version })),
  ]);
  // One row per tunnel or server, with everything wrong with it.
  const troubles = $derived.by(() => {
    const groups = new Map();
    for (const i of issues) {
      const id = `${i.serverId ?? ""}/${i.tunnel ?? ""}`;
      if (!groups.has(id)) groups.set(id, { id, level: i.level, tunnel: i.tunnel, server: i.server, serverId: i.serverId, texts: [] });
      const g = groups.get(id);
      if (i.level === "bad") g.level = "bad";
      g.texts.push(issueText(i));
    }
    return [...groups.values()].sort((a, b) => (a.level === "bad" ? 0 : 1) - (b.level === "bad" ? 0 : 1));
  });
  const up = $derived(rows.filter(({ x }) => x.state === "running"));
  const pings = $derived(up.map(({ x }) => x.rtt_ms).filter((v) => v != null));
  const online = $derived(fleet.list.filter((s) => s.online).length);
  const shown = $derived(paused ? frozen : live.history);

  // Ranges other than Live come from the stored history (all tunnels summed).
  let range = $state("24h");
  const entry = $derived(range === "live" ? null : history[key(range, "all")]);
  const data = $derived(entry?.data);
  const daily = $derived(range === "30d");
  const points = $derived(data ? trimmed(data.points, data.bucket_sec, !daily) : []);
  const stats = $derived(data ? summary(points, data.bucket_sec, daily) : null);
  const startsLate = $derived(data && data.first_at != null && data.first_at > data.from);
  // "Traffic today" always comes from the 24-hour history.
  const day = $derived(history[key("24h", "all")]?.data);
  const todayBytes = $derived(day ? today(day.points) : null);
  const dayOf = (p, name) => own(history[key("24h", "tunnels", p.id)]?.data?.tunnels, name)?.points ?? [];

  // Only the chosen range and the servers online drive this effect; loading reads the history
  // state, which must not re-run it (that would retry a failed request in a loop).
  const ids = $derived(places.map((p) => p.id).join(","));
  $effect(() => {
    const chosen = range;
    const servers = ids.split(",");
    const all = (force) => {
      load("24h", "all", force);
      if (chosen !== "live") load(chosen, "all", force);
      for (const id of servers) load("24h", "tunnels", force, id);
    };
    untrack(() => all(false));
    // Rows are written once a minute; refresh while this screen is open.
    const timer = setInterval(() => all(true), 60_000);
    return () => clearInterval(timer);
  });

  function togglePause() {
    if (!paused) frozen = live.history;
    paused = !paused;
  }
  function issueText(issue) {
    if (issue.kind === "server_version") return t("versionDrift", issue.value, snap.version);
    const text = t("issue")[issue.kind];
    if (typeof text !== "function") return text;
    const counted = ["udp_drops", "failover_backup", "carrier_down"].includes(issue.kind);
    return text(counted ? num(issue.value ?? 0) : pct(issue.value ?? 0));
  }
  const now = $derived(live.history.at(-1));
  // The streams at the top: this server's busiest tunnels, in a steady order.
  const MOST = 6;
  const lanes = $derived.by(() => {
    const order = { bad: 0, warn: 1, ok: 1, off: 2 };
    const top = [...tunnels].sort((a, b) => order[tunnelState(a)[0]] - order[tunnelState(b)[0]] || (b.down_total ?? 0) - (a.down_total ?? 0)).slice(0, MOST);
    return top.map((x) => {
      const end = otherEnds(x.name, LOCAL, x.pair)[0]?.serverName;
      return { id: x.name, name: x.name, href: tunnelHref(x.name), mark: tunnelState(x)[0], down: x.down_bps ?? 0, up: x.up_bps ?? 0, loss: x.loss_pct ?? 0, end: end ? t("toEnd", end) : transportLabel(shownTransport(x)) };
    });
  });
  const figures = $derived.by(() => {
    const list = [
      [t("kToday"), ...(todayBytes == null ? ["-", ""] : amount(todayBytes))],
      [t("kPing"), pings.length ? num(pings.reduce((a, b) => a + b, 0) / pings.length) : "-", "ms"],
      [fleet.list.length ? t("kTunnelsAll") : t("kTunnels"), num(up.length), `${t("of")} ${num(rows.length)}`],
    ];
    if (fleet.list.length) list.push([t("kServers"), num(online + 1), `${t("of")} ${num(fleet.list.length + 1)}`]);
    return list;
  });
</script>

{#if snap}
  {#if rows.length === 0}
    <Strip host={snap.host} />
    <Empty />
  {:else}
    <section class="hero" aria-label={t("flowH")}>
      <div class="hero-l">
        <h2 class="hero-h"><span class="mark {troubles.some((g) => g.level === 'bad') ? 'bad' : troubles.length ? 'warn' : 'ok'}"></span>{troubles.length ? t("attn", troubles.length) : t("healthy")}</h2>
        <p class="hero-n ltr num">{now ? speed(now.down)[0] : "-"}<small>{now ? speed(now.down)[1] : ""}</small></p>
        <p class="hero-s">{t("recvNow")}{ui.lang === "fa" ? "،" : ","} <b>{localName(snap.host?.hostname)}</b><br />{t("sentW", speedText(now?.up))}</p>
      </div>
      {#if lanes.length}<Flow {lanes} />{/if}
    </section>

    {#if troubles.length}
      <ul class="panel att" aria-label={t("attn", issues.length)}>
        {#each troubles as g (g.id)}
          <li>
            <span class="mark {g.level}"></span>
            <span class="att-n"><b class="ltr">{g.tunnel ?? g.server}</b>{#if g.tunnel && g.server}<small>{t("issueOn")} <span class="ltr">{g.server}</span></small>{/if}</span>
            <p>{#each g.texts as text}<span>{text}</span>{/each}</p>
            <a class="btn sm" href={g.tunnel ? tunnelHref(g.tunnel, g.serverId) : "#/servers"}>{t("open")}</a>
          </li>
        {/each}
      </ul>
    {/if}

    <section class="panel traffic" aria-labelledby="tr-h">
      <dl class="figs">{#each figures as [label, value, unit]}<div><dt>{label}</dt><dd class="ltr">{value}<small>{unit}</small></dd></div>{/each}</dl>
      <div class="traffic-h">
        <div class="grow"><h2 id="tr-h">{t("traffic")}</h2><span class="muted small">{t("trafficSub", serverName())}</span></div>
        {#if !daily}<div class="legend"><span><i class="sw-recv"></i>{t("recv")}</span><span><i class="sw-sent"></i>{t("sent")}</span></div>{/if}
        {#if range === "live"}
          <button class="btn icon" onclick={togglePause} aria-label={paused ? t("resume") : t("pause")} title={paused ? t("resume") : t("pause")}><Icon name={paused ? "play" : "pause"} /></button>
        {/if}
        <RangeTabs value={range} onchange={(r) => (range = r)} label={t("rangeLabel")} />
      </div>
      <div class="chart">
        {#if range === "live"}
          {#if shown.length < 2}
            <div class="chart-empty">{t("chartWait")}</div>
          {:else}
            <AreaChart recv={shown.map((p) => p.down)} sent={shown.map((p) => p.up)} label={t("traffic")} from={shown[0].at} to={shown.at(-1).at} />
          {/if}
        {:else if !data && entry?.error}
          <div class="chart-empty" role="alert"><div class="row-flex">{t("historyError")}<button class="btn" onclick={() => load(range, "all", true)}>{t("retry")}</button></div></div>
        {:else if !data}
          <div class="chart-empty" role="status">{t("historyLoading")}</div>
        {:else if points.length < (daily ? 1 : 2)}
          <div class="chart-empty">{t("noHistory")}</div>
        {:else if daily}
          <BarChart {points} label="{t('traffic')}, {t('d30')}" />
        {:else}
          <AreaChart recv={points.map((p) => (p.empty ? null : p.down / data.bucket_sec))} sent={points.map((p) => (p.empty ? null : p.up / data.bucket_sec))} label="{t('traffic')}, {t(range === '24h' ? 'h24' : 'd7')}" from={points[0].at} to={points.at(-1).at} />
        {/if}
      </div>
      {#if range !== "live" && stats}
        <div class="chart-stats">
          {#if daily}
            <span>{t("totalR")}<b class="ltr">{amount(stats.total).join(" ")}</b></span><span>{t("busiest")}<b class="ltr">{amount(stats.busiest).join(" ")}</b></span><span>{t("dailyAvg")}<b class="ltr">{amount(stats.average).join(" ")}</b></span>
          {:else}
            <span>{t("peak")}<b class="ltr">{rate(stats.peak)} Mb/s</b></span><span>{t("avg")}<b class="ltr">{rate(stats.average)} Mb/s</b></span><span>{t("low")}<b class="ltr">{rate(stats.low)} Mb/s</b></span>
          {/if}
          {#if startsLate}<span>{t("historyFrom", dateText(data.first_at))}</span>{/if}
        </div>
      {/if}
    </section>

    <div class="sec-head"><h2 class="grow">{t("tunnelsList")}</h2><a class="btn" href="#/tunnels">{t("viewAll")}</a></div>
    <div class="panel ov-table">
      <table class="table">
        <thead><tr><th scope="col">{t("name")}</th><th scope="col">{t("state")}</th><th scope="col" class="hide-m">{t("serverW")}</th><th scope="col" title={t("day24")}>{t("h24")}</th><th scope="col" class="num">{t("recvNow")}</th><th scope="col" class="num hide-m">{t("sentNow")}</th><th scope="col" class="num hide-m">{t("ping")}</th></tr></thead>
        <tbody>
          {#each rows as { x, p } (p.id + "/" + x.name)}
            {@const [mark, label] = tunnelState(x)}
            <tr onclick={(e) => { if (!e.target.closest("a")) location.hash = tunnelHref(x.name, p.id); }}>
              <td class="tname"><a class="tlink ltr" href={tunnelHref(x.name, p.id)}>{x.name}</a><small class="mono ltr">{transportLabel(shownTransport(x))}</small></td>
              <td><State {mark} {label} /></td>
              <td class="hide-m muted"><span class="ltr">{p.name}</span></td>
              <td class="ov-day"><DayBars points={dayOf(p, x.name)} /></td>
              <td class="num ltr ov-rate">{isUp(x) ? speedText(x.down_bps ?? 0) : "-"}</td>
              <td class="num ltr hide-m muted">{isUp(x) ? speedText(x.up_bps ?? 0) : "-"}</td>
              <td class="num ltr hide-m muted">{isUp(x) && x.rtt_ms != null ? `${num(x.rtt_ms)} ms` : "-"}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>

    <div class="sec-head"><h2>{t("server")}</h2></div>
    <Strip host={snap.host} />
  {/if}
{/if}
