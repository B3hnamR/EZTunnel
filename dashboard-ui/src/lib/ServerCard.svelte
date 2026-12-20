<script>
  // One server: who it is, how full it is in real amounts, what its network does now, and its
  // tunnels by name. `place`: { id, name, own, online, host, version, arch, tunnels, address }.
  import Icon from "./Icon.svelte";
  import Meter from "./Meter.svelte";
  import Bars from "./Bars.svelte";
  import RowMenu from "./RowMenu.svelte";
  import { untrack } from "svelte";
  import { monitorHist, seedHost } from "./monitor.svelte.js";
  import { getHistory } from "./api.js";
  import { t, num, pct, amount, duration, listed } from "./i18n.svelte.js";
  import { speedText } from "./format.js";
  import { tunnelState } from "./view.js";
  import { LOCAL } from "./servers.svelte.js";
  import { copyText } from "./share.js";

  let { place, editing = false, form, notes, onrename, onremove = null } = $props();
  const host = $derived(place.host);
  const here = $derived(place.id === LOCAL);
  const q = $derived(here ? "" : `?s=${encodeURIComponent(place.id)}`);
  const size = (b) => amount(b).join(" ");
  const hist = $derived(monitorHist[place.id]);
  const SHOWN = 4;

  // The last minutes the dashboard kept, so the network chart does not start empty.
  $effect(() => {
    const id = place.id;
    if (!place.online) return;
    const request = new AbortController();
    getHistory("live", "host", id, request.signal)
      .then(({ status, data }) => {
        const have = untrack(() => monitorHist[id]?.cpu.length ?? 0);
        if (status === 200 && (data?.points?.length ?? 0) > have) seedHost(id, data.points);
      })
      .catch(() => {});
    return () => request.abort();
  });

  const loads = $derived([
    ["cpu", host?.cpu_pct, listed([host?.cores ? t("coresN", num(host.cores)) : "", host?.load ? `${t("monLoad")} ${num(host.load[0], 2)}` : ""])],
    ["ram", host?.mem_pct, host?.mem_total ? t("usedOf", size(host.mem_used ?? (host.mem_total * (host.mem_pct ?? 0)) / 100), size(host.mem_total)) : ""],
    ["disk", host?.disk_pct, host?.disk_total ? t("usedOf", size(host.disk_used ?? (host.disk_total * (host.disk_pct ?? 0)) / 100), size(host.disk_total)) : ""],
  ]);
  const facts = $derived([here ? t("hasDashboard") : "", host?.os, place.arch, place.version ? `EZTunnel ${place.version}` : ""].filter(Boolean));
  const menu = $derived([
    { icon: "edit", label: t("renameSrv"), run: onrename },
    { icon: "logs", label: t("logs"), href: `#/logs${q}` },
    { icon: "health", label: t("health"), href: `#/health${q}` },
    ...(onremove ? [null, { icon: "trash", label: t("removeSrv"), danger: true, run: onremove }] : []),
  ]);
</script>

<article class="panel sc" class:off={!place.online} aria-labelledby="sc-{place.id}">
  <header class="sc-h">
    <div class="grow">
      {#if editing}{@render form()}
      {:else}
        <h2 id="sc-{place.id}" class="ltr">{place.name}</h2>
        <p>{listed(facts)}</p>
        {#if place.own}<p class="ltr">{t("ownName", place.own)}</p>{/if}
      {/if}
    </div>
    <span class="state {place.online ? 'ok' : 'off'}"><span class="mark {place.online ? 'ok' : ''}"></span>{t(place.online ? "online" : "offline")}</span>
    <RowMenu label="{t('srvActs')} {place.name}" items={menu} />
  </header>

  {@render notes?.()}

  {#if place.online && host}
    <div class="sc-loads">
      {#each loads as [key, value, detail] (key)}
        <div>
          <p><span>{t(key)}</span><b class="num">{value == null ? "-" : pct(value, 0)}</b></p>
          <Meter {value} segments={30} label={t(key)} />
          <small>{detail}</small>
        </div>
      {/each}
    </div>

    <div class="sc-net">
      <div class="sc-rates">
        <p><span>{t("down")}</span><b class="ltr num">{speedText(host.rx_bps)}</b></p>
        <p><span>{t("up")}</span><b class="ltr num">{speedText(host.tx_bps)}</b></p>
        <p><span>{t("uptime")}</span><b class="num">{host.uptime_sec == null ? "-" : duration(host.uptime_sec)}</b></p>
      </div>
      <Bars values={(hist?.rx ?? []).slice(-60)} below={(hist?.tx ?? []).slice(-60)} count={60} label="{t('monNet')}, {t('monLiveShort')}" />
    </div>

    <dl class="sc-addr">
      {#each [["IPv4", place.address ?? host.address], ["IPv6", host.address6]].filter(([, a]) => a) as [kind, address]}
        <div><dt>{kind}</dt><dd><button type="button" class="ltr mono" onclick={() => copyText(address, address)} title={t("copy")} aria-label="{t('copy')} {address}"><span>{address}</span><Icon name="copy" /></button></dd></div>
      {/each}
    </dl>

    <div class="sc-tun">
      {#if place.tunnels.length}
        {#each place.tunnels.slice(0, SHOWN) as x (x.name)}
          {@const [mark, label] = tunnelState(x)}
          <a href="#/tunnel?t={encodeURIComponent(x.name)}{here ? '' : `&s=${encodeURIComponent(place.id)}`}" title={t("st")[label] ?? label}><span class="mark {mark === 'off' ? '' : mark}"></span><span class="ltr">{x.name}</span><span class="sr">{t("st")[label] ?? label}</span></a>
        {/each}
        {#if place.tunnels.length > SHOWN}<a href="#/tunnels{q}">{t("moreN", num(place.tunnels.length - SHOWN))}</a>{/if}
      {:else}
        <span class="muted">{t("noTunYet")}</span>
      {/if}
    </div>
  {/if}

  <footer class="sc-f">
    <a class="btn" href="#/tunnels{q}"><Icon name="tunnels" />{t("tunnels")}</a>
    {#if place.online}<a class="btn" href="#/monitor{q}"><Icon name="monitor" />{t("monitor")}</a>{/if}
  </footer>
</article>
