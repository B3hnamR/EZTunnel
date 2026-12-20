<script>
  // This server at a glance: who it is, how loaded it is, and what its network is doing now.
  import { localName } from "../lib/servers.svelte.js";
  import Blocks from "../lib/Blocks.svelte";
  import { live } from "../lib/live.svelte.js";
  import { t, num, pct, amount, duration, listed } from "../lib/i18n.svelte.js";
  import { speedText } from "../lib/format.js";
  let { host } = $props();

  const size = (b) => (b ? amount(b).join(" ") : "");
  const loads = $derived([
    ["cpu", host.cpu_pct, host.cores ? t("coresN", num(host.cores)) : ""],
    ["ram", host.mem_pct, host.mem_total ? t("ofSize", size(host.mem_total)) : ""],
    ["disk", host.disk_pct, host.disk_total ? t("ofSize", size(host.disk_total)) : ""],
  ]);
  const facts = $derived([host.os, host.kernel && `Linux ${host.kernel}`, host.congestion && host.congestion.toUpperCase(), live.snapshot?.version && `EZTunnel ${live.snapshot.version}`].filter(Boolean));
</script>

<section class="panel strip" aria-label={localName(host.hostname)}>
  <div class="who">
    <div class="who-h"><b class="ltr">{localName(host.hostname)}</b>{#if host.address}<span class="mono ltr muted">{host.address}</span>{/if}</div>
    <p class="muted small m0">{listed(facts)}</p>
  </div>
  <div class="loads">
    {#each loads as [key, value, sub] (key)}
      <div class="load">
        <span class="load-h"><span>{t(key)}</span><b class="num">{value == null ? "-" : pct(value, 0)}</b></span>
        <Blocks value={value ?? 0} cls={(value ?? 0) >= 92 ? "bad" : (value ?? 0) >= 80 ? "warn" : ""} />
        <span class="muted small ltr">{sub}</span>
      </div>
    {/each}
  </div>
  <dl class="net">
    <div><dt>{t("down")}</dt><dd class="ltr num">{speedText(host.rx_bps)}</dd></div>
    <div><dt>{t("up")}</dt><dd class="ltr num">{speedText(host.tx_bps)}</dd></div>
    <div><dt>{t("uptime")}</dt><dd class="num">{host.uptime_sec == null ? "-" : duration(host.uptime_sec)}</dd></div>
    <a class="strip-more small" href="#/monitor">{t("openMonitor")}</a>
  </dl>
</section>
