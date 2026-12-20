<script>
  // The last seven days, one block per hour, lit while an alert was active: shows at a glance
  // whether trouble comes at the same time every day. `episodes`: { problem, start, end } in seconds.
  import { t, ui, num } from "./i18n.svelte.js";
  let { episodes, name } = $props();
  const HOUR = 3600;
  const lang = () => (ui.lang === "fa" ? "fa-IR" : "en-GB");
  const now = $derived.by(() => { episodes; return Date.now() / 1000; });
  const days = $derived.by(() => {
    return [...Array(7)].map((_, back) => {
      const d = new Date(now * 1000);
      d.setHours(0, 0, 0, 0);
      d.setDate(d.getDate() - (6 - back));
      const cells = [...Array(24)].map((_, h) => {
        const from = new Date(d).setHours(h) / 1000, to = from + HOUR;
        if (from > now) return { state: "later" };
        const hit = episodes.filter((e) => e.start < to && (e.end ?? now) > from);
        const state = hit.some((e) => e.problem.level === "bad") ? "bad" : hit.length ? "warn" : "calm";
        const hour = new Intl.DateTimeFormat(lang(), { weekday: "short", hour: "2-digit", minute: "2-digit" }).format(from * 1000);
        return { state, title: `${hour}: ${hit.length ? [...new Set(hit.map((e) => name(e.problem)))].join(ui.lang === "fa" ? "، " : ", ") : t("mapCalm")}` };
      });
      return { label: `${new Intl.DateTimeFormat(lang(), { weekday: "short" }).format(d)} ${new Intl.DateTimeFormat(lang(), { day: "numeric" }).format(d)}`, cells };
    });
  });
  const hours = $derived(days.reduce((s, d) => s + d.cells.filter((c) => c.state === "bad" || c.state === "warn").length, 0));
</script>

<section class="panel amap" aria-labelledby="amap-h">
  <div class="amap-h"><h2 id="amap-h" class="sec-h m0">{t("mapH")}</h2><p class="muted m0">{hours ? t("mapHours", num(hours)) : t("mapNone")}</p></div>
  <div class="amap-g">
    {#each days as d}
      <span class="amap-d">{d.label}</span>
      <div class="amap-r">{#each d.cells as c}<i class={c.state} title={c.title}></i>{/each}</div>
    {/each}
    <span></span>
    <div class="amap-x" aria-hidden="true">{#each [0, 6, 12, 18] as h}<span>{num(h).padStart(2, num(0))}:{num(0)}{num(0)}</span>{/each}</div>
  </div>
</section>
