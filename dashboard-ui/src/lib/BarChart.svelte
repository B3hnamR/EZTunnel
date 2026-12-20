<script>
  // Daily totals for the 30-day range, in blocks; today is the accent. Pointing at a day names it.
  import { t, ui, amount, num } from "./i18n.svelte.js";
  import { look } from "./theme.svelte.js";
  import { drawBlocks, nice } from "./blockchart.js";
  let { points = [], label } = $props();
  const values = $derived(points.map((p) => (p.empty ? null : p.down + p.up)));
  const max = $derived(nice(Math.max(1, ...values.map((v) => v ?? 0)) * 1.04));
  const day = (ms) => new Intl.DateTimeFormat(ui.lang === "fa" ? "fa-IR" : "en-GB", { day: "numeric", month: "short" }).format(ms);
  let at = $state(null);
  let canvas = $state();
  let plot = $state();
  let hair = $state();
  function move(event) {
    const box = plot.getBoundingClientRect();
    at = Math.min(values.length - 1, Math.max(0, Math.floor(((event.clientX - box.left) / box.width) * values.length)));
  }
  $effect(() => {
    if (!canvas) return;
    JSON.stringify(look);
    const draw = () => drawBlocks(canvas, { main: values, max, bars: true, lit: at });
    draw();
    const seen = new ResizeObserver(draw);
    seen.observe(canvas);
    return () => seen.disconnect();
  });
  $effect(() => {
    if (!hair || at == null) return;
    const share = (at + 0.5) / values.length;
    hair.style.left = `${share * 100}%`;
    hair.classList.toggle("flip", share > 0.65);
  });
</script>

<div class="ac">
  <div class="ac-plot" role="img" aria-label={label} bind:this={plot} onpointermove={move} onpointerdown={move} onpointerleave={() => (at = null)}>
    <span class="ac-y y0">{amount(max).join(" ")}</span><span class="ac-y y1">{amount(max / 2).join(" ")}</span><span class="ac-y y2">{num(0)}</span>
    <canvas bind:this={canvas} aria-hidden="true"></canvas>
    {#if at != null}<div class="ac-hair bare" bind:this={hair}><div class="ac-tip"><span>{day(points[at].at)}</span><p>{#if values[at] == null}{t("notRecorded")}{:else}<b class="ltr">{amount(values[at]).join(" ")}</b>{/if}</p></div></div>{/if}
  </div>
  <div class="ac-x" aria-hidden="true"><span>{day(points[0].at)}</span><span>{day(points.at(-1).at)}</span></div>
</div>
