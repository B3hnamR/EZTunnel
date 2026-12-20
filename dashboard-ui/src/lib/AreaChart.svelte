<script>
  // Received (accent) and sent (its foot, in the text colour) over time, in blocks, with a readout
  // that follows the pointer. Values are bytes per second, null where nothing was recorded; `from`
  // and `to` are times in ms.
  import { t, ui, rate, num } from "./i18n.svelte.js";
  import { look } from "./theme.svelte.js";
  import { drawBlocks, nice, PITCH } from "./blockchart.js";
  let { recv = [], sent = [], label, from = 0, to = 0 } = $props();
  const peak = $derived(Math.max(0, ...recv.map((v) => v ?? 0), ...sent.map((v) => v ?? 0)));
  const max = $derived((nice(Math.max(0.1, (peak * 8) / 1e6) * 1.04) * 1e6) / 8);
  const gaps = $derived(recv.some((v) => v == null));

  const lang = () => (ui.lang === "fa" ? "fa-IR" : "en-GB");
  const long = $derived(to - from > 129_600_000);
  const time = (ms, parts) => new Intl.DateTimeFormat(lang(), parts).format(ms);
  const HM = { hour: "2-digit", minute: "2-digit" };
  const stamp = (ms) => time(ms, long ? { day: "numeric", month: "short", ...HM } : to - from < 900_000 ? { ...HM, second: "2-digit" } : HM);
  const tickText = (ms) => (long ? time(ms, { day: "numeric", month: "short" }) : stamp(ms));

  let canvas = $state();
  let plot = $state();
  let hair = $state();
  let share = $state(null);
  const at = $derived(share == null ? null : Math.round(share * (recv.length - 1)));
  function move(event) {
    const box = plot.getBoundingClientRect();
    share = Math.min(1, Math.max(0, (event.clientX - box.left) / box.width));
  }
  $effect(() => {
    if (!canvas) return;
    JSON.stringify(look);
    const draw = () => {
      const cols = Math.floor(canvas.clientWidth / PITCH);
      drawBlocks(canvas, { main: recv, under: sent, max, lit: share == null ? null : Math.min(cols - 1, Math.floor(share * cols)) });
    };
    draw();
    const seen = new ResizeObserver(draw);
    seen.observe(canvas);
    return () => seen.disconnect();
  });
  // Positions are set through the style object: the page's policy allows no style attributes.
  $effect(() => {
    if (!hair || share == null) return;
    hair.style.left = `${share * 100}%`;
    hair.classList.toggle("flip", share > 0.65);
  });
</script>

<div class="ac">
  <div class="ac-plot" role="img" aria-label={label} bind:this={plot} onpointermove={move} onpointerdown={move} onpointerleave={() => (share = null)}>
    <span class="ac-y y0">{rate(max)} Mb/s</span><span class="ac-y y1">{rate(max / 2)}</span><span class="ac-y y2">{num(0)}</span>
    <canvas bind:this={canvas} aria-hidden="true"></canvas>
    {#if at != null && recv.length}
      <div class="ac-hair bare" bind:this={hair}>
        <div class="ac-tip">{#if to > from}<span>{stamp(from + share * (to - from))}</span>{/if}
          {#if recv[at] == null}<p>{t("notRecorded")}</p>
          {:else}
            <p><i class="sw-recv"></i>{t("recvNow")}<b class="ltr">{rate(recv[at])} Mb/s</b></p>
            {#if sent[at] != null}<p><i class="sw-sent"></i>{t("sentNow")}<b class="ltr">{rate(sent[at])} Mb/s</b></p>{/if}
          {/if}
        </div>
      </div>
    {/if}
  </div>
  {#if to > from}<div class="ac-x" aria-hidden="true">{#each [0, 0.25, 0.5, 0.75, 1] as f}<span>{tickText(from + f * (to - from))}</span>{/each}</div>{/if}
</div>
{#if gaps}<p class="ac-gap"><i aria-hidden="true"></i>{t("notRecordedWhy")}</p>{/if}
