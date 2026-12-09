<script>
  // A history drawn as a row of bars, oldest left, newest right. Each bar is one sample (or one
  // group of them); an idle sample still shows a short stub so the row reads as time passing.
  // With `levels`, bars over 60 and 85 percent take the warning and alarm colours; the newest bar
  // is the signal colour. With `below`, a second series hangs under the axis (sent under
  // received, written under read), scaled together with the first.
  let { values = [], below = null, count = 60, max = null, levels = false, label = "" } = $props();
  const W = 600;
  const H = 72;
  const gap = 0.28;

  const slots = $derived(Math.max(count, 1));
  const step = $derived(W / slots);
  const top = $derived(below ? H / 2 - 1 : H);
  const scale = $derived(max ?? Math.max(1e-9, ...values.filter((v) => v != null), ...(below ?? []).filter((v) => v != null)));
  /** Bars right-aligned: a short history fills from the right, as new samples arrive. */
  const offset = $derived(slots - values.length);

  function height(v, room) {
    if (v == null) return 0;
    return Math.max(2, Math.min(room, (v / scale) * room));
  }
  function tone(v, i, list) {
    if (i === list.length - 1) return "now";
    if (!levels || v == null) return "";
    return v >= 85 ? "hot" : v >= 60 ? "busy" : "";
  }
</script>

<svg class="bars" class:split={below} viewBox="0 0 {W} {H}" preserveAspectRatio="none" role="img" aria-label={label}>
  {#if !below}
    {#each [0.25, 0.5, 0.75] as g}<line class="bars-grid" x1="0" x2={W} y1={H - g * H} y2={H - g * H} />{/each}
  {:else}
    <line class="bars-axis" x1="0" x2={W} y1={H / 2} y2={H / 2} />
  {/if}
  {#each values as v, i}
    {@const h = height(v, top)}
    {#if v == null}
      <rect class="bars-gap" x={(offset + i) * step + step * gap / 2} y={top - 1} width={step * (1 - gap)} height="1" />
    {:else}
      <rect class="bar {tone(v, i, values)}" x={(offset + i) * step + step * gap / 2} y={top - h} width={step * (1 - gap)} height={h} rx="1.5" />
    {/if}
  {/each}
  {#if below}
    {#each below as v, i}
      {#if v != null}
        <rect class="bar low {i === below.length - 1 ? 'now' : ''}" x={(slots - below.length + i) * step + step * gap / 2} y={H / 2 + 1} width={step * (1 - gap)} height={height(v, H / 2 - 1)} rx="1.5" />
      {/if}
    {/each}
  {/if}
</svg>
