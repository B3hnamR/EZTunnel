<script>
  // A day of one tunnel as 48 half-hour bars: the height is its traffic, a stub means none.
  import { t } from "./i18n.svelte.js";
  let { points = [] } = $props();
  const N = 48;
  const groups = $derived.by(() => {
    if (!points.length) return [];
    const size = points.length / N;
    return [...Array(N)].map((_, i) => {
      const part = points.slice(Math.floor(i * size), Math.max(Math.floor(i * size) + 1, Math.floor((i + 1) * size))).filter((p) => p.down != null);
      return part.length ? part.reduce((s, p) => s + p.down + p.up, 0) / part.length : 0;
    });
  });
  const top = $derived(Math.max(1, ...groups));
</script>

<svg class="daybars" viewBox="0 0 {N * 5} 24" preserveAspectRatio="none" role="img" aria-label={t("day24")}>
  {#each Array(N) as _, i}
    {@const v = groups[i] ?? 0}
    {@const h = v ? Math.max(4, (v / top) * 24) : 2}
    <rect class:none={!v} x={i * 5} y={24 - h} width="3" height={h} />
  {/each}
</svg>
