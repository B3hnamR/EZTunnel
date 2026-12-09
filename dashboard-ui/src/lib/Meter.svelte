<script>
  // How full something is, as a row of segments: lit up to the share used, the last lit one in
  // the warning or alarm colour once it passes 80 or 92 percent.
  let { value = null, segments = 24, label = "" } = $props();
  const lit = $derived(value == null ? 0 : Math.max(value > 0 ? 1 : 0, Math.round((Math.min(100, value) / 100) * segments)));
  const level = $derived(value == null ? "" : value >= 92 ? "hot" : value >= 80 ? "busy" : "");
</script>

<div class="meter {level}" role="meter" aria-label={label} aria-valuemin="0" aria-valuemax="100" aria-valuenow={value == null ? undefined : Math.round(value)}>
  {#each Array(segments) as _, i}<span class:on={i < lit} class:edge={i === lit - 1}></span>{/each}
</div>
