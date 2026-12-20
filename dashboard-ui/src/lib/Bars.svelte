<script>
  // A history drawn in blocks, oldest left, newest right: one column of blocks per sample, or per
  // group of them where there is no room. With `levels`, samples over 60 and 85 percent take the
  // warning and alarm colours; the newest is the signal colour. With `below`, a second series
  // hangs under the axis (sent under received, written under read), on the same scale.
  import { look } from "./theme.svelte.js";
  import { drawBars } from "./blockchart.js";
  let { values = [], below = null, count = 60, max = null, levels = false, label = "" } = $props();
  let canvas = $state();
  $effect(() => {
    if (!canvas) return;
    JSON.stringify(look);
    const draw = () => drawBars(canvas, { values, below, count, max, levels });
    draw();
    const seen = new ResizeObserver(draw);
    seen.observe(canvas);
    return () => seen.disconnect();
  });
</script>

<div class="bbars" role="img" aria-label={label}><canvas bind:this={canvas} aria-hidden="true"></canvas></div>
