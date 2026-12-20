<script>
  // The page's own backdrop: light falling across a field of the blocks the logo is built from.
  // It is drawn once and again only when the size, the look or the traffic level changes.
  import { look } from "./theme.svelte.js";
  let { level = 0, strength = 1 } = $props();
  let canvas = $state();
  const PITCH = 8;
  const BLOCK = 4;
  // An 8 by 8 ordered pattern: it turns a smooth fall of light into blocks, with no banding.
  const ORDER = [0, 32, 8, 40, 2, 34, 10, 42, 48, 16, 56, 24, 50, 18, 58, 26, 12, 44, 4, 36, 14, 46, 6, 38, 60, 28, 52, 20, 62, 30, 54, 22, 3, 35, 11, 43, 1, 33, 9, 41, 51, 19, 59, 27, 49, 17, 57, 25, 15, 47, 7, 39, 13, 45, 5, 37, 63, 31, 55, 23, 61, 29, 53, 21];
  const step = $derived(Math.round(Math.min(1, Math.max(0, level)) * 6) / 6);

  function draw() {
    const w = canvas.clientWidth, h = canvas.clientHeight, k = Math.min(2, devicePixelRatio || 1);
    canvas.width = w * k;
    canvas.height = h * k;
    const g = canvas.getContext("2d");
    g.scale(k, k);
    g.fillStyle = getComputedStyle(canvas).color;
    const most = look.p && look.ac ? (look.m === "dark" ? 0.3 : 0.2) : look.m === "dark" ? 0.11 : 0.085;
    const flip = document.documentElement.dir === "rtl";
    const cols = Math.ceil(w / PITCH), rows = Math.ceil(h / PITCH);
    for (let y = 0; y < rows; y++) {
      for (let x = 0; x < cols; x++) {
        const u = (flip ? cols - x : x) / cols, v = y / rows;
        // Two soft beams from the top: the far one is wide, the near one follows the traffic.
        const a = Math.exp(-(((u - 0.74 + v * 0.22) / 0.2) ** 2)) * (1 - v) ** 1.5;
        const b = Math.exp(-(((u - 0.34 + v * 0.3) / (0.09 + step * 0.1)) ** 2)) * (1 - v) ** 2 * (0.35 + step * 0.5);
        const light = Math.min(1, a * 0.85 + b);
        if (light * 64 <= ORDER[(y % 8) * 8 + (x % 8)] + 3) continue;
        g.globalAlpha = most * strength * (0.35 + 0.65 * light);
        g.fillRect(x * PITCH, y * PITCH, BLOCK, BLOCK);
      }
    }
  }
  $effect(() => {
    if (!canvas) return;
    JSON.stringify(look);
    step;
    strength;
    const seen = new ResizeObserver(draw);
    seen.observe(canvas);
    return () => seen.disconnect();
  });
</script>

<canvas class="field" bind:this={canvas} aria-hidden="true"></canvas>
