<script>
  // One tunnel between its two ends, with its traffic running through it: blue received, white
  // sent, red lost; more traffic is thicker and faster. `mark` is its state.
  import { look } from "./theme.svelte.js";
  import { ui } from "./i18n.svelte.js";
  import { motion } from "./motion.svelte.js";
  import { CELL, IDLE, strength, pace, streamColours, sentRows, drawColumn } from "./streamblocks.js";
  let { down = 0, up = 0, loss = 0, mark = "off" } = $props();
  let canvas = $state();
  let seen = $state(false);
  let moved = 0;
  const linked = $derived(mark === "ok" || mark === "warn");
  const on = $derived(linked && down + up >= IDLE);
  const share = $derived(strength(down + up));
  function draw() {
    const w = canvas.clientWidth, h = canvas.clientHeight, k = Math.min(2, devicePixelRatio || 1);
    if (!w) return;
    if (canvas.width !== Math.round(w * k) || canvas.height !== Math.round(h * k)) { canvas.width = Math.round(w * k); canvas.height = Math.round(h * k); }
    const g = canvas.getContext("2d"), colours = streamColours(canvas);
    g.setTransform(k, 0, 0, k, 0, 0);
    g.clearRect(0, 0, w, h);
    if (ui.lang === "fa") { g.translate(w, 0); g.scale(-1, 1); }
    const cols = Math.floor(w / CELL), mid = Math.floor(Math.floor(h / CELL) / 2);
    const half = on ? Math.max(1, Math.round(share * (mid - 0.4))) : 0, sent = sentRows(half * 2 + 1, down, up);
    for (let c = 0; c < cols; c++) {
      const u = c / cols;
      if (on) {
        // The stream narrows into each end, as a tunnel does at its mouths.
        const mouth = Math.min(1, Math.min(u, 1 - u) * 7);
        drawColumn(g, colours, { c, half, y: (j) => (mid + j) * CELL, moved: Math.floor(moved), id: 1, share, sent, loss, reach: Math.max(0.5, half * mouth * (2 - mouth)) });
      } else if (c % 2 === 0 && !(mark === "bad" && u > 0.44 && u < 0.56)) {
        g.globalAlpha = 1;
        g.fillStyle = mark === "bad" && Math.abs(u - 0.5) < 0.085 ? colours.lost : linked ? colours.idle : colours.quiet;
        g.fillRect(c * CELL, mid * CELL, 4, 4);
      }
    }
  }
  $effect(() => {
    if (!canvas) return;
    JSON.stringify(look);
    ui.lang;
    draw();
    const size = new ResizeObserver(draw), view = new IntersectionObserver(([e]) => (seen = e.isIntersecting));
    size.observe(canvas);
    view.observe(canvas);
    return () => { size.disconnect(); view.disconnect(); };
  });
  $effect(() => {
    if (!canvas || !seen || !motion.on || !on) return;
    const timer = setInterval(() => {
      if (document.hidden) return;
      moved += pace(share);
      draw();
    }, 62);
    return () => clearInterval(timer);
  });
</script>

<div class="stream"><canvas bind:this={canvas} aria-hidden="true"></canvas></div>
