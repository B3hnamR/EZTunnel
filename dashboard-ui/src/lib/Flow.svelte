<script>
  // The traffic itself: blocks running between this server and each tunnel's other end. Blue is
  // received, white sent and red lost, each in its real share; a busier tunnel is thicker and
  // faster. An idle one is a still dotted line, a broken one stops short.
  // `lanes`: { id, name, href, end, down, up, loss, mark }.
  import { look } from "./theme.svelte.js";
  import { t, ui } from "./i18n.svelte.js";
  import { speed } from "./format.js";
  import { motion } from "./motion.svelte.js";
  import FlowKey from "./FlowKey.svelte";
  import { CELL, IDLE, strength, pace, streamColours, sentRows, drawColumn } from "./streamblocks.js";
  let { lanes } = $props();
  let canvas = $state();
  let colours = {};
  const shift = {};
  function draw() {
    const w = canvas.clientWidth, h = canvas.clientHeight, k = Math.min(2, devicePixelRatio || 1);
    if (!w) return;
    if (canvas.width !== Math.round(w * k) || canvas.height !== Math.round(h * k)) { canvas.width = Math.round(w * k); canvas.height = Math.round(h * k); }
    const g = canvas.getContext("2d");
    g.setTransform(k, 0, 0, k, 0, 0);
    g.clearRect(0, 0, w, h);
    if (ui.lang === "fa") { g.translate(w, 0); g.scale(-1, 1); }
    const cols = Math.floor(w / CELL), row = h / lanes.length;
    // Too narrow for the streams to part from one mouth (a phone): each runs straight to its tunnel.
    const straight = cols < 24;
    lanes.forEach((lane, i) => {
      const total = lane.down + lane.up, share = strength(total), on = (lane.mark === "ok" || lane.mark === "warn") && total >= IDLE;
      const half = on ? Math.max(1, Math.round(share * 3.4)) : 0, sent = sentRows(half * 2 + 1, lane.down, lane.up);
      const moved = Math.floor(shift[lane.id] ?? 0);
      const y1 = (i + 0.5) * row;
      for (let c = 0; c < cols; c++) {
        const u = c / cols, bend = Math.min(1, u / 0.66), ease = bend * bend * (3 - 2 * bend);
        const y = straight ? y1 : h / 2 + (y1 - h / 2) * ease;
        const fade = straight ? 0.3 + 0.7 * u : Math.min(1, u * 9);
        const at = (j) => Math.round(y / CELL + j) * CELL - 2;
        if (on) drawColumn(g, colours, { c, half, y: at, moved, id: i + 1, share, sent, loss: lane.loss, fade });
        else if (c % 3 === 0 && !(lane.mark === "bad" && u > 0.6 && u <= 0.82)) {
          // Nothing flows: dots show the tunnel is there, fainter when it is not connected.
          g.globalAlpha = fade * 0.9;
          g.fillStyle = lane.mark === "bad" ? (u > 0.82 && u < 0.9 ? colours.lost : colours.quiet) : lane.mark === "off" ? colours.quiet : colours.idle;
          g.fillRect(c * CELL, at(0), 3, 3);
        }
      }
    });
  }

  $effect(() => {
    if (!canvas) return;
    JSON.stringify(look);
    ui.lang;
    colours = streamColours(canvas);
    draw();
    const seen = new ResizeObserver(draw);
    seen.observe(canvas);
    return () => seen.disconnect();
  });
  // Sixteen steps a second: the blocks jump from cell to cell, and the page stays light.
  $effect(() => {
    if (!canvas || !motion.on) return;
    const timer = setInterval(() => {
      if (document.hidden || !canvas.clientWidth) return;
      for (const l of lanes) shift[l.id] = (shift[l.id] ?? 0) + pace(strength(l.down + l.up));
      draw();
    }, 62);
    return () => clearInterval(timer);
  });
</script>

<div class="flow">
  <div class="flow-c"><canvas bind:this={canvas} aria-hidden="true"></canvas></div>
  <ul>
    {#each lanes as lane (lane.id)}
      <li><a href={lane.href}><span class="mark {lane.mark}"></span><span class="flow-n"><b class="ltr">{lane.name}</b><small>{lane.end}</small></span><span class="flow-r ltr">{lane.mark === "ok" || lane.mark === "warn" ? speed(lane.down)[0] : "-"}<small>{lane.mark === "ok" || lane.mark === "warn" ? speed(lane.down)[1] : ""}</small><span class="sr">{t("recvNow")}</span></span></a></li>
    {/each}
  </ul>
  <FlowKey />
</div>
