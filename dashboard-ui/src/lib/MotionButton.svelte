<script>
  // Stops and starts the moving streams.
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte.js";
  import { motion, flipMotion } from "./motion.svelte.js";
  const label = $derived(t(motion.on ? "motionStop" : "motionGo"));
</script>

<button type="button" class="btn ghost icon motion-btn" onclick={flipMotion} title={label} aria-label={label}><Icon name={motion.on ? "pause" : "play"} /></button>
