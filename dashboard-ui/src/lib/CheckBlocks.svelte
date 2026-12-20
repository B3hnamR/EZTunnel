<script>
  // One block per check, worst first: the score you can count. `levels`: "bad", "warn" or "ok".
  let { levels = [], label = "" } = $props();
  const ORDER = { bad: 0, warn: 1, ok: 2 };
  const list = $derived([...levels].sort((a, b) => ORDER[a] - ORDER[b]));
</script>

<span class="cb" role="img" aria-label={label}>{#each list as level}<i class={level}></i>{/each}</span>
