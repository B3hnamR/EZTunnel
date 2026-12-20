<script>
  // The actions of one row behind a button. `items`: { icon, label, run | href, danger, off }, or null for a rule.
  import Icon from "./Icon.svelte";
  let { label, items } = $props();
  let button = $state();
  let menu = $state();
  let open = $state(false);

  function place(node) {
    const b = button.getBoundingClientRect();
    const rtl = document.documentElement.dir === "rtl";
    const left = rtl ? b.left : b.right - node.offsetWidth;
    node.style.left = `${Math.max(8, Math.min(innerWidth - node.offsetWidth - 8, left))}px`;
    node.style.top = `${b.bottom + node.offsetHeight + 8 > innerHeight ? Math.max(8, b.top - node.offsetHeight - 4) : b.bottom + 4}px`;
    node.querySelector("button:not(:disabled),a")?.focus({ preventScroll: true });
  }
  function close(back) {
    open = false;
    if (back) button.focus();
  }
  function keys(event) {
    const list = [...menu.querySelectorAll("button:not(:disabled),a")];
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step) {
      event.preventDefault();
      list[(list.indexOf(document.activeElement) + step + list.length) % list.length].focus();
    } else if (event.key === "Escape") close(true);
    else if (event.key === "Tab") close(false);
  }
</script>

<svelte:window onpointerdown={(e) => open && !menu?.contains(e.target) && !button.contains(e.target) && close(false)} onscroll={() => open && close(false)} onresize={() => open && close(false)} />

<button class="btn ghost icon" bind:this={button} onclick={() => (open = !open)} aria-haspopup="menu" aria-expanded={open} aria-label={label}><Icon name="more" /></button>
{#if open}
  <div class="menu" role="menu" tabindex="-1" aria-label={label} bind:this={menu} use:place onkeydown={keys}>
    {#each items as item}
      {#if !item}<hr />
      {:else if item.href}<a role="menuitem" href={item.href} onclick={() => close(false)}><Icon name={item.icon} />{item.label}</a>
      {:else}<button role="menuitem" class:danger={item.danger} disabled={item.off} onclick={() => { close(true); item.run(); }}><Icon name={item.icon} />{item.label}</button>{/if}
    {/each}
  </div>
{/if}
