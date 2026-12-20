<script>
  // Search everything: tunnels on every server, servers, pages and a few actions. Ctrl K opens it.
  import { tick } from "svelte";
  import Icon from "./Icon.svelte";
  import { live } from "./live.svelte.js";
  import { fleet, localName } from "./servers.svelte.js";
  import { t, ui, setLang } from "./i18n.svelte.js";
  import { tunnelState, transportLabel, shownTransport, plainDigits } from "./view.js";
  import { look, flipMode } from "./theme.svelte.js";

  let { pages } = $props();
  let box = $state();
  let field = $state();
  let query = $state("");
  let at = $state(0);
  let isOpen = $state(false);

  export async function open() {
    if (box.open) return;
    query = "";
    at = 0;
    isOpen = true;
    box.showModal();
    await tick();
    field.focus();
  }

  const places = $derived([{ id: "local", name: localName(live.snapshot?.host?.hostname), tunnels: live.snapshot?.tunnels ?? [], online: true }, ...fleet.list.map((s) => ({ id: s.id, name: s.name, tunnels: s.snapshot?.tunnels ?? [], online: s.online }))]);
  const all = $derived.by(() => {
    if (!isOpen) return [];
    const acts = [
      { icon: "sun", label: t(look.m === "dark" ? "toLight" : "toDark"), run: flipMode },
      { icon: "globe", label: t("langName"), side: t("lang"), run: () => setLang(ui.lang === "en" ? "fa" : "en") },
    ].map((x) => ({ ...x, group: "cmdDo" }));
    const tunnels = places.flatMap((p) => p.tunnels.map((x) => ({ group: "tunnels", mark: tunnelState(x)[0], label: x.name, latin: true, side: p.name, words: `${transportLabel(shownTransport(x))} ${(x.carry?.ports ?? []).join(" ")} ${x.link ?? ""}`, go: `#/tunnel?t=${encodeURIComponent(x.name)}${p.id === "local" ? "" : `&s=${encodeURIComponent(p.id)}`}` })));
    const servers = places.map((p) => ({ group: "servers", mark: p.online ? "ok" : "off", label: p.name, latin: true, go: `#/monitor${p.id === "local" ? "" : `?s=${encodeURIComponent(p.id)}`}` }));
    const goes = pages.map(([path, page]) => ({ group: "cmdGo", icon: page.icon, label: t(page.title), words: path, go: `#/${path}` }));
    return [...tunnels, ...servers, ...goes, ...acts];
  });
  const found = $derived.by(() => {
    const words = plainDigits(query).toLowerCase().split(/\s+/).filter(Boolean);
    return all.filter((x) => words.every((w) => `${x.label} ${x.side ?? ""} ${x.words ?? ""}`.toLowerCase().includes(w)));
  });

  function pick(item) {
    if (!item) return;
    box.close();
    if (item.go) location.hash = item.go;
    else item.run();
  }
  function keys(event) {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (step && found.length) {
      event.preventDefault();
      at = (at + step + found.length) % found.length;
      tick().then(() => document.getElementById(`cmd-${at}`)?.scrollIntoView({ block: "nearest" }));
    } else if (event.key === "Enter") {
      event.preventDefault();
      pick(found[at]);
    }
  }
</script>

<svelte:window onkeydown={(e) => { if ((e.ctrlKey || e.metaKey) && e.code === "KeyK") { e.preventDefault(); open(); } }} />

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_noninteractive_element_interactions -->
<dialog class="cmd" bind:this={box} aria-label={t("cmdHint")} onclose={() => (isOpen = false)} onclick={(e) => e.target === box && box.close()}>
  {#if isOpen}
    <div class="cmd-in"><Icon name="search" /><input bind:this={field} bind:value={query} oninput={() => (at = 0)} onkeydown={keys} role="combobox" aria-expanded="true" aria-controls="cmd-list" aria-activedescendant="cmd-{at}" aria-label={t("cmdHint")} placeholder={t("cmdHint")} autocomplete="off" spellcheck="false" /></div>
    <ul id="cmd-list" role="listbox" aria-label={t("cmdFind")}>
      {#each found as item, i}
        {#if item.group !== found[i - 1]?.group}<li class="cmd-g" role="presentation">{t(item.group)}</li>{/if}
        <li id="cmd-{i}" role="option" aria-selected={i === at} onclick={() => pick(item)} onpointermove={() => (at = i)}>
          {#if item.icon}<Icon name={item.icon} />{:else}<span class="mark {item.mark}"></span>{/if}
          <span class:ltr={item.latin}>{item.label}</span>{#if item.side}<em>{item.side}</em>{/if}
        </li>
      {:else}
        <li class="cmd-none">{t("cmdNone")}</li>
      {/each}
    </ul>
  {/if}
</dialog>
