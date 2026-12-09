<script>
  // One action on several tunnels at once: start, stop, restart or delete, each tunnel in turn,
  // optionally also on its other end when that end is on a managed server. Deleting asks for the
  // number of tunnels to be typed, since it cannot be undone. Every tunnel's result is listed.
  import Icon from "./Icon.svelte";
  import { deleteTunnel } from "./api.js";
  import { otherEnds, pending, pendingKey, runAction, say } from "./actions.svelte.js";
  import { refreshFleet } from "./servers.svelte.js";
  import { t, num } from "./i18n.svelte.js";

  /** `action`: start | stop | restart | delete. `tunnels`: [{ name, pair }] on `server`. */
  let { action = "", tunnels = [], server = "local", onclose, ondone } = $props();
  let dialog = $state();
  let both = $state(true);
  let typed = $state("");
  let running = $state(false);
  /** [{ name, where, ok, text }] once done. */
  let results = $state(null);

  $effect(() => {
    if (action && dialog && !dialog.open) {
      both = true;
      typed = "";
      results = null;
      running = false;
      dialog.showModal();
    }
    if (!action && dialog?.open) dialog.close();
  });

  const others = $derived(tunnels.map((x) => ({ ...x, ends: otherEnds(x.name, server, x.pair ?? null).filter((o) => o.online) })));
  const withEnds = $derived(others.filter((x) => x.ends.length).length);
  const isDelete = $derived(action === "delete");
  const ready = $derived(!isDelete || typed.trim() === String(tunnels.length) || typed.trim() === num(tunnels.length));

  async function one(name, where, pair) {
    if (!isDelete) {
      const [text, bad] = await runAction(name, action, where, true);
      return { ok: !bad, text };
    }
    const k = pendingKey(name, where);
    if (pending[k] || pending[`${where}/*`] || pending["*"]) return { ok: false, text: t("busyT") };
    pending[k] = "delete";
    try {
      const { status, data } = await deleteTunnel(name, where, pair);
      if (status === 200) return { ok: true, text: t("deletedT", name) };
      return { ok: false, text: `${name}: ${data?.error === "pair_changed" ? t("pairChangedT") : data?.detail ?? t("failedShort")}` };
    } catch {
      return { ok: false, text: `${name}: ${t("slowShort")}` };
    } finally {
      delete pending[k];
    }
  }

  async function run() {
    if (!ready || running) return;
    running = true;
    // A second try after a partial failure does only what did not work yet.
    const succeeded = new Set((results ?? []).filter((r) => r.ok).map((r) => r.key));
    const done = (results ?? []).filter((r) => r.ok);
    const step = async (name, where, whereName, pair) => {
      const k = `${where}/${name}`;
      if (succeeded.has(k)) return;
      done.push({ key: k, name, where: whereName, ...(await one(name, where, pair)) });
      results = [...done];
    };
    for (const x of others) {
      await step(x.name, server, "", x.pair ?? null);
      if (both) for (const o of x.ends) await step(o.name, o.server, o.serverName, x.pair ?? null);
    }
    running = false;
    if (isDelete) refreshFleet();
    const bad = done.filter((r) => !r.ok).length;
    if (!bad) {
      say(t("bulkDoneT", t(action), done.length));
      ondone?.();
      shut();
    }
  }

  function shut() {
    if (dialog?.open) dialog.close();
    onclose?.();
  }
</script>

<dialog bind:this={dialog} class="bulk-panel" aria-labelledby="bulk-title" onclose={() => onclose?.()} oncancel={(e) => { e.preventDefault(); if (!running) shut(); }}>
  <div class="dlg-h">
    <span class="dlg-ico" class:bad={isDelete}><Icon name={isDelete ? "trash" : action === "stop" ? "stop" : action === "start" ? "play" : "restart"} /></span>
    <h2 id="bulk-title">{t("bulkQ", t(action), tunnels.length)}</h2>
    <button class="btn icon ghost" onclick={shut} disabled={running} aria-label={t("close")}><Icon name="x" /></button>
  </div>
  <div class="dlg-b">
    <ul class="bulk-names">
      {#each tunnels as x (x.name)}<li class="code-chip ltr">{x.name}</li>{/each}
    </ul>
    {#if withEnds}
      <label class="chk mt12"><input type="checkbox" bind:checked={both} disabled={running} /><span>{t("bulkBoth", withEnds)}</span></label>
    {/if}
    {#if isDelete}
      <div class="note bad mt12" role="note"><Icon name="warn" /><span>{t("bulkDeleteText")}</span></div>
      <label class="flabel mt12" for="bulk-typed">{t("bulkType", num(tunnels.length))}</label>
      <input id="bulk-typed" class="input ltr" inputmode="numeric" bind:value={typed} disabled={running} autocomplete="off" />
    {:else if action !== "start"}
      <p class="muted small mt12 m0">{t(action === "stop" ? "stopText" : "restartText")}</p>
    {/if}
    {#if results}
      <ul class="bulk-results" aria-live="polite">
        {#each results as r}
          <li class:bad-t={!r.ok}><Icon name={r.ok ? "check" : "warn"} /><span>{r.text}{#if r.where} <span class="muted">· {r.where}</span>{/if}</span></li>
        {/each}
      </ul>
    {/if}
  </div>
  <div class="dlg-f">
    <button class="btn" onclick={shut} disabled={running}>{results && !running ? t("close") : t("cancel")}</button>
    <button class="btn {isDelete ? 'danger' : 'primary'}" onclick={run} disabled={!ready || running} aria-busy={running}>
      {running ? t("bulkWorking") : t("bulkGo", t(action), tunnels.length)}
    </button>
  </div>
</dialog>
