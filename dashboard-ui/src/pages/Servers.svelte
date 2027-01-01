<script>
  // This server and every joined one, with Easy connect: a one-time command run on another server.
  import { onDestroy } from "svelte";
  import Icon from "../lib/Icon.svelte";
  import { live } from "../lib/live.svelte.js";
  import { fleet, refreshFleet, localName, LOCAL, serverName } from "../lib/servers.svelte.js";
  import { createJoinCode, removeServer, renameServer } from "../lib/api.js";
  import SshAdd from "../lib/SshAdd.svelte";
  import { ask, say } from "../lib/actions.svelte.js";
  import { t, num, clock } from "../lib/i18n.svelte.js";
  import ServerCard from "../lib/ServerCard.svelte";

  let join = $state(null); // { code, command, expires }
  let left = $state(0);
  let making = $state(false);
  let ticker;
  let direction = $state("auto");
  let allowReverse = $state(false);
  let agentIp = $state("");
  let agentPort = $state();
  const reverse = $derived(direction === "reverse" || (direction === "auto" && allowReverse));
  const invalidPort = $derived(agentPort != null && (!Number.isInteger(agentPort) || agentPort < 1024 || agentPort > 65535));
  const incomplete = $derived(reverse && (invalidPort || (direction === "reverse" && !agentIp.trim())));

  function tick() {
    left = join ? Math.max(0, join.expires - Math.floor(Date.now() / 1000)) : 0;
  }

  async function makeCommand() {
    making = true;
    try {
      const { status, data } = await createJoinCode(reverse
        ? { direction, agent_ip: agentIp.trim(), agent_port: agentPort ?? undefined, discover: direction === "auto" && !agentIp.trim() }
        : { direction });
      if (status === 400) return say(t("badAgentEndpoint"), true);
      if (status !== 200) return say(data?.detail ?? t("joinFail"), true);
      join = data;
      tick();
      clearInterval(ticker);
      ticker = setInterval(tick, 1000);
    } catch {
      say(t("joinFail"), true);
    } finally {
      making = false;
    }
  }

  async function copy(text, node) {
    try {
      await navigator.clipboard.writeText(text);
      return say(t("copied"));
    } catch {
      const range = document.createRange();
      range.selectNodeContents(node);
      getSelection().removeAllRanges();
      getSelection().addRange(range);
      say(t("copyFail"), true);
    }
  }

  function askRemove(server) {
    ask(t("removeQ", server.name), t("removeText"), t("removeSrv"), async () => {
      try {
        const { status, data } = await removeServer(server.id);
        if (status === 200) {
          say(t("removedT", server.name));
          refreshFleet();
        } else say(data?.detail ?? t("failedT", server.name), true);
      } catch { say(t("slowShort"), true); }
    });
  }

  // Renaming: which card is being renamed, and the text typed so far.
  let naming = $state(null);
  let nameText = $state("");
  let nameBad = $state(false);
  let saving = $state(false);
  const NAME_OK = /^[\p{L}\p{N} ()#._-]{0,40}$/u;

  function startRename(id, current) {
    naming = id;
    nameText = current;
    nameBad = false;
  }

  async function saveName(id, own) {
    const text = nameText.trim().replace(/\s+/g, " ");
    if (!NAME_OK.test(text)) return (nameBad = true);
    saving = true;
    try {
      const { status } = await renameServer(id, text === own ? "" : text);
      if (status === 200) {
        naming = null;
        say(text && text !== own ? t("renamedT", text) : t("renameResetT", own));
        refreshFleet();
      } else if (status === 400) nameBad = true;
      else say(t("renameFail"), true);
    } catch { say(t("slowShort"), true); }
    finally { saving = false; }
  }

  function nameKeys(event, id, own) {
    if (event.key === "Enter") { event.preventDefault(); saveName(id, own); }
    else if (event.key === "Escape") naming = null;
  }

  function focus(node) { node.focus(); node.select(); }

  /** This server and every joined one, in the shape a card reads. */
  const places = $derived([
    ...(live.snapshot ? [{ id: LOCAL, name: localName(live.snapshot.host?.hostname), own: fleet.localName ? live.snapshot.host?.hostname ?? "" : "", online: true, host: live.snapshot.host, version: live.snapshot.version, tunnels: live.snapshot.tunnels ?? [], address: fleet.localAddress }] : []),
    ...fleet.list.map((s) => ({ id: s.id, name: s.name, own: s.joined_name && s.joined_name !== s.name ? s.joined_name : "", online: s.online, host: s.snapshot?.host, version: s.hello?.version, arch: s.hello?.arch, tunnels: s.snapshot?.tunnels ?? [], endpoint: s.agent_endpoint, hello: s.hello, lastSeen: s.last_seen })),
  ]);

  const mmss = (s) => `${num(Math.floor(s / 60))}:${num(s % 60).padStart(2, num(0))}`;
  let cmdBox = $state();
  let cmdShort = $state();

  onDestroy(() => clearInterval(ticker));
</script>

{#snippet agentAddressField()}
  <label class="flabel" for="agent-ip">{t("agentAddress")}</label>
  <input id="agent-ip" class="input ltr" bind:value={agentIp} disabled={making} maxlength="45" autocomplete="off"
    required={direction === "reverse"} placeholder={direction === "auto" ? t("pairAutomatic") : ""} />
{/snippet}

{#snippet agentPortField()}
  <label class="flabel" for="agent-port">{t("agentPort")}</label>
  <input id="agent-port" class="input ltr" type="number" min="1024" max="65535" step="1" bind:value={agentPort}
    disabled={making} placeholder={t("pairAutomatic")} aria-invalid={invalidPort} />
{/snippet}

<div class="sc-grid">
  {#each places as p (p.id)}
    <ServerCard place={p} editing={naming === p.id} onrename={() => startRename(p.id, p.name)} onremove={p.id === LOCAL ? null : () => askRemove(p)}>
      {#snippet form()}{@render nameForm(p.id, p.own || p.name)}{/snippet}
      {#snippet notes()}
        {#if p.endpoint}<p class="muted small m0">{t("pairEndpoint")} <bdi dir="ltr">{p.endpoint}</bdi></p>{/if}
        {#if p.hello?.dashboards > 1 && p.online}<div class="note info" role="note"><Icon name="servers" /><span>{t("alsoManaged", p.hello.dashboards - 1)}</span></div>{/if}
        {#if p.online && p.hello?.route && p.hello.route !== "tls"}<div class="note info" role="note"><Icon name="route" /><span>{t("routeVia", t("routeName")[p.hello.route] ?? p.hello.route)}{#each p.hello.route_failed ?? [] as failed}<br /><span class="ltr small">{failed.why}</span>{/each}</span></div>{/if}
        {#if !p.online}<div class="note warn" role="note"><Icon name="warn" /><span>{p.lastSeen ? t("lastSeen", clock(p.lastSeen * 1000)) : t("neverSeen")} {t("offlineWhy")}</span></div>{/if}
      {/snippet}
    </ServerCard>
  {/each}
</div>

<section class="panel easy" aria-labelledby="easy-h">
  <div>
    <h2 id="easy-h">{t("easyT")}</h2>
    <p class="muted">{t("easyText")}</p>
    {#if !fleet.localAddressChosen && fleet.localAddresses.filter((a) => !a.includes(":")).length > 1}
      <div class="note warn mb12" role="note"><span>{t("addrSeveralNote", fleet.localAddress ?? "", serverName())} <a href="#/settings">{t("addrToSettings")}</a></span></div>
    {/if}
    <ol class="steps">
      <li>{t("easyStep1")}</li>
      <li>{t("easyStep2")}</li>
      <li>{t("easyStep3")}</li>
    </ol>
  </div>
  <div class="connect-card">
    {#if join && left > 0}
      {#if join.agent_port}
        <p class="muted small m0">{t("pairPortChosen", join.agent_port)}</p>
      {/if}
      <div class="flabel">{t("joinCmd")}</div>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <pre class="cmdline ltr" bind:this={cmdBox} tabindex="0">{join.command}</pre>
      <div class="row-flex">
        <button class="btn primary grow" onclick={() => copy(join.command, cmdBox)}><Icon name="copy" />{t("copy")}</button>
        <span class="muted small" aria-live="off">{t("expiresIn", mmss(left))}</span>
      </div>
      <details class="small">
        <summary>{t("haveEz")}</summary>
        <p class="muted">{t("haveEzText")}</p>
        <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
        <pre class="cmdline ltr" bind:this={cmdShort} tabindex="0">sudo eztunnel agent join {join.code}</pre>
        <button class="btn" onclick={() => copy(`sudo eztunnel agent join ${join.code}`, cmdShort)}><Icon name="copy" />{t("copy")}</button>
      </details>
    {:else}
      {#if join}<div class="note warn" role="note"><Icon name="warn" /><span>{t("joinExpired")}</span></div>{/if}
      <label class="flabel" for="direction">{t("directionLabel")}</label>
      <select class="input" id="direction" bind:value={direction} disabled={making}>
        <option value="auto">{t("dirAuto")}</option>
        <option value="normal">{t("dirNormal")}</option>
        <option value="reverse">{t("pairReverse")}</option>
      </select>
      {#if direction === "auto"}
        <label class="row-flex small"><input type="checkbox" bind:checked={allowReverse} disabled={making} />{t("reverseAlso")}</label>
      {/if}
      {#if reverse}
        {#if direction === "reverse"}
          {@render agentAddressField()}
          {@render agentPortField()}
          <p class="muted small m0">{t("reverseNote")}</p>
        {:else}
          <p class="muted small m0">{t(agentIp.trim() ? "reverseNote" : "pairDetectNote")}</p>
          <details class="small">
            <summary>{t("pairOverride")}</summary>
            {@render agentAddressField()}
            {@render agentPortField()}
          </details>
        {/if}
        {#if invalidPort}<p class="small m0" role="alert">{t("badAgentEndpoint")}</p>{/if}
      {/if}
      <button class="btn primary" onclick={makeCommand} disabled={making || incomplete} aria-busy={making}>
        <Icon name="servers" />{join ? t("joinNew") : t("joinMake")}
      </button>
      {#if !reverse}<p class="muted small m0">{t("joinNote")}</p>{/if}
    {/if}
  </div>
</section>

<SshAdd />

{#snippet nameForm(id, own)}
  <form class="rename" onsubmit={(e) => { e.preventDefault(); saveName(id, own); }}>
    <label class="sr" for="rename-{id}">{t("renameSrv")}</label>
    <input id="rename-{id}" class="input" maxlength="40" bind:value={nameText} use:focus onkeydown={(e) => nameKeys(e, id, own)} aria-invalid={nameBad} aria-describedby="rename-hint-{id}" placeholder={own} />
    <div class="row-flex">
      <button class="btn primary sm" type="submit" disabled={saving} aria-busy={saving}><Icon name="check" />{t("save")}</button>
      <button class="btn ghost sm" type="button" onclick={() => (naming = null)}>{t("cancel")}</button>
    </div>
    <p id="rename-hint-{id}" class="small m0" class:muted={!nameBad} class:bad-text={nameBad}>{nameBad ? t("renameBad") : t("renameHint", own)}</p>
  </form>
{/snippet}
