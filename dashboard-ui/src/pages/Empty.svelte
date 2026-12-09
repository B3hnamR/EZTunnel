<script>
  // The first run: no tunnel anywhere yet. Two steps, each marked done when it is: join the other
  // server, then make the first tunnel on the pair. The terminal stays an option.
  import Icon from "../lib/Icon.svelte";
  import NewTunnelPanel from "../lib/NewTunnelPanel.svelte";
  import { fleet } from "../lib/servers.svelte.js";
  import { t, num } from "../lib/i18n.svelte.js";

  let creating = $state(false);
  const joined = $derived(fleet.list.length);
  const online = $derived(fleet.list.filter((s) => s.online).length);
</script>

<section class="panel first-run" aria-labelledby="fr-h">
  <h2 id="fr-h">{t("frT")}</h2>
  <p class="muted m0">{t("frText")}</p>
  <ol class="fr-steps">
    <li class:done={joined > 0}>
      <span class="fr-n" aria-hidden="true">{#if joined}<Icon name="check" />{:else}1{/if}</span>
      <div class="grow">
        <b>{t("frStep1")}</b>
        <p class="muted small m0">{joined ? t("frJoined", num(joined), num(online)) : t("frStep1Text")}</p>
      </div>
      <a class="btn" class:primary={!joined} href="#/servers"><Icon name="servers" />{joined ? t("frMore") : t("frAdd")}</a>
    </li>
    <li class:off={!joined}>
      <span class="fr-n" aria-hidden="true">2</span>
      <div class="grow">
        <b>{t("frStep2")}</b>
        <p class="muted small m0">{joined ? t("frStep2Text") : t("frStep2Wait")}</p>
      </div>
      <button class="btn" class:primary={joined > 0} onclick={() => (creating = true)} disabled={!online} aria-haspopup="dialog"><Icon name="plus" />{t("newTunnel")}</button>
    </li>
  </ol>
  <p class="small muted m0">{t("frTest")} <a href="#/conntest">{t("conntest")}</a></p>
  <p class="small muted m0">{t("frTerminal")} <span class="code-chip ltr">sudo eztunnel</span></p>
</section>

<NewTunnelPanel open={creating} onclose={() => (creating = false)} />
