<script>
  // What the colours of a stream mean, a button that explains the rest, and one that stops the
  // movement. The explanation is a native popover: Escape or a click outside closes it.
  import Icon from "./Icon.svelte";
  import MotionButton from "./MotionButton.svelte";
  import { t } from "./i18n.svelte.js";
  const id = `fk-${Math.random().toString(36).slice(2, 8)}`;
  const ROWS = [["recv", "recv", "fkRecv"], ["sent", "sent", "fkSent"], ["lost", "lostB", "fkLost"], ["size", "fkSizeT", "fkSize"], ["idle", "fkIdleT", "fkIdle"], ["broken", "fkBrokenT", "fkBroken"]];
  let button = $state();
  let box = $state();
  function place(event) {
    if (event.newState !== "open") return;
    const b = button.getBoundingClientRect(), w = box.offsetWidth, h = box.offsetHeight;
    box.style.left = `${Math.max(12, Math.min(innerWidth - w - 12, b.left + b.width / 2 - w / 2))}px`;
    box.style.top = `${b.bottom + h + 20 > innerHeight ? Math.max(12, b.top - h - 8) : b.bottom + 8}px`;
  }
</script>

<svelte:window onscroll={() => box?.matches(":popover-open") && box.hidePopover()} />

<div class="flow-key legend"><span><i class="sw-recv"></i>{t("recv")}</span><span><i class="sw-sent"></i>{t("sent")}</span><span><i class="sw-lost"></i>{t("lostB")}</span>
  <span class="fk-b"><button type="button" class="btn ghost icon motion-btn" bind:this={button} popovertarget={id} aria-label={t("fkHelp")} title={t("fkHelp")}><Icon name="note" /></button><MotionButton /></span>
</div>
<div class="fk-pop" popover="auto" {id} bind:this={box} ontoggle={place} role="dialog" aria-label={t("fkHelp")}>
  <b class="fk-t">{t("fkHelp")}</b>
  <dl>{#each ROWS as [kind, name, text]}<div><dt><span class="fk-s {kind}" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i></span>{t(name)}</dt><dd>{t(text)}</dd></div>{/each}</dl>
</div>
