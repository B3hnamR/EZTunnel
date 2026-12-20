<script>
  // The theme and its accent colour.
  import { t, ui, num } from "./i18n.svelte.js";
  import { look, setLook, sameLook, THEMES, ACCENTS, vars } from "./theme.svelte.js";

  /** Custom properties on one element, through the style object (no style attributes allowed). */
  function paint(node, values) {
    const set = (all) => { for (const [k, v] of Object.entries(all)) node.style.setProperty(`--${k}`, v); };
    set(values);
    return { update: set };
  }
  const preview = (x) => { const v = vars(x); return { pb: v.page, pp: v.surface, pl: v.line, pt: v.text, ps: v["text-2"], pn: v.fill, pa: v.accent, pc: v.chrome }; };
</script>

<section class="panel" aria-labelledby="lk-theme">
  <h2 id="lk-theme" class="sec-h">{t("themeH")}</h2>
  <p class="muted small">{t("themeP")}</p>
  <div class="lk-themes">
    {#each Object.entries(THEMES) as [id, [en, fa, x]] (id)}
      <button type="button" class="lk-tile" aria-pressed={sameLook(x)} onclick={() => setLook(x)}>
        <span class="lk-pv" use:paint={preview(x)} aria-hidden="true"><i></i><i></i><u></u></span>{ui.lang === "fa" ? fa : en}
      </button>
    {/each}
  </div>
</section>

<section class="panel" aria-labelledby="lk-acc">
  <h2 id="lk-acc" class="sec-h">{t("accentH")}</h2>
  <p class="muted small">{t("accentP")}</p>
  <div class="lk-accents">
    {#each ACCENTS as h}
      <button type="button" use:paint={{ q: vars({ ...look, ah: h, ac: 1 }).accent }} aria-pressed={look.ac > 0 && look.ah === h} onclick={() => setLook({ ah: h, ac: 1 })} aria-label="{t('accentH')} {num(h)}"></button>
    {/each}
    <button type="button" use:paint={{ q: vars(look).text }} aria-pressed={look.ac === 0} onclick={() => setLook({ ac: 0 })} aria-label={t("accentNone")}></button>
  </div>
  <label class="lk-range"><span>{t("anyColour")}</span><input type="range" min="0" max="360" value={look.ah} oninput={(e) => setLook({ ah: +e.currentTarget.value, ac: look.ac || 1 })} /></label>
  <hr class="sep" />
  <label class="switch"><input type="checkbox" role="switch" checked={Boolean(look.cb)} onchange={(e) => setLook({ cb: +e.currentTarget.checked })} /><span>{t("colourButtons")}</span></label>
</section>
