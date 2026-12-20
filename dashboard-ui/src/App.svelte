<script>
  import { tick, untrack } from "svelte";
  import Logo from "./lib/Logo.svelte";
  import Footer from "./lib/Footer.svelte";
  import Icon from "./lib/Icon.svelte";
  import Blocks from "./lib/Blocks.svelte";
  import Palette from "./lib/Palette.svelte";
  import Field from "./lib/Field.svelte";
  import { look, flipMode } from "./lib/theme.svelte.js";
  import Login from "./pages/Login.svelte";
  import Overview from "./pages/Overview.svelte";
  import Tunnels from "./pages/Tunnels.svelte";
  import Soon from "./pages/Soon.svelte";
  import Logs from "./pages/Logs.svelte";
  import Servers from "./pages/Servers.svelte";
  import Tunnel from "./pages/Tunnel.svelte";
  import Health from "./pages/Health.svelte";
  import ConnTest from "./pages/ConnTest.svelte";
  import Maintenance from "./pages/Maintenance.svelte";
  import Alerts from "./pages/Alerts.svelte";
  import Settings from "./pages/Settings.svelte";
  import Monitor from "./pages/Monitor.svelte";
  import { startFleet, stopFleet, fleet, LOCAL, serverName } from "./lib/servers.svelte.js";
  import { recordHost } from "./lib/monitor.svelte.js";
  import Confirm from "./lib/Confirm.svelte";
  import { toast } from "./lib/actions.svelte.js";
  import { t, ui, num, setLang, clock } from "./lib/i18n.svelte.js";
  import { live, connect, reset } from "./lib/live.svelte.js";
  import { getSession, logout } from "./lib/api.js";

  // Screens with their title, subtitle and, for those not built yet, the phase they arrive in.
  const ROUTES = {
    "": { title: "overview", sub: "ovSub", icon: "overview" },
    monitor: { title: "monitor", sub: "monSub", icon: "monitor" },
    tunnels: { title: "tunnels", sub: "tunSub", icon: "tunnels" },
    tunnel: { title: "tunnels", sub: "tunSub", icon: "tunnels", hidden: true },
    logs: { title: "logs", sub: "logsSub", icon: "logs" },
    servers: { title: "servers", sub: "srvSub", icon: "servers" },
    conntest: { title: "conntest", sub: "ctSub", icon: "conntest" },
    alerts: { title: "alerts", sub: "alSub", icon: "alerts" },
    health: { title: "health", sub: "hcSub", icon: "health" },
    maintenance: { title: "maintenance", sub: "mtSub", icon: "maintenance" },
    settings: { title: "settings", sub: "stSub", icon: "settings" },
  };

  let session = $state("checking"); // checking, in, out
  let version = $state("");
  let route = $state(readRoute());
  let routeTunnel = $state(readTunnel());
  let routeSource = $state(readParam("v"));
  let routeServer = $state(readParam("s") || "local");
  /** The page heading: where the focus goes after moving to another page. */
  let heading = $state(null);
  let main = $state();
  let palette = $state();
  let tabs = $state();
  // The menu sits at the side; a narrow window or a phone has no room for it and gets a top bar.
  let side = $state(matchMedia("(min-width: 900px)").matches);
  const PAGES = Object.entries(ROUTES).filter(([, r]) => !r.hidden);
  /** This server's traffic now as a share of the busiest moment seen: the backdrop follows it. */
  const flowLevel = $derived((live.history.at(-1)?.down ?? 0) / Math.max(1, ...live.history.map((p) => p.down)));
  const current = (path) => route === path || (path === "tunnels" && route === "tunnel");

  const page = $derived(ROUTES[route] ?? ROUTES[""]);
  const issueCount = $derived(live.snapshot?.issues?.length ?? 0);

  function readRoute() {
    const r = location.hash.replace(/^#\/?/, "").split("?")[0];
    return r in ROUTES ? r : "";
  }

  /** A parameter of the address, as `t` in #/logs?t=game-fec. */
  function readParam(key) {
    const query = location.hash.split("?")[1] ?? "";
    return new URLSearchParams(query).get(key) ?? "";
  }

  function readTunnel() {
    return readParam("t");
  }

  async function check() {
    try {
      const { data } = await getSession();
      version = data?.version ?? "";
      if (data?.signed_in) signedIn();
      else session = "out";
    } catch {
      session = "out";
    }
  }

  function signedIn() {
    session = "in";
    startFleet();
    connect(() => {
      reset();
      stopFleet();
      session = "out";
    });
  }

  async function signOut() {
    try {
      await logout();
    } finally {
      reset();
      stopFleet();
      session = "out";
    }
  }

  $effect(() => {
    const media = matchMedia("(min-width: 900px)");
    const change = () => (side = media.matches);
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  });
  // On a narrow screen the tab of the open page scrolls into sight.
  $effect(() => {
    route;
    ui.lang;
    if (!tabs) return;
    tick().then(() => {
      const tab = tabs?.querySelector("[aria-current]");
      if (tab) tabs.scrollBy({ left: tab.getBoundingClientRect().left + tab.offsetWidth / 2 - tabs.getBoundingClientRect().left - tabs.clientWidth / 2 });
    });
  });

  $effect(() => {
    if (session === "in") document.title = `${route === "tunnel" && routeTunnel ? routeTunnel : t(page.title)} · EZTunnel`;
  });

  // The monitor's live history grows from the moment the dashboard opens, for every server, so
  // the Monitor page starts with the last minutes instead of an empty row.
  $effect(() => {
    const local = live.snapshot;
    const remote = fleet.list.map((s) => [s.id, s.snapshot]);
    untrack(() => {
      recordHost(LOCAL, local?.at, local?.host);
      for (const [id, snap] of remote) recordHost(id, snap?.at, snap?.host);
    });
  });

  check();
</script>

<svelte:window
  onhashchange={() => {
    const before = { route, routeTunnel };
    // The control in use (a server picker) is rebuilt with the page; it gets the focus back.
    const focused = document.activeElement?.id;
    route = readRoute();
    routeTunnel = readTunnel();
    routeSource = readParam("v");
    routeServer = readParam("s") || "local";
    window.scrollTo(0, 0);
    const newPage = before.route !== route || before.routeTunnel !== routeTunnel;
    tick().then(() => {
      const again = !newPage && focused ? document.getElementById(focused) : null;
      if (again) again.focus({ preventScroll: true });
      else if (newPage) heading?.focus({ preventScroll: true });
    });
  }}
/>

{#if session === "out"}
  <div class="login-wrap">
    <Field level={0.7} strength={1.5} />
    <Login onSignedIn={signedIn} />
    <div class="login-foot"><Footer {version} status={false} /></div>
  </div>
{:else if session === "in"}
  <div class="app" class:has-side={side}>
    {#if side}
      <aside class="side">
        <div class="side-h"><a class="brandbox grow" href="#/" aria-label="EZTunnel {t('overview')}"><Logo id="s" /></a>{@render demoTag()}{@render modeButton()}</div>
        {@render find()}
        <nav class="nav" aria-label={t("dash")}>
          {#each PAGES as [path, r] (path)}
            <a href="#/{path}" aria-current={current(path) ? "page" : undefined}><Icon name={r.icon} /><span class="grow">{t(r.title)}</span>{@render count(path)}</a>
          {/each}
        </nav>
        <div class="side-foot">{@render langButton()}<button class="btn ghost" onclick={signOut}><Icon name="logout" />{t("signout")}</button></div>
      </aside>
    {:else}
      <div class="topbar">
        <a class="brandbox" href="#/" aria-label="EZTunnel {t('overview')}"><Logo id="s" /></a>
        {#if route === "tunnel" && routeTunnel}<span class="crumb-s" aria-hidden="true">/</span><a class="crumb ltr" href={location.hash}>{routeTunnel}</a>{/if}
        {@render demoTag()}<span class="grow"></span>
        {@render find()}{@render langButton()}{@render modeButton()}
        <button class="btn ghost icon" onclick={signOut} aria-label={t("signout")} title={t("signout")}><Icon name="logout" /></button>
      </div>
      <nav class="tabbar" aria-label={t("dash")} bind:this={tabs}>
        {#each PAGES as [path, r] (path)}
          <a href="#/{path}" aria-current={current(path) ? "page" : undefined}>{t(r.title)}{@render count(path)}</a>
        {/each}
      </nav>
    {/if}

    <div class="col">
    <Field level={flowLevel} strength={route === "" ? 1 : 0.6} />
    <main class="main" id="main" bind:this={main}>
      <header class="top" class:sr={route === ""}>
        <h1 tabindex="-1" bind:this={heading} class:ltr={route === "tunnel"}>{route === "tunnel" && routeTunnel ? routeTunnel : t(page.title)}</h1>
        {#if page.sub && route !== "tunnel"}<p class="sub">{t(page.sub, serverName(routeServer))}</p>{/if}
      </header>

      {#if live.link === "lost"}
        <div class="note bad mb16" role="alert">
          <Icon name="warn" />
          <div class="grow"><b>{t("lostT")}</b><div>{t("lostText", clock(live.lastAt))}</div></div>
        </div>
      {/if}

      {#key route}<div class="page">
      {#if page.phase}
        <Soon key={page.title} phase={page.phase} />
      {:else if !live.snapshot}
        <div class="panel loading" role="status"><Blocks value={30} /><span>{t("loadingT")}</span></div>
      {:else if route === "tunnels"}
        {#key routeServer}<Tunnels server={routeServer} />{/key}
      {:else if route === "tunnel"}
        {#key routeTunnel + routeServer}<Tunnel name={routeTunnel} server={routeServer} />{/key}
      {:else if route === "monitor"}
        {#key routeServer}<Monitor server={routeServer} />{/key}
      {:else if route === "health"}
        {#key routeServer}<Health server={routeServer} />{/key}
      {:else if route === "conntest"}
        <ConnTest />
      {:else if route === "maintenance"}
        <Maintenance />
      {:else if route === "alerts"}
        <Alerts />
      {:else if route === "settings"}
        <Settings tab={routeSource} />
      {:else if route === "servers"}
        <Servers />
      {:else if route === "logs"}
        {#key routeTunnel + routeServer}<Logs tunnel={routeTunnel} source={routeSource} server={routeServer} />{/key}
      {:else}
        <Overview />
      {/if}
      </div>{/key}
      <Footer {version} />
    </main>
    </div>
  </div>
  <Palette pages={PAGES} bind:this={palette} />
  <Confirm />
  <div class="toast" class:show={toast.shown} class:bad={toast.bad} role={toast.bad ? "alert" : "status"} aria-live={toast.bad ? "assertive" : "polite"}>{toast.shown ? toast.text : ""}</div>
{/if}

{#snippet demoTag()}{#if live.snapshot?.demo}<span class="demo-tag" title={t("demo")}>{t("demoW")}</span>{/if}{/snippet}
{#snippet find()}
  <button class="find" onclick={() => palette.open()} aria-label={t("cmdHint")}><Icon name="search" /><span>{t("cmdFind")}</span><kbd>Ctrl K</kbd></button>
{/snippet}
{#snippet count(path)}
  {#if path === "tunnels" && issueCount}<span class="count" aria-label={t("attn", issueCount)}>{num(issueCount)}</span>{/if}
{/snippet}
{#snippet modeButton()}
  <button class="btn ghost icon" onclick={() => flipMode()} aria-label={t(look.m === "dark" ? "toLight" : "toDark")} title={t(look.m === "dark" ? "toLight" : "toDark")}><Icon name={look.m === "dark" ? "sun" : "moon"} /></button>
{/snippet}
{#snippet langButton()}
  <button class="btn ghost lang" onclick={() => setLang(ui.lang === "en" ? "fa" : "en")} aria-label="{t('langName')}: {t('lang')}"><Icon name="globe" /><span lang={ui.lang === "fa" ? "en" : "fa"}>{t("lang")}</span></button>
{/snippet}
