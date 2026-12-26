<script>
  // Changing a saved tunnel: its forwarded ports, its traffic limit, its restart schedule and its
  // advanced numbers. Each choice is a direct control (chips, segments, a switch, presets), and the
  // footer shows what will change before anything is saved. Saving restarts the tunnel; if it does
  // not stay up, the server puts the previous settings back.
  import { untrack } from "svelte";
  import Icon from "./Icon.svelte";
  import { getEditable, saveEdit, undoEdit } from "./api.js";
  import { pending, pendingKey, say, otherEnds } from "./actions.svelte.js";
  import { t, num } from "./i18n.svelte.js";
  import { live } from "./live.svelte.js";
  import { fleet } from "./servers.svelte.js";
  import { usedPorts, randomPort, isSite, isIpText } from "./view.js";

  let { name = "", server = "local", onclose } = $props();
  let dialog = $state();
  /** A failover tunnel: its settings here are those of the main transport. */
  const tunnelView = $derived((server === "local" ? live.snapshot?.tunnels : fleet.list.find((s) => s.id === server)?.snapshot?.tunnels)?.find((x) => x.name === name));
  const isFailover = $derived(Boolean(tunnelView?.failover));
  /** The other end of this tunnel on a managed server, where the tunnel port must change too. */
  const others = $derived(otherEnds(name, server, tunnelView?.pair ?? null));
  let openGeneration = 0;
  let controller;

  /** "loading" | "ready" | "error" */
  let phase = $state("loading");
  let loadError = $state("");
  let screen = $state(null);
  let form = $state({ ports: "", protocol: "tcp", proxy: "0", limit: "0", days: "30", restart: "0", values: {} });
  /** The problem shown in the dialog after a save: { text, detail }. */
  let problem = $state(null);
  let askUndo = $state(false);
  let showReview = $state(false);
  let draft = $state("");
  let draftError = $state("");
  let lastAdded = $state("");
  let limitOn = $state(false);
  let lastLimit = "100";
  let customRestart = $state(false);
  let find = $state("");
  /** The preset whose values were put into the form, until it is saved or discarded. */
  let chosen = $state(null);
  /** The saved settings of the other end, to compare its preset; `null` while unknown. */
  let otherScreen = $state(null);
  /** Whether a chosen preset also goes to the other end. */
  let presetThere = $state(true);
  let draftInput = $state();

  const key = $derived(pendingKey(name, server));
  const working = $derived(pending[key] === "edit" || pending[key] === "undo");
  const settingKey = (s) => `${s.place}:${s.name}`;
  const RESTARTS = ["0", "6", "12", "24"];
  const GB = ["100", "500", "1000"];
  const DAYS = ["7", "30"];

  $effect(() => {
    const n = name;
    const s = server;
    if (n && dialog) {
      if (!dialog.open) dialog.showModal();
      untrack(() => open(n, s));
    }
    if (!n && dialog?.open) dialog.close();
    return () => {
      openGeneration++;
      controller?.abort();
    };
  });

  async function open(n, s) {
    const generation = ++openGeneration;
    controller?.abort();
    controller = new AbortController();
    const signal = controller.signal;
    phase = "loading";
    loadError = "";
    problem = null;
    askUndo = false;
    showReview = false;
    find = "";
    otherScreen = null;
    presetThere = true;
    try {
      const { status, data } = await getEditable(n, s, signal);
      if (signal.aborted || generation !== openGeneration || !dialog?.open || n !== name || s !== server) return;
      if (status !== 200) throw new Error(data?.detail ?? "");
      screen = data;
      fill();
      phase = "ready";
      loadOther(generation);
    } catch (error) {
      if (signal.aborted || generation !== openGeneration || !dialog?.open || n !== name || s !== server) return;
      loadError = error.message;
      phase = "error";
    }
  }

  /** Reads the other end in the background; without it the panel only cannot compare presets. */
  async function loadOther(generation) {
    const other = others.find((o) => o.online);
    if (!other) return;
    try {
      const { status, data } = await getEditable(other.name, other.server, controller?.signal);
      if (status === 200 && generation === openGeneration) otherScreen = data;
    } catch {
      // Not reachable now.
    }
  }

  const presetIn = (data, id) => data?.presets?.presets?.find((p) => p.id === id && !p.problem);
  const activePreset = (data) => data?.presets?.presets?.find((p) => p.active)?.id ?? null;
  /** The two ends run different presets: [here, there], or null. */
  const presetsDiffer = $derived.by(() => {
    if (!otherScreen || !screen) return null;
    const ends = [activePreset(screen), activePreset(otherScreen)];
    return ends[0] !== ends[1] && ends.some((id) => id && id !== "balanced") ? ends : null;
  });

  /** What to send to a server so its end gets the preset, sized for that server. */
  function presetBody(data, id) {
    const p = presetIn(data, id);
    if (!p) return null;
    const body = {};
    if (p.changes.length) body.settings = p.changes.map((c) => ({ name: c.name, place: c.place, value: c.to }));
    if (p.pool != null && data.carrier?.pool != null && p.pool !== data.carrier.pool) body.carrier = { pool: p.pool };
    return body;
  }

  /** Gives the other end the preset this end already has. */
  async function presetToOther() {
    const other = onlineOthers[0];
    const id = activePreset(screen);
    const body = other && presetBody(otherScreen, id);
    if (!body) return;
    const otherKey = pendingKey(other.name, other.server);
    if (pending[key] || pending[otherKey] || pending["*"]) return say(t("busyT"), true);
    pending[otherKey] = "edit";
    problem = null;
    try {
      const { status, data } = await saveEdit(other.name, body, other.server);
      if (status !== 200 || data.reverted) problem = { text: t("presetOtherFailed", other.serverName), detail: data?.detail ?? "" };
      else say(t("presetOtherT", other.serverName));
    } catch {
      problem = { text: t("slowT", other.name), detail: "" };
    } finally {
      delete pending[otherKey];
    }
    loadOther(openGeneration);
  }

  /** Puts the saved settings into the form (also what Discard does). */
  function fill() {
    const data = screen;
    const values = {};
    for (const s of data.settings) values[settingKey(s)] = s.value == null ? "" : String(s.value);
    form = {
      ports: split(data.ports?.text ?? "").join(", "),
      protocol: data.ports?.protocol ?? "tcp",
      proxy: String(data.ports?.proxy_protocol ?? 0),
      restart: String(data.restart_hours ?? 0),
      limit: String(data.quota.limit_gb),
      days: String(data.quota.period_days),
      values,
      tunnel: (data.tunnel_ports ?? []).map((c) => (c.port == null ? "" : String(c.port))),
      carrier: {
        ...(data.carrier ?? {}),
        pool: data.carrier?.pool == null ? null : String(data.carrier.pool),
        game: data.carrier?.game ? { ...data.carrier.game } : null,
        hopping: data.carrier?.hopping ? { ...data.carrier.hopping, first: String(data.carrier.hopping.first), last: String(data.carrier.hopping.last) } : null,
      },
      speed: data.speed_limit
        ? {
            down: mbpsText(data.speed_limit.download),
            up: mbpsText(data.speed_limit.upload),
            ports: data.speed_limit.ports.map((p) => ({ ...p, down: mbpsText(p.download), up: mbpsText(p.upload) })),
          }
        : null,
    };
    limitOn = data.quota.limit_gb > 0;
    if (limitOn) lastLimit = String(data.quota.limit_gb);
    customRestart = !RESTARTS.includes(form.restart);
    draft = "";
    draftError = "";
    lastAdded = "";
    problem = null;
    chosen = null;
  }

  /** Puts a preset's values into the form; nothing is saved until Save. */
  function pickPreset(p) {
    // The changes are counted from the saved settings, so what another preset put in goes first.
    const before = screen.presets.presets.find((q) => q.id === chosen);
    for (const c of before?.changes ?? []) {
      const saved = screen.settings.find((s) => s.name === c.name && s.place === c.place);
      if (saved) form.values[`${c.place}:${c.name}`] = saved.value == null ? "" : String(saved.value);
    }
    if (before?.pool != null && form.carrier?.pool != null) form.carrier.pool = String(screen.carrier.pool);
    for (const c of p.changes) form.values[`${c.place}:${c.name}`] = c.to == null ? "" : String(c.to);
    if (p.pool != null && form.carrier?.pool != null) form.carrier.pool = String(p.pool);
    // The one in use changes nothing here, so there is nothing to save.
    chosen = p.active ? null : p.id;
  }
  const presetName = (p) => t("presetNames")[p.id] ?? p.label;
  const presetText = (p) => t("presetTexts")[p.id] ?? p.description;
  const presetCount = (p) => p.changes.length + (p.pool != null && p.pool !== screen?.carrier?.pool ? 1 : 0);

  /** Text with Persian or Arabic digits (and separators) written as plain digits. */
  const plain = (text) =>
    String(text ?? "")
      .trim()
      .replace(/[۰-۹]/g, (d) => d.charCodeAt(0) - 0x06f0)
      .replace(/[٠-٩]/g, (d) => d.charCodeAt(0) - 0x0660)
      .replace(/،/g, ",");
  const whole = (text) => /^\d+$/.test(plain(text));
  const split = (text) => plain(text).split(/[,\s]+/).map((p) => p.replace(/\s+/g, "")).filter(Boolean);

  // Ports, as removable chips over the same comma list the server reads.
  const chips = $derived(split(form.ports));

  function portOk(p) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(p);
    if (!m) return false;
    const a = +m[1];
    const b = m[2] == null ? a : +m[2];
    return a >= 1 && b <= 65535 && a <= b;
  }

  /** Adds a random port no tunnel on a known server uses yet. */
  function addRandom() {
    const used = usedPorts([live.snapshot, ...fleet.list.map((s) => s.snapshot)]);
    for (const c of chips) for (const n of c.match(/\d+/g) ?? []) used.add(+n);
    draft = String(randomPort(used));
    addDraft();
  }

  /** Adds what is typed; several ports at once (a paste) also work. Returns false on a bad entry. */
  function addDraft() {
    const items = split(draft);
    if (!items.length) return true;
    const bad = items.find((p) => !portOk(p));
    if (bad) {
      draftError = t("portBad");
      return false;
    }
    const fresh = [...new Set(items.filter((p) => !chips.includes(p)))];
    if (!fresh.length) {
      draftError = t("portDup");
      return false;
    }
    form.ports = [...chips, ...fresh].join(", ");
    lastAdded = fresh[fresh.length - 1];
    draft = "";
    draftError = "";
    return true;
  }

  function removePort(p) {
    form.ports = chips.filter((c) => c !== p).join(", ");
    draftInput?.focus();
  }

  function draftKey(e) {
    if (e.key === "Enter" || e.key === "," || e.key === "،") {
      e.preventDefault();
      addDraft();
    } else if (e.key === "Backspace" && draft === "" && chips.length) {
      e.preventDefault();
      removePort(chips[chips.length - 1]);
    } else if (draftError) {
      draftError = "";
    }
  }

  function setLimitOn(on) {
    limitOn = on;
    if (on) {
      form.limit = whole(lastLimit) && +plain(lastLimit) > 0 ? lastLimit : "100";
      if (!whole(form.days) || +plain(form.days) < 1) form.days = "30";
    } else {
      if (whole(form.limit) && +plain(form.limit) > 0) lastLimit = form.limit;
      form.limit = "0";
    }
  }

  function pickRestart(h) {
    customRestart = h === "custom";
    if (!customRestart) form.restart = h;
  }

  /** Why a setting's input is not acceptable, or "". */
  function settingError(s) {
    const text = plain(form.values[settingKey(s)]);
    if (text === "") return "";
    if (!whole(text) || +text < s.min || +text > s.max) return t("rangeErr", num(s.min), num(s.max));
    return "";
  }
  function settingValue(s) {
    const text = plain(form.values[settingKey(s)]);
    return text === "" ? null : +text;
  }
  const settingChanged = (s) => !settingError(s) && settingValue(s) !== s.value;

  const limit = $derived(+plain(form.limit));
  const days = $derived(+plain(form.days));
  const limitError = $derived(limitOn && (!whole(form.limit) || limit < 1 || limit > 1_000_000) ? t("limitErr") : "");
  const daysError = $derived(limitOn && (!whole(form.days) || days < 1 || days > 3650) ? t("daysErr") : "");
  const portsError = $derived(screen?.ports && !chips.length ? t("portsErr") : "");
  const restartError = $derived(!whole(form.restart) || +plain(form.restart) > 8760 ? t("restartErr") : "");

  // Speed limits: Mbit/s, empty or 0 = none.
  function mbpsText(v) {
    return v > 0 ? String(v) : "";
  }
  /** A typed speed as a number (0 = none), or NaN when it is not one. */
  function mbps(text) {
    const s = plain(text).replace(",", ".");
    if (s === "") return 0;
    const v = Number(s);
    return Number.isFinite(v) && (v === 0 || (v >= 0.1 && v <= 100000)) ? v : NaN;
  }
  const speedError = $derived.by(() => {
    const sp = form.speed;
    if (!sp) return "";
    const all = [sp.down, sp.up, ...sp.ports.flatMap((p) => [p.down, p.up])];
    return all.some((v) => Number.isNaN(mbps(v))) ? t("spdErr") : "";
  });
  const mbpsName = (v) => (v > 0 ? t("spdMbps", num(v)) : t("spdNone"));

  // Port hopping: a range of 1 to 256 ports from 1024 up.
  const hopError = $derived.by(() => {
    const h = form.carrier?.hopping;
    if (!h?.on) return "";
    const a = plain(h.first), b = plain(h.last);
    if (!whole(a) || !whole(b)) return t("hopErr");
    const first = +a, last = +b;
    return first < 1024 || last < first || last - first >= 256 || last > 65535 ? t("hopErr") : "";
  });

  // The port between the two servers, one per carrier.
  const tunnelCarriers = $derived(screen?.tunnel_ports ?? []);
  const tunnelEditable = $derived(tunnelCarriers.some((c) => c.port != null && !c.fixed));
  /** The new tunnel ports (null = unchanged), or null when none changed. */
  const tunnelChange = $derived.by(() => {
    const list = tunnelCarriers.map((c, i) => {
      const text = plain(form.tunnel?.[i]);
      return c.fixed || !whole(text) || +text === c.port ? null : +text;
    });
    return list.some((p) => p != null) ? list : null;
  });
  const onlineOthers = $derived(others.filter((o) => o.online));
  const tunnelError = $derived.by(() => {
    const finals = [];
    for (const [i, c] of tunnelCarriers.entries()) {
      if (c.fixed || c.port == null) continue;
      const text = plain(form.tunnel?.[i]);
      if (!whole(text) || +text < 1 || +text > 65535) return t("tpBad");
      if (finals.includes(+text)) return t("tpSame");
      finals.push(+text);
    }
    if (tunnelChange && others.length && !onlineOthers.length) return t("tpOffline", others[0].serverName);
    return "";
  });

  const shown = $derived(
    (screen?.settings ?? []).filter((s) => !find.trim() || `${s.name} ${s.description}`.toLowerCase().includes(find.trim().toLowerCase())),
  );
  const changedSettings = $derived((screen?.settings ?? []).filter(settingChanged).length);

  const siteOk = $derived(form.carrier?.site == null || isSite(form.carrier.site.trim().replace(/:\d{1,5}$/, "")));
  const helloOk = $derived(form.carrier?.hello == null || isSite(form.carrier.hello.trim()));
  const siteIpOk = $derived(!form.carrier?.site_address?.trim() || isIpText(form.carrier.site_address.trim()));
  const sniOk = $derived(!form.carrier?.sni?.trim() || isSite(form.carrier.sni.trim()));
  /** Only what differs from the saved settings. */
  const changes = $derived.by(() => {
    if (!screen) return {};
    const out = {};
    const ports = chips.join(", ");
    if (screen.ports && (ports !== split(screen.ports.text).join(", ") || form.protocol !== screen.ports.protocol)) {
      out.ports = { text: ports, protocol: form.protocol };
    }
    if (screen.ports && +form.proxy !== (screen.ports.proxy_protocol ?? 0)) out.proxy_protocol = +form.proxy;
    if (whole(form.restart) && +plain(form.restart) !== (screen.restart_hours ?? 0)) out.restart_hours = +plain(form.restart);
    const gb = limitOn ? limit : 0;
    const period = gb > 0 ? days : screen.quota.period_days;
    if (gb !== screen.quota.limit_gb || (gb > 0 && period !== screen.quota.period_days)) {
      out.quota = { limit_gb: gb, period_days: period };
    }
    // Carrier choices: only the ones that changed (a switched Parallax mode drops speed changes
    // that would not apply).
    const was = screen.carrier ?? {};
    const now = form.carrier ?? {};
    const carrier = {};
    if (was.parallax_mode != null && now.parallax_mode !== was.parallax_mode) carrier.parallax_mode = now.parallax_mode;
    const speedNow = now.parallax_mode === "stream" && was.parallax_mode === "packet" ? null : now.speed;
    if (speedNow != null && speedNow !== "custom" && speedNow !== was.speed) carrier.speed = speedNow;
    if (was.pool != null && whole(now.pool) && +plain(now.pool) !== was.pool) carrier.pool = +plain(now.pool);
    if (was.tls_profile != null && now.tls_profile !== was.tls_profile) carrier.tls_profile = now.tls_profile;
    if (was.tls_fragment != null && now.tls_fragment !== was.tls_fragment) carrier.tls_fragment = now.tls_fragment;
    if (was.site != null && now.site.trim().toLowerCase() !== was.site && siteOk) carrier.site = now.site.trim().toLowerCase();
    // Another website drops the address on the server, so an address still written here goes along.
    if (was.site_address != null && siteIpOk && (now.site_address.trim() !== was.site_address || (carrier.site && now.site_address.trim()))) carrier.site_address = now.site_address.trim();
    if (was.hello != null && now.hello.trim().toLowerCase() !== was.hello && helloOk) carrier.hello = now.hello.trim().toLowerCase();
    if (was.sni != null && now.sni.trim() !== was.sni && sniOk) carrier.sni = now.sni.trim();
    if (was.game && now.game) {
      const g = now.game;
      const same = g.on === was.game.on && (!g.on || (+plain(g.port) === was.game.port && +plain(g.copies) === was.game.copies && (g.iran_address ?? "") === (was.game.iran_address ?? "")));
      if (!same) carrier.game = g.on ? { on: true, port: +plain(g.port), copies: +plain(g.copies), iran_address: g.iran_address || null } : { on: false };
    }
    if (was.hopping && now.hopping && !hopError) {
      const h = now.hopping;
      const same = h.on === was.hopping.on && (!h.on || (+plain(h.first) === was.hopping.first && +plain(h.last) === was.hopping.last));
      if (!same) carrier.hopping = h.on ? { on: true, first: +plain(h.first), last: +plain(h.last) } : { on: false };
    }
    if (was.lookalike != null && now.lookalike !== was.lookalike) carrier.lookalike = now.lookalike;
    if (was.ech != null && now.ech !== was.ech) carrier.ech = now.ech;
    if (was.mtu_discovery != null && now.mtu_discovery !== was.mtu_discovery) carrier.mtu_discovery = now.mtu_discovery;
    if (Object.keys(carrier).length) out.carrier = carrier;
    if (tunnelChange) out.tunnel_ports = tunnelChange;
    const sp = form.speed;
    if (sp && screen.speed_limit && !speedError) {
      const was = screen.speed_limit;
      const ports = sp.ports.map((p) => ({ bind: p.bind, type: p.type, download: mbps(p.down), upload: mbps(p.up) }));
      const portsSame = ports.every((p, i) => p.download === was.ports[i].download && p.upload === was.ports[i].upload);
      if (mbps(sp.down) !== was.download || mbps(sp.up) !== was.upload || !portsSame) {
        out.speed_limit = { download: mbps(sp.down), upload: mbps(sp.up), ports };
      }
    }
    const settings = [];
    for (const s of screen.settings) {
      const value = settingValue(s);
      if (value !== s.value) settings.push({ name: s.name, place: s.place, value });
    }
    if (settings.length) out.settings = settings;
    return out;
  });

  const protoName = (p) => (p === "both" ? t("tcpUdp") : p.toUpperCase());
  const proxyName = (v) => t(["proxyOff", "proxyV1", "proxyV2"][+v] ?? "proxyOff");
  const limitName = (gb, d) => (gb > 0 ? t("limitTextE", num(gb), num(d)) : t("noLimitW"));

  /** The changes in words: [label, before, after]. */
  const review = $derived.by(() => {
    if (!screen) return [];
    const rows = [];
    const c = changes;
    if (c.ports) {
      const before = split(screen.ports.text).join(", ");
      if (c.ports.text !== before) rows.push([t("chPorts"), before, c.ports.text]);
      if (c.ports.protocol !== screen.ports.protocol) rows.push([t("chProto"), protoName(screen.ports.protocol), protoName(c.ports.protocol)]);
    }
    for (const [i, p] of (c.tunnel_ports ?? []).entries()) {
      if (p == null) continue;
      const label = tunnelCarriers.length > 1 ? `${t("tpH")} · ${tunnelCarriers[i].transport}` : t("tpH");
      rows.push([label, String(tunnelCarriers[i].port), String(p)]);
    }
    if (c.proxy_protocol != null) rows.push([t("chProxy"), proxyName(screen.ports.proxy_protocol ?? 0), proxyName(c.proxy_protocol)]);
    if (c.quota) rows.push([t("chLimit"), limitName(screen.quota.limit_gb, screen.quota.period_days), limitName(c.quota.limit_gb, c.quota.period_days)]);
    const speedName = (v) => t("ntSpeedOpts")[v] ?? v;
    if (c.carrier?.parallax_mode) rows.push([t("chPxMode"), t(screen.carrier.parallax_mode === "packet" ? "ntPacket" : "ntStream"), t(c.carrier.parallax_mode === "packet" ? "ntPacket" : "ntStream")]);
    if (c.carrier?.speed) rows.push([t("chSpeed"), speedName(screen.carrier.speed ?? "default"), speedName(c.carrier.speed)]);
    if (c.carrier?.pool != null) rows.push([t("chPool"), num(screen.carrier.pool), num(c.carrier.pool)]);
    if (c.carrier?.tls_profile) rows.push([t("chTlsLook"), t(screen.carrier.tls_profile === "chrome" ? "ntChrome" : "ntClassic"), t(c.carrier.tls_profile === "chrome" ? "ntChrome" : "ntClassic")]);
    if (c.carrier?.game) rows.push([t("chGame"), screen.carrier.game.on ? `${t("chOn")} · ${screen.carrier.game.copies}× · ${screen.carrier.game.port}` : t("chOff"), c.carrier.game.on ? `${t("chOn")} · ${c.carrier.game.copies}× · ${c.carrier.game.port}` : t("chOff")]);
    if (c.carrier?.site) rows.push([t("realitySite"), screen.carrier.site, c.carrier.site]);
    if (c.carrier?.hello) rows.push([t("helloSite"), screen.carrier.hello, c.carrier.hello]);
    if (c.carrier?.site_address != null) rows.push([t("realityAddress"), screen.carrier.site_address || t("chNone"), c.carrier.site_address || t("chNone")]);
    if (c.carrier?.sni != null) rows.push([t("ntSni"), screen.carrier.sni || t("chNone"), c.carrier.sni || t("chNone")]);
    if (c.carrier?.tls_fragment != null) rows.push([t("chTlsFrag"), screen.carrier.tls_fragment ? t("chOn") : t("chOff"), c.carrier.tls_fragment ? t("chOn") : t("chOff")]);
    const hopName = (h) => (h.on ? `${t("chOn")} · ${h.first}-${h.last}` : t("chOff"));
    if (c.carrier?.hopping) rows.push([t("hopH"), hopName(screen.carrier.hopping), hopName(c.carrier.hopping)]);
    if (c.carrier?.lookalike != null) rows.push([t("lookH"), t("lookNames")[screen.carrier.lookalike], t("lookNames")[c.carrier.lookalike]]);
    if (c.carrier?.ech != null) rows.push([t("echOn"), screen.carrier.ech ? t("chOn") : t("chOff"), c.carrier.ech ? t("chOn") : t("chOff")]);
    if (c.carrier?.mtu_discovery != null) rows.push([t("mtuH"), screen.carrier.mtu_discovery ? t("chOn") : t("chOff"), c.carrier.mtu_discovery ? t("chOn") : t("chOff")]);
    if (c.speed_limit) {
      const was = screen.speed_limit;
      const pair = (d, u) => `${mbpsName(d)} ↓ · ${mbpsName(u)} ↑`;
      if (c.speed_limit.download !== was.download || c.speed_limit.upload !== was.upload) rows.push([t("spdTunnel"), pair(was.download, was.upload), pair(c.speed_limit.download, c.speed_limit.upload)]);
      for (const [i, p] of c.speed_limit.ports.entries()) {
        const old = was.ports[i];
        if (p.download !== old.download || p.upload !== old.upload) rows.push([t("spdPort", p.bind, p.type), pair(old.download, old.upload), pair(p.download, p.upload)]);
      }
    }
    if (c.restart_hours != null) rows.push([t("chRestart"), t("restartEveryT", String(screen.restart_hours ?? 0)), t("restartEveryT", String(c.restart_hours))]);
    for (const s of c.settings ?? []) {
      const old = screen.settings.find((x) => x.name === s.name && x.place === s.place);
      const show = (v) => (v == null ? `${t("dflt")} ${num(old.default)}` : num(v));
      rows.push([s.name, show(old.value), show(s.value)]);
    }
    return rows;
  });

  const changed = $derived(Object.keys(changes).length > 0);
  // Only a changed pool is checked: a saved one above 16 (set by hand) stays as it is.
  const poolChanged = $derived(form.carrier?.pool != null && String(form.carrier.pool).trim() !== String(screen?.carrier?.pool ?? ""));
  const poolError = $derived(poolChanged && (!whole(form.carrier.pool) || +plain(form.carrier.pool) < 1 || +plain(form.carrier.pool) > 16) ? t("poolErr") : "");
  /** Speed modes exist for KCP and FEC carriers, and for Parallax in packet mode. */
  const speedShown = $derived(screen?.carrier?.speed != null || (screen?.carrier?.parallax_mode != null && form.carrier?.parallax_mode === "packet"));
  const invalid = $derived(Boolean(!sniOk || !helloOk || !siteOk || !siteIpOk || tunnelError || hopError || speedError || poolError || limitError || daysError || portsError || restartError || draftError || screen?.settings.some(settingError)));
  const portsChanged = $derived(Boolean(changes.ports || changes.proxy_protocol != null));

  function failureText(status) {
    if (status === 401) return t("signedOutNow");
    if (status === 409) return t("busyT");
    return t("saveFailed");
  }

  const hopOf = (h) => (h?.on ? { on: true, first: h.first, last: h.last } : { on: false });
  /** What both ends must have the same, as a save sends it. */
  const matching = (data) => ({
    hopping: data.carrier?.hopping ? hopOf(data.carrier.hopping) : null,
    lookalike: data.carrier?.lookalike ?? null,
    site: data.carrier?.site ?? null,
    hello: data.carrier?.hello ?? null,
  });

  /** After this end went back from `was`: the other end follows in what must match, where it still
   *  has what this end had. Returns the problem to show, or null. */
  async function undoThere(was) {
    if (!onlineOthers.length) return null;
    const { status, data: now } = await getEditable(name, server);
    if (status !== 200) return { text: t("undoOtherFailed", onlineOthers[0].serverName), detail: now?.detail ?? "" };
    const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
    const [before, after] = [matching(was), matching(now)];
    const portsBefore = (was.tunnel_ports ?? []).map((c) => c.port);
    const portsAfter = (now.tunnel_ports ?? []).map((c) => c.port);
    const fields = Object.keys(before).filter((k) => before[k] != null && after[k] != null && !same(before[k], after[k]));
    const portsMoved = portsBefore.length === portsAfter.length && !same(portsBefore, portsAfter);
    if (!fields.length && !portsMoved) return null;
    for (const o of onlineOthers) {
      const otherKey = pendingKey(o.name, o.server);
      let answer;
      try {
        const there = await getEditable(o.name, o.server);
        if (there.status !== 200) answer = there;
        else {
          const body = {};
          const theirs = matching(there.data);
          for (const k of fields) if (same(theirs[k], before[k])) body.carrier = { ...body.carrier, [k]: after[k] };
          const list = there.data.tunnel_ports ?? [];
          if (portsMoved && list.length === portsAfter.length) {
            const ports = list.map((c, i) => (!c.fixed && c.port === portsBefore[i] && portsAfter[i] !== portsBefore[i] ? portsAfter[i] : null));
            if (ports.some((p) => p != null)) body.tunnel_ports = ports;
          }
          if (!Object.keys(body).length) continue;
          pending[otherKey] = "edit";
          answer = await saveEdit(o.name, body, o.server);
        }
      } catch {
        answer = { status: 504, data: null };
      } finally {
        delete pending[otherKey];
      }
      if (answer.status !== 200 || answer.data?.reverted) return { text: t("undoOtherFailed", o.serverName), detail: answer.data?.detail ?? "" };
    }
    return null;
  }

  async function run(kind) {
    if (kind === "edit" && draft.trim() && !addDraft()) return;
    // Taken once: closing the panel clears `name`, and with it what `key` would say later.
    const held = key;
    if (pending[held] || pending["*"]) return say(t("busyT"), true);
    pending[held] = kind;
    problem = null;
    askUndo = false;
    try {
      // A new tunnel port goes to the other end too. Its carriers are read first, so nothing is
      // saved here when the other end cannot take the same ports.
      const sent = kind === "edit" ? changes : null;
      // Port hopping must match too: it goes to the other end the same way.
      const alsoThere = [];
      if (sent?.tunnel_ports || sent?.carrier?.hopping || sent?.carrier?.lookalike != null || sent?.carrier?.site || sent?.carrier?.hello || (sent && chosen && presetThere)) {
        for (const o of onlineOthers) {
          const there = await getEditable(o.name, o.server);
          const body = {};
          if (sent.tunnel_ports) {
            const list = there.data?.tunnel_ports ?? [];
            if (there.status !== 200 || list.length !== sent.tunnel_ports.length) {
              problem = { text: t("tpOtherDiffers", o.serverName), detail: there.data?.detail ?? "" };
              return;
            }
            body.tunnel_ports = sent.tunnel_ports.map((p, i) => (p == null || list[i].fixed ? null : p));
          }
          if (sent.carrier?.hopping) {
            if (there.status !== 200 || there.data?.carrier?.hopping == null) {
              problem = { text: t("tpOtherDiffers", o.serverName), detail: there.data?.detail ?? "" };
              return;
            }
            body.carrier = { hopping: sent.carrier.hopping };
          }
          // What the packets look like has to match as well.
          if (sent.carrier?.lookalike != null) {
            if (there.status !== 200 || there.data?.carrier?.lookalike == null) {
              problem = { text: t("tpOtherDiffers", o.serverName), detail: there.data?.detail ?? "" };
              return;
            }
            body.carrier = { ...body.carrier, lookalike: sent.carrier.lookalike };
          }
          // REALITY's website is the same on both servers.
          if (sent.carrier?.site) {
            if (there.status !== 200 || there.data?.carrier?.site == null) {
              problem = { text: t("tpOtherDiffers", o.serverName), detail: there.data?.detail ?? "" };
              return;
            }
            body.carrier = { ...body.carrier, site: sent.carrier.site };
          }
          // The site name raw packets show has to match too.
          if (sent.carrier?.hello) {
            if (there.status !== 200 || there.data?.carrier?.hello == null) {
              problem = { text: t("tpOtherDiffers", o.serverName), detail: there.data?.detail ?? "" };
              return;
            }
            body.carrier = { ...body.carrier, hello: sent.carrier.hello };
          }
          const mustMatch = Object.keys(body).length > 0;
          if (chosen && presetThere) {
            const preset = there.status === 200 ? presetBody(there.data, chosen) : null;
            if (!preset) {
              problem = { text: t("tpOtherDiffers", o.serverName), detail: there.data?.detail ?? "" };
              return;
            }
            if (preset.settings) body.settings = preset.settings;
            if (preset.carrier) body.carrier = { ...body.carrier, ...preset.carrier };
          }
          if (Object.keys(body).length) alsoThere.push({ ...o, body, mustMatch });
        }
      }
      const was = screen;
      const { status, data } = kind === "undo" ? await undoEdit(name, server) : await saveEdit(name, sent, server);
      if (status !== 200) {
        problem = { text: failureText(status), detail: data?.detail ?? "" };
        return;
      }
      if (alsoThere.length && !data.reverted && data.changed) {
        for (const o of alsoThere) {
          const otherKey = pendingKey(o.name, o.server);
          pending[otherKey] = "edit";
          let answer;
          try {
            answer = await saveEdit(o.name, o.body, o.server);
          } catch {
            answer = { status: 504, data: null };
          } finally {
            delete pending[otherKey];
          }
          if ((answer.status !== 200 || answer.data?.reverted) && !o.mustMatch) {
            // Only the preset: the tunnel works with it on one end, so this end keeps it.
            await open(name, server);
            problem = { text: t("presetOtherFailed", o.serverName), detail: answer.data?.detail ?? "" };
            return;
          }
          if (answer.status !== 200 || answer.data?.reverted) {
            // This end goes back to the port the other end still has.
            await undoEdit(name, server).catch(() => {});
            await open(name, server);
            problem = { text: t("tpOtherFailed", o.serverName), detail: answer.data?.detail ?? "" };
            return;
          }
        }
        say(t(sent.tunnel_ports ? "tpBothT" : alsoThere.some((o) => o.mustMatch) ? "hopBothT" : "presetBothT", name));
        shut();
        return;
      }
      if (data.reverted) {
        const text = { text: data.came_up ? t("revertedUp") : t("revertedDown"), detail: data.detail ?? "" };
        await open(name, server);
        problem = text;
        return;
      }
      if (kind === "undo" && data.changed) {
        const left = await undoThere(was);
        if (left) {
          await open(name, server);
          problem = left;
          return;
        }
      }
      if (!data.changed) {
        say(t("noChangeT", name));
      } else if (data.restarted && data.came_up === false) {
        say(t("notUpT", name), true);
      } else if (kind === "undo") {
        say(t(data.live ? "undoneLiveT" : data.restarted ? "undoneRestartedT" : "undoneT", name));
      } else {
        say(t(data.live ? "savedLiveT" : data.restarted ? "savedRestartedT" : "savedT", name));
      }
      shut();
    } catch {
      problem = { text: t("slowT", name), detail: "" };
    } finally {
      delete pending[held];
    }
  }

  function keys(e) {
    // Ctrl or Cmd + Enter saves from anywhere in the panel.
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter" && changed && !invalid && !working) {
      e.preventDefault();
      run("edit");
    }
  }
  // Closes the panel and tells the page at once; some browsers deliver the dialog's own close
  // event late or not at all, which would leave the panel unable to open again.
  function shut() {
    openGeneration++;
    controller?.abort();
    if (dialog?.open) dialog.close();
    onclose?.();
  }
</script>

<dialog bind:this={dialog} class="edit-panel" aria-labelledby="edit-title" onclose={() => onclose?.()} oncancel={(e) => { e.preventDefault(); if (!(working)) shut(); }} onkeydown={keys}>
  <div class="dlg-h">
    <span class="dlg-ico"><Icon name="edit" /></span>
    <h2 id="edit-title">{t("editT")} <span class="dlg-sub ltr">{name}</span></h2>
    <button class="btn icon ghost" onclick={shut} disabled={working} aria-label={t("close")}><Icon name="x" /></button>
  </div>
  <div class="dlg-b edit-b">
    {#if phase === "loading"}
      <div class="loading" role="status"><div class="blocks"></div><span class="muted">{t("editLoading")}</span></div>
    {:else if phase === "error"}
      <div class="note bad" role="alert"><Icon name="warn" /><span>{t("editLoadFail")}{#if loadError}{" "}<span class="ltr">{loadError}</span>{/if}</span></div>
    {:else}
      <fieldset disabled={working}>
        {#if isFailover}<div class="note info mb16" role="note"><Icon name="route" /><span>{t("foEditNote")}</span></div>{/if}
        {#if screen.presets?.presets?.length}
          <section class="ed-sec" aria-labelledby="ed-presets-h">
            <header><h3 id="ed-presets-h">{t("edPresets")}</h3>{#if chosen}<span class="dot" title={t("changesN", 1)}></span>{/if}</header>
            <p class="muted small m0">{t("edPresetsHelp", num(screen.presets.capacity.memory_mb), num(screen.presets.capacity.cores))}</p>
            <div class="preset-grid mt12" role="group" aria-labelledby="ed-presets-h">
              {#each screen.presets.presets as p (p.id)}
                <button type="button" class="preset" aria-pressed={chosen === p.id} disabled={Boolean(p.problem)} title={p.problem ?? ""} onclick={() => pickPreset(p)}>
                  <span class="preset-h"><b>{presetName(p)}</b>{#if p.active}<span class="pill ok">{t("presetInUse")}</span>{/if}</span>
                  <span class="muted small">{presetText(p)}</span>
                  <span class="small preset-n">{p.problem ? t("presetNoFit") : p.active ? t("presetSame") : t("presetChanges", num(presetCount(p)))}</span>
                </button>
              {/each}
            </div>
            {#if chosen}<p class="small m0 mt8 warn-t">{t("presetChosen")}</p>{/if}
            {#if chosen && onlineOthers.length}
              <label class="chk mt8"><input type="checkbox" bind:checked={presetThere} /><span>{t("presetThere", onlineOthers.map((o) => o.serverName).join(", "))}</span></label>
            {:else if chosen}
              <p class="small muted m0 mt8">{t("presetThereSelf")}</p>
            {:else if presetsDiffer && onlineOthers.length}
              {@const names = presetsDiffer.map((id) => (id ? (t("presetNames")[id] ?? id) : t("presetCustom")))}
              <div class="note warn mt12" role="note">
                <Icon name="warn" /><span>{t("presetsDiffer", names[0], names[1], onlineOthers[0].serverName)}</span>
              </div>
              {#if presetsDiffer[0] && presetIn(otherScreen, presetsDiffer[0])}
                <button type="button" class="btn mt8" onclick={presetToOther} disabled={Boolean(pending[pendingKey(onlineOthers[0].name, onlineOthers[0].server)])}>{t("presetToOther", names[0], onlineOthers[0].serverName)}</button>
              {/if}
            {/if}
          </section>
        {/if}
        {#if screen.carrier && (screen.carrier.parallax_mode != null || screen.carrier.pool != null || speedShown || screen.carrier.tls_profile != null || screen.carrier.game)}
          <section class="ed-sec" aria-labelledby="ed-carrier-h">
            <header><h3 id="ed-carrier-h">{t("edCarrier")} <span class="dlg-sub ltr">{screen.carrier.transport}</span></h3>{#if changes.carrier}<span class="dot" title={t("changesN", 1)}></span>{/if}</header>
            <p class="muted small m0">{t("edCarrierHelp")}</p>
            <div class="ed-grid mt12">
              {#if screen.carrier.parallax_mode != null}
                <div>
                  <span class="flabel" id="ed-pxm-l">{t("ntPxMode")}</span>
                  <div class="seg full" role="group" aria-labelledby="ed-pxm-l">
                    {#each [["stream", "ntStream"], ["packet", "ntPacket"]] as [v, k]}<button type="button" aria-pressed={form.carrier.parallax_mode === v} onclick={() => (form.carrier.parallax_mode = v)}>{t(k)}</button>{/each}
                  </div>
                </div>
              {/if}
              {#if speedShown}
                <div>
                  <label class="flabel" for="ed-speed">{t("ntSpeed")}</label>
                  <select id="ed-speed" class="input" value={form.carrier.speed ?? "default"} onchange={(e) => (form.carrier.speed = e.currentTarget.value)}>
                    {#each [...(form.carrier.speed === "custom" ? ["custom"] : []), "default", "normal", "fast", "fast2", "fast3"] as v}<option value={v}>{t("ntSpeedOpts")[v]}</option>{/each}
                  </select>
                </div>
              {/if}
              {#if screen.carrier.pool != null}
                <div>
                  <label class="flabel" for="ed-pool">{t("ntPool")}</label>
                  <input id="ed-pool" class="input ltr" inputmode="numeric" bind:value={form.carrier.pool} aria-invalid={Boolean(poolError)} />
                  {#if poolError}<p class="small m0 bad-t">{poolError}</p>{/if}
                </div>
              {/if}
              {#if screen.carrier.tls_profile != null}
                <div>
                  <span class="flabel" id="ed-tls-l">{t("ntTlsLook")}</span>
                  <div class="seg full" role="group" aria-labelledby="ed-tls-l">
                    {#each [["classic", "ntClassic"], ["chrome", "ntChrome"]] as [v, k]}<button type="button" aria-pressed={form.carrier.tls_profile === v} onclick={() => (form.carrier.tls_profile = v)}>{t(k)}</button>{/each}
                  </div>
                </div>
              {/if}
            </div>
            {#if screen.carrier.site != null}
              <div class="mt12">
                <label class="flabel" for="ed-site">{t("realitySite")}</label>
                <input id="ed-site" class="input ltr" bind:value={form.carrier.site} autocomplete="off" spellcheck="false" aria-invalid={!siteOk} aria-describedby="ed-site-h" />
                <p id="ed-site-h" class="small m0 {siteOk ? 'muted' : 'bad-t'}">{t(siteOk ? "realitySiteEdit" : "realitySiteErr")}</p>
                {#if screen.carrier.site_address != null}
                  <label class="flabel mt12" for="ed-site-ip">{t("realityAddress")}</label>
                  <input id="ed-site-ip" class="input ltr" bind:value={form.carrier.site_address} autocomplete="off" spellcheck="false" aria-invalid={!siteIpOk} aria-describedby="ed-site-ip-h" />
                  <p id="ed-site-ip-h" class="small m0 {siteIpOk ? 'muted' : 'bad-t'}">{t(siteIpOk ? "realityAddressHelp" : "realityAddressErr")}</p>
                {/if}
              </div>
            {/if}
            {#if screen.carrier.hello != null}
              <div class="mt12">
                <label class="flabel" for="ed-hello">{t("helloSite")}</label>
                <input id="ed-hello" class="input ltr" bind:value={form.carrier.hello} autocomplete="off" spellcheck="false" aria-invalid={!helloOk} aria-describedby="ed-hello-h" />
                <p id="ed-hello-h" class="small m0 {helloOk ? 'muted' : 'bad-t'}">{t(helloOk ? "helloEdit" : "realitySiteErr")}</p>
              </div>
            {/if}
            {#if screen.carrier.sni != null}
              <div class="mt12">
                <label class="flabel" for="ed-sni">{t("ntSni")}</label>
                <input id="ed-sni" class="input ltr" bind:value={form.carrier.sni} placeholder="www.example.com" autocomplete="off" spellcheck="false" aria-invalid={!sniOk} aria-describedby="ed-sni-h" />
                <p id="ed-sni-h" class="small m0 {sniOk ? 'muted' : 'bad-t'}">{t(sniOk ? "ntSniHelp" : "ntSniErr")}</p>
              </div>
            {/if}
            {#if screen.carrier.ech != null}
              <label class="chk mt12"><input type="checkbox" bind:checked={form.carrier.ech} onchange={() => { if (form.carrier.ech && form.carrier.tls_profile != null) form.carrier.tls_profile = "chrome"; }} /><span>{t("echOn")}</span></label>
              <p class="muted small m0">{t("echHelp")}</p>
            {/if}
            {#if form.carrier.game}
              <label class="chk mt12"><input type="checkbox" bind:checked={form.carrier.game.on} /><span>{t("ntGame")}</span></label>
              <p class="muted small m0">{t("ntGameHelp")}</p>
              {#if form.carrier.game.on}
                <div class="ed-grid mt8">
                  <div><label class="flabel" for="ed-gport">{t("ntGamePort")}</label><input id="ed-gport" class="input ltr" inputmode="numeric" bind:value={form.carrier.game.port} /></div>
                  <div><label class="flabel" for="ed-gcopies">{t("ntGameCopies")}</label><input id="ed-gcopies" class="input ltr" type="number" min="1" max="4" bind:value={form.carrier.game.copies} /></div>
                  {#if screen.carrier.game_needs_iran_address}<div><label class="flabel" for="ed-giran">{t("ntIranAddr")}</label><input id="ed-giran" class="input ltr" bind:value={form.carrier.game.iran_address} /></div>{/if}
                </div>
              {/if}
            {/if}
            {#if screen.carrier.tls_fragment != null}
              <label class="chk mt12"><input type="checkbox" bind:checked={form.carrier.tls_fragment} /><span>{t("ntTlsFrag")}</span></label>
              {#if form.carrier.tls_fragment && !screen.carrier.tls_fragment}<p class="small m0 warn-t">{t("ntTlsFragHelp")}</p>{/if}
            {/if}
          </section>
        {/if}
        {#if tunnelEditable}
          <section class="ed-sec" aria-labelledby="ed-tp-h">
            <header><h3 id="ed-tp-h">{t("tpH")}</h3>{#if changes.tunnel_ports}<span class="dot" title={t("changesN", 1)}></span>{/if}</header>
            <p class="muted small m0">{t("tpHelp")}</p>
            <div class="ed-grid mt12">
              {#each tunnelCarriers as c, i}
                {#if c.port != null}
                  <div>
                    <label class="flabel" for="ed-tp{i}">{tunnelCarriers.length > 1 ? t("tpCarrier", i + 1, c.transport) : `${t("tpH")} · ${c.transport}`}</label>
                    <input id="ed-tp{i}" class="input ltr" inputmode="numeric" bind:value={form.tunnel[i]} disabled={c.fixed} aria-invalid={Boolean(tunnelError)} aria-describedby="ed-tp-note" />
                    {#if c.fixed}<p class="muted small m0">{t("tpCdn")}</p>{/if}
                  </div>
                {/if}
              {/each}
            </div>
            {#if tunnelError}
              <p id="ed-tp-note" class="small m0 bad-t" aria-live="polite">{tunnelError}</p>
            {:else if tunnelChange && onlineOthers.length}
              <div id="ed-tp-note" class="note info" role="note"><Icon name="route" /><span>{t("tpBoth", onlineOthers.map((o) => `${o.name} · ${o.serverName}`).join(", "))}</span></div>
            {:else if tunnelChange}
              <div id="ed-tp-note" class="note warn" role="note"><Icon name="warn" /><span>{t("tpAlone")}</span></div>
            {/if}
          </section>
        {/if}
        {#if screen.carrier?.lookalike != null}
          <section class="ed-sec" aria-labelledby="ed-look-h">
            <header><h3 id="ed-look-h">{t("lookH")}</h3>{#if changes.carrier?.lookalike != null}<span class="dot" title={t("changesN", 1)}></span>{/if}</header>
            <p class="muted small m0" id="ed-look-help">{t("lookHelp")}</p>
            <select class="input mt12" aria-labelledby="ed-look-h" aria-describedby="ed-look-help" bind:value={form.carrier.lookalike} onchange={() => { if (form.carrier.lookalike !== "none" && form.carrier.hopping) form.carrier.hopping.on = false; }}>
              {#each ["none", "srtp", "dtls"] as v}<option value={v}>{t("lookNames")[v]}</option>{/each}
            </select>
            {#if changes.carrier?.lookalike != null && onlineOthers.length}
              <div class="note info" role="note"><Icon name="route" /><span>{t("hopBoth", onlineOthers.map((o) => `${o.name} · ${o.serverName}`).join(", "))}</span></div>
            {:else if changes.carrier?.lookalike != null}
              <div class="note warn" role="note"><Icon name="warn" /><span>{t("lookAlone")}</span></div>
            {/if}
          </section>
        {/if}
        {#if screen.carrier?.hopping}
          <section class="ed-sec" aria-labelledby="ed-hop-h">
            <header><h3 id="ed-hop-h">{t("hopH")}</h3>{#if changes.carrier?.hopping || changes.carrier?.mtu_discovery != null}<span class="dot" title={t("changesN", 1)}></span>{/if}</header>
            <p class="muted small m0">{t("hopHelp")}</p>
            <label class="switch mt12"><input type="checkbox" role="switch" bind:checked={form.carrier.hopping.on} disabled={(form.carrier.lookalike ?? "none") !== "none"} />{t("hopOn")}</label>
            {#if (form.carrier.lookalike ?? "none") !== "none"}<p class="muted small m0">{t("lookNoHop")}</p>{/if}
            {#if form.carrier.hopping.on}
              <div class="ed-grid">
                <div><label class="flabel" for="ed-hop1">{t("hopFirst")}</label><input id="ed-hop1" class="input ltr" inputmode="numeric" bind:value={form.carrier.hopping.first} aria-invalid={Boolean(hopError)} aria-describedby="ed-hop-note" /></div>
                <div><label class="flabel" for="ed-hop2">{t("hopLast")}</label><input id="ed-hop2" class="input ltr" inputmode="numeric" bind:value={form.carrier.hopping.last} aria-invalid={Boolean(hopError)} aria-describedby="ed-hop-note" /></div>
              </div>
            {/if}
            {#if hopError}
              <p id="ed-hop-note" class="small m0 bad-t" aria-live="polite">{hopError}</p>
            {:else if changes.carrier?.hopping && onlineOthers.length}
              <div id="ed-hop-note" class="note info" role="note"><Icon name="route" /><span>{t("hopBoth", onlineOthers.map((o) => `${o.name} · ${o.serverName}`).join(", "))}</span></div>
            {:else if changes.carrier?.hopping}
              <div id="ed-hop-note" class="note warn" role="note"><Icon name="warn" /><span>{t("hopAlone")}</span></div>
            {/if}
            {#if screen.carrier.mtu_discovery != null}
              <label class="chk mt12"><input type="checkbox" bind:checked={form.carrier.mtu_discovery} /><span>{t("mtuOn")}</span></label>
              <p class="muted small m0">{t("mtuHelp")}</p>
            {/if}
          </section>
        {/if}
        {#if screen.ports}
          <section class="ed-sec" aria-labelledby="ed-ports-h">
            <header><h3 id="ed-ports-h">{t("fwdPorts")}</h3>{#if portsChanged}<span class="dot" title={t("changesN", 1)}></span>{/if}</header>
            <div>
              <label class="flabel" for="ed-port-in">{t("portsLabel")}</label>
              <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
              <div class="chips ltr" aria-invalid={Boolean(portsError || draftError)} onclick={() => draftInput?.focus()}>
                {#each chips as p (p)}
                  <span class="chip" class:new={p === lastAdded}>{p}<button type="button" onclick={() => removePort(p)} aria-label={t("removeP", p)}><Icon name="x" /></button></span>
                {/each}
                <input
                  id="ed-port-in"
                  bind:this={draftInput}
                  bind:value={draft}
                  onkeydown={draftKey}
                  onblur={() => draft.trim() && addDraft()}
                  onpaste={() => setTimeout(() => /[,\s،]/.test(draft) && addDraft())}
                  placeholder={chips.length ? "" : t("addPortPh")}
                  inputmode="numeric"
                  autocomplete="off"
                  spellcheck="false"
                  aria-describedby="ed-ports-help" />
                <button type="button" class="dice" onclick={(e) => { e.stopPropagation(); addRandom(); }} title={t("randomPortAdd")} aria-label={t("randomPortAdd")}><Icon name="dice" /></button>
              </div>
              <p id="ed-ports-help" class="small m0 ehelp {draftError || portsError ? 'bad-t' : 'muted'}" aria-live="polite">{draftError || portsError || t("portsHelp2")}</p>
            </div>
            <div>
              <span class="flabel" id="ed-proto-l">{t("protocol")}</span>
              <div class="seg full" role="group" aria-labelledby="ed-proto-l">
                {#each ["tcp", "udp", "both"] as p}
                  <button type="button" aria-pressed={form.protocol === p} onclick={() => (form.protocol = p)}>{protoName(p)}</button>
                {/each}
              </div>
            </div>
            <div>
              <span class="flabel" id="ed-proxy-l">{t("proxyLabel")}</span>
              <div class="seg full" role="group" aria-labelledby="ed-proxy-l" aria-describedby="ed-proxy-h">
                {#each ["0", "1", "2"] as v}
                  <button type="button" aria-pressed={form.proxy === v} onclick={() => (form.proxy = v)}>{proxyName(v)}</button>
                {/each}
              </div>
              <p id="ed-proxy-h" class="muted small m0 ehelp">{t("proxyHelp")}</p>
            </div>
            {#if screen.ports.several_addresses}
              <div class="note warn" role="note"><Icon name="warn" /><span>{t("severalAddr")}</span></div>
            {/if}
          </section>
        {/if}

        {#if form.speed}
          <section class="ed-sec" aria-labelledby="ed-speed-h">
            <header><h3 id="ed-speed-h">{t("spdH")}</h3>{#if changes.speed_limit}<span class="dot" title={t("changesN", 1)}></span>{/if}</header>
            <p class="muted small m0">{t("spdHelp")}</p>
            <div class="spd-grid mt12" role="group" aria-label={t("spdH")}>
              <span class="flabel"></span><span class="flabel">{t("spdDown")}</span><span class="flabel">{t("spdUp")}</span>
              <span class="spd-name">{t("spdTunnel")}</span>
              <div class="unit-in"><input class="input ltr" inputmode="decimal" placeholder={t("spdNone")} aria-label={`${t("spdTunnel")} · ${t("spdDown")}`} bind:value={form.speed.down} /><span>{t("mbpsU")}</span></div>
              <div class="unit-in"><input class="input ltr" inputmode="decimal" placeholder={t("spdNone")} aria-label={`${t("spdTunnel")} · ${t("spdUp")}`} bind:value={form.speed.up} /><span>{t("mbpsU")}</span></div>
              {#each form.speed.ports as p}
                <span class="spd-name ltr">{p.bind} <span class="muted">{p.type}</span></span>
                <div class="unit-in"><input class="input ltr" inputmode="decimal" placeholder={t("spdNone")} aria-label={`${p.bind} · ${t("spdDown")}`} bind:value={p.down} /><span>{t("mbpsU")}</span></div>
                <div class="unit-in"><input class="input ltr" inputmode="decimal" placeholder={t("spdNone")} aria-label={`${p.bind} · ${t("spdUp")}`} bind:value={p.up} /><span>{t("mbpsU")}</span></div>
              {/each}
            </div>
            {#if speedError}<p class="small m0 bad-t" aria-live="polite">{speedError}</p>{/if}
          </section>
        {/if}

        <section class="ed-sec" aria-labelledby="ed-limit-h">
          <header><h3 id="ed-limit-h">{t("limitH")}</h3>{#if changes.quota}<span class="dot"></span>{/if}</header>
          <label class="switch"><input type="checkbox" role="switch" checked={limitOn} onchange={(e) => setLimitOn(e.currentTarget.checked)} />{t("limitOn")}</label>
          {#if limitOn}
            <div class="ed-grid">
              <div>
                <label class="flabel" for="ed-limit">{t("limitAmt")}</label>
                <div class="unit-in"><input id="ed-limit" class="input ltr" inputmode="numeric" bind:value={form.limit} aria-invalid={Boolean(limitError)} aria-describedby="ed-limit-help" /><span>{t("gbU")}</span></div>
                <div class="presets mt8" role="group" aria-label={t("limitGb")}>
                  {#each GB as g}<button type="button" aria-pressed={plain(form.limit) === g} onclick={() => (form.limit = g)}>{num(+g)} {t("gbU")}</button>{/each}
                </div>
              </div>
              <div>
                <label class="flabel" for="ed-days">{t("limitPer")}</label>
                <div class="unit-in"><input id="ed-days" class="input ltr" inputmode="numeric" bind:value={form.days} aria-invalid={Boolean(daysError)} aria-describedby="ed-limit-help" /><span>{t("daysU")}</span></div>
                <div class="presets mt8" role="group" aria-label={t("periodDays")}>
                  {#each DAYS as d}<button type="button" aria-pressed={plain(form.days) === d} onclick={() => (form.days = d)}>{num(+d)} {t("daysU")}</button>{/each}
                </div>
              </div>
            </div>
            <p id="ed-limit-help" class="small m0 {limitError || daysError ? 'bad-t' : 'muted'}">{limitError || daysError || t("limitHelp2")}</p>
          {:else}
            <p class="ed-off m0">{t("noLimitNote")}</p>
          {/if}
        </section>

        <section class="ed-sec" aria-labelledby="ed-restart-h">
          <header><h3 id="ed-restart-h">{t("restartH")}</h3>{#if changes.restart_hours != null}<span class="dot"></span>{/if}</header>
          <div class="seg" role="group" aria-labelledby="ed-restart-h">
            {#each RESTARTS as h}
              <button type="button" aria-pressed={!customRestart && form.restart === h} onclick={() => pickRestart(h)}>{h === "0" ? t("never") : t("everyH", num(+h))}</button>
            {/each}
            <button type="button" aria-pressed={customRestart} onclick={() => pickRestart("custom")}>{t("custom")}</button>
          </div>
          {#if customRestart}
            <div class="eset-in">
              <label class="flabel m0" for="ed-restart">{t("restartHours")}</label>
              <div class="unit-in"><input id="ed-restart" class="input ltr" inputmode="numeric" bind:value={form.restart} aria-invalid={Boolean(restartError)} aria-describedby="ed-restart-help" /><span>{t("hU")}</span></div>
            </div>
          {/if}
          <p id="ed-restart-help" class="small m0 {restartError ? 'bad-t' : 'muted'}">{restartError || t("restartHelp")}</p>
        </section>

        {#if screen.settings.length}
          <details class="eadv">
            <summary>
              <h3>{t("advanced")}{#if changedSettings}<span class="code-chip">{t("changesN", changedSettings)}</span>{/if}</h3>
              <span class="muted small">{t("advancedHelp")}</span>
            </summary>
            {#if screen.settings.length > 4}
              <div class="ed-find"><Icon name="search" /><input class="input" type="search" bind:value={find} placeholder={t("findSet")} aria-label={t("findSet")} /></div>
            {/if}
            <div class="elist">
              {#each shown as s, i (settingKey(s))}
                {@const err = settingError(s)}
                {#if s.group && (i === 0 || shown[i - 1].group !== s.group)}
                  <h4 class="egroup">{s.group === "carrier" ? t("grp_carrier", s.carrier ?? s.group_title) : t("grp_" + s.group)}</h4>
                {/if}
                <div class="eset" class:changed={settingChanged(s)}>
                  <div class="eset-h">
                    <label class="ltr mono" for="ed-s{i}">{s.name}</label>
                    {#if s.place !== "top"}<span class="code-chip">{t("place_" + s.place)}</span>{/if}
                  </div>
                  <p class="muted small m0 ltr edesc" id="ed-s{i}-d">{s.description}</p>
                  <div class="eset-in">
                    <div class="unit-in"><input id="ed-s{i}" class="input ltr" inputmode="numeric" bind:value={form.values[settingKey(s)]} placeholder="{t('dflt')} {num(s.default)}" aria-invalid={Boolean(err)} aria-describedby="ed-s{i}-d ed-s{i}-r" />{#if s.unit}<span>{s.unit}</span>{/if}</div>
                    <button type="button" class="btn ghost" onclick={() => (form.values[settingKey(s)] = "")} disabled={form.values[settingKey(s)] === ""}><Icon name="undo" />{t("useDefault")}</button>
                  </div>
                  <p id="ed-s{i}-r" class="small m0 {err ? 'bad-t' : 'muted'}">{err || t("rangeLine", num(s.min), num(s.max), num(s.default))}</p>
                </div>
              {:else}
                <p class="muted small eset">{t("noSetMatch")}</p>
              {/each}
            </div>
          </details>
        {/if}
      </fieldset>

      {#if showReview && review.length}
        <ul class="ed-list" aria-label={t("review")}>
          {#each review as [label, before, after]}
            <li><span class="muted">{label}</span><span class="from ltr">{before}</span><span class="arrow" aria-hidden="true">→</span><span class="to ltr">{after}</span></li>
          {/each}
        </ul>
      {/if}
      {#if problem}
        <div class="note bad" role="alert"><Icon name="warn" /><span>{problem.text}{#if problem.detail}{" "}<span class="ltr">{problem.detail}</span>{/if}</span></div>
      {:else if changed}
        <div class="note info" role="note"><Icon name="restart" /><span>{t(Object.keys(changes).join() === "ports" ? "savePortsNote" : "saveNote")}</span></div>
      {/if}
      {#if askUndo}
        <div class="note warn eundo" role="alert">
          <Icon name="undo" /><span class="grow">{t("undoQ")}{#if onlineOthers.length}{" "}{t("undoBoth", onlineOthers.map((o) => o.serverName).join(", "))}{/if}</span>
          <button class="btn" onclick={() => (askUndo = false)}>{t("cancel")}</button>
          <button class="btn danger" onclick={() => run("undo")}>{t("undoGo")}</button>
        </div>
      {/if}
    {/if}
  </div>
  {#if phase === "ready"}
    <div class="dlg-f">
      <div class="ed-sum" aria-live="polite">
        {#if changed}
          <b>{t("changesN", review.length || 1)}</b>
          <button class="btn ghost" onclick={() => (showReview = !showReview)} aria-expanded={showReview}>{showReview ? t("hideReview") : t("review")}</button>
          <button class="btn ghost" onclick={fill} disabled={working}>{t("discard")}</button>
        {:else}
          <span>{t("noChangesYet")}</span>
          {#if screen.can_undo}
            <button class="btn ghost" onclick={() => (askUndo = true)} disabled={working || askUndo} aria-busy={pending[key] === "undo"}>
              <Icon name="undo" />{pending[key] === "undo" ? t("undoing") : t("undo")}
            </button>
          {/if}
        {/if}
      </div>
      <button class="btn" onclick={shut} disabled={working}>{t("cancel")}</button>
      <button class="btn primary" onclick={() => run("edit")} disabled={!changed || invalid || working} aria-busy={pending[key] === "edit"} title="Ctrl+Enter">
        {pending[key] === "edit" ? t("saving") : t(Object.keys(changes).join() === "ports" ? "save" : "saveRestart")}
      </button>
    </div>
  {/if}
</dialog>
