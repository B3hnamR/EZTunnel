// Copying a tunnel: its answers for the new-tunnel form, read from the edit screen of each end
// the dashboard manages (the Iran end has the user ports, the end that connects has the
// connection choices). The servers, the address and the tunnel ports are left to choose, so a
// copy onto another pair of servers gets free ports of its own.
import { getEditable } from "./api.js";
import { otherEnds } from "./actions.svelte.js";

/** A free-looking name for the copy, within the 32 characters a name may have. */
function copyName(name) {
  const base = name.replace(/-\d+$/, "").slice(0, 29);
  return `${base}-2`;
}

/** The form answers for a copy of tunnel `x` (its live view) on `server`. Throws when no end of
 *  it can be read. */
export async function copyForm(x, server) {
  const ends = [{ name: x.name, server, side: x.side || "iran" }];
  for (const o of otherEnds(x.name, server, x.pair ?? null).filter((o) => o.online)) {
    ends.push({ name: o.name, server: o.server, side: (x.side || "iran") === "iran" ? "foreign" : "iran" });
  }
  const screens = [];
  for (const end of ends) {
    try {
      const { status, data } = await getEditable(end.name, end.server);
      if (status === 200) screens.push({ ...end, screen: data });
    } catch {
      // That end is not readable now: the copy uses what the other one has.
    }
  }
  if (!screens.length) throw new Error("unreadable");
  const iran = screens.find((s) => s.screen.ports)?.screen;
  // The connecting end has parallel connections and the TLS look; either end has the rest.
  const carrier = screens[0].screen.carrier ?? {};
  const dialer = screens.find((s) => s.screen.carrier?.pool != null)?.screen.carrier ?? {};
  const tunnelPorts = screens[0].screen.tunnel_ports ?? [];

  const form = {
    copiedFrom: x.name,
    name: copyName(x.name),
    direction: x.direction === "direct" ? "direct" : "reverse",
    carry: x.carry?.socks ? "socks" : "ports",
  };
  // The preset in use; one whose values were changed by hand starts from the usual one.
  const preset = screens.map((s) => s.screen.presets?.presets?.find((p) => p.active)?.id).find(Boolean);
  if (preset) form.preset = preset;
  if (iran?.ports) {
    form.ports = iran.ports.text;
    form.protocol = iran.ports.protocol;
  }
  if (tunnelPorts.length > 1) {
    form.mode = "failover";
    form.carriers = tunnelPorts.map((c) => ({ transport: c.transport, port: "", touched: false }));
    form.spread = Boolean(x.failover?.spread);
    return form;
  }
  const transport = x.shown || (carrier.transport ?? x.transport);
  if (transport) form.transport = transport;
  if (carrier.parallax_mode) form.parallax_mode = carrier.parallax_mode;
  if (carrier.speed && carrier.speed !== "custom") form.speed = carrier.speed;
  if (dialer.pool != null) form.pool = String(dialer.pool);
  if (dialer.tls_profile) form.tls_profile = dialer.tls_profile;
  if (dialer.tls_fragment != null) form.tls_fragment = dialer.tls_fragment;
  if (dialer.sni) form.sni = dialer.sni;
  if (carrier.site) form.site = carrier.site;
  if (carrier.hello) form.hello = carrier.hello;
  const siteAddress = screens.map((s) => s.screen.carrier?.site_address).find(Boolean);
  if (siteAddress) form.site_address = siteAddress;
  // Port hopping: the copy hops too, over the ports after its own tunnel port.
  if (carrier.hopping?.on) form.hopping = true;
  // SRTP and DTLS are entries of their own; KCP has the lookalike as a setting.
  if (carrier.lookalike && carrier.lookalike !== "none" && transport !== carrier.lookalike) form.lookalike = carrier.lookalike;
  if (dialer.cdn) {
    form.cdn_on = true;
    form.cdn = dialer.cdn;
    form.ech = Boolean(dialer.ech);
  }
  // The live view also says when Game mode is on (an older server's edit screen may not).
  const game = screens.map((s) => s.screen.carrier?.game).find((g) => g?.on) ?? (x.game ? { copies: x.game.copies } : null);
  if (game) {
    form.game = true;
    form.game_copies = String(game.copies ?? 3);
  }
  return form;
}
