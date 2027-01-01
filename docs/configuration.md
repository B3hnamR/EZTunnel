# Configuration reference


The tunnel manager (`sudo eztunnel`) writes these files for you, one per tunnel in `/etc/eztunnel/tunnels/`. This page describes what is inside, for editing by hand (Manage tunnels → Edit the config file) or for running `eztunnel --config FILE` yourself.

Strict JSON rejects unknown settings. Bind addresses are literal IP:port, with brackets for IPv6. Peer addresses/targets can use hostnames except `tcp6`, which requires literal IPv6. Key and TLS file paths resolve relative to the config file. Key hex strings are exactly 64 characters; all-zero keys and placeholder text are rejected.

| Field | Role | Meaning/default |
| --- | --- | --- |
| `_comment` | Both | Optional free-form note. Ignored when loading; JSON has no comment syntax. |
| `mode` | Both | Required `server` or `client`. |
| `tunnel_key` | Both | The shared secret of the tunnel, for example `k7m2q-9xa4b-c3d5e-f6g7h-j8k9m` (make one with `eztunnel key`). Both ends use the same value. It replaces `private_key_file`, `peer_public_keys` and `server_public_key`, which must then be left out, and it also supplies the XHTTP access token and the `tls_auto` certificate. A file that contains it must not be readable by other users (`chmod 600`). |
| `server_dials` | Both | Default false: the client connects to the server (a *reverse* tunnel: the foreign server connects to the Iran server). True: the server connects to the client (a *direct* tunnel). Works with every carrier except the raw ones. Both ends must agree. The older name `reverse` is still accepted. |
| `private_key_file` | Both | Without `tunnel_key`: the local Noise private hex key; Unix mode must exclude group/other access. |
| `heartbeat_sec` | Both | Default 10; 1..3600 seconds. |
| `dead_timeout_sec` | Both | Default 40; greater than heartbeat, at most 86400. |
| `max_streams` | Both | Default 1024; 1..65536. Per-session stream ceiling with additional forwarding admission limits. |
| `max_connections` | Both | Default 16; 1..1024. Total configured client pools must fit. |
| `max_pending_handshakes` | Server | Default 64; 1..4096. Connections that have connected but not yet finished the key handshake, counted over all listeners. They wait in this pool and never use a `max_connections` slot; extra ones are dropped. |
| `max_streams_per_ip` | Server | Default 512; 0..65536 (0 = no limit). The most forwarded connections and UDP conversations one source address may have open at once through the maps and the SOCKS5 listener. The limit is enforced only while the sessions are more than three quarters full of streams: while there is room an address may use all of it (many users behind one shared address, carrier-grade NAT, count as one address), but it cannot take the last quarter, which stays available to addresses under their limit. |
| `max_pending_per_ip` | Server | Default 16; 1..256. The most handshakes one source address may have waiting at once (a client restarting a large `connection_pool` opens them together). Carriers that cannot report a source address (XHTTP, FEC) are limited only by `max_pending_handshakes`. |
| `peer_public_keys` | Server | Without `tunnel_key`: the authorized client keys (at least one). |
| `listeners` | Server | Required nonempty list of tunnel listeners. |
| `listeners[].addr` | Server | Local carrier bind address; with `server_dials`, the client's address to connect to. |
| `listeners[].connection_pool` | Server | With `server_dials`, the number of parallel connections the server opens. Default automatic, as for `paths[].connection_pool`. |
| `listeners[].connection_pool_max` | Server | With `server_dials`, the most connections under load. Default automatic, as for `paths[].connection_pool_max`. |
| `listeners[].ready_connections` | Server | `tcp-plain` with `server_dials`: as `paths[].ready_connections`. |
| `listeners[].tls_auto`, `paths[].tls_auto` | Both | Default false. With a TLS carrier and `tunnel_key`: the listening side presents a certificate derived from the key, and the dialing side accepts exactly that certificate. No certificate files are needed and the TLS name (SNI) can be anything. |
| `listeners[].maps[]` | Server | `type`: `tcp` or `udp`, local `bind`, client-side `target`. Targets under `.invalid` are refused: they are reserved for the speed test. |
| `socks5` | Server | Optional local SOCKS5 bind: TCP CONNECT and UDP ASSOCIATE (DNS, QUIC and other UDP through the tunnel). No password. |
| `paths` | Client | Required nonempty server connection paths. |
| `paths[].addr` | Client | Server endpoint; TCP or UDP according to carrier. With `server_dials`, the local address the client listens on. |
| `paths[].server_public_key` | Client | Without `tunnel_key`: the pinned server key. |
| `paths[].connection_pool` | Client | Sessions kept open; 0..1024. Default 0, automatic: 6 for TCP, TCP6, HTTP(S), WS(S) and XHTTP(S); 3 for KCP, FEC-UDP and Parallax; 1 for raw carriers and TUN (which allow only 1). Never more than this path's share of `max_connections`. Several sessions spread the users, so one slow or blocked connection does not stall everyone. |
| `paths[].connection_pool_max` | Client | The most sessions under load; 0..1024. Default 0, automatic: 16, or 8 for KCP, FEC-UDP and Parallax. Every 5 seconds the pool checks its sessions; while they carry 32 or more user connections each on average and all of them answer, it opens one more, up to this number and `max_connections`. An extra session closes itself after 3 minutes without users. Set it equal to `connection_pool` for a fixed pool. The peer needs no change: the side that dials counts the users on its own sessions. |
| `paths[].ready_connections` | Client | `tcp-plain`: connections kept ready for new users; 0..512. Default 0, automatic: 16. The stock follows the busiest recent second (twice the users it brought), up to 16 times this number and at most 1024; extra ones close after 3 minutes. |
| `paths[].retry_interval` | Client | Default 1; 1..30 seconds; reconnect delay capped at 30. |
| `paths[].dial_timeout` | Client | Default 10; 1..300 seconds, including connection/handshake. |
| `listeners[].tls_fragment`, `paths[].tls_fragment` | Both | Off by default. `{"enabled": true}` makes the dialing side of a TLS carrier (`wss`, `https`, `xhttps`, `grpc`, `http2`, `reality`) split its ClientHello into small TLS records, each in its own TCP packet, with a cut inside the server name. `min_bytes` (10), `max_bytes` (60) and `delay_ms` (5, random pause up to this) tune it. Any TLS server accepts the result, but some filters drop split packets: then the tunnel never connects. Test it before relying on it, and turn it off if the link does not come up. |
| `listeners[].tls_profile`, `paths[].tls_profile` | Both | Default `classic`. `chrome` makes the dialing side of a TLS carrier (`wss`, `https`, `xhttps`, `grpc`, `http2`, `reality`) send the TLS ClientHello of Chrome 152 (cipher suites, extensions, groups, signature algorithms, GREASE, ECH GREASE, a different extension order each time) instead of this program's own. Only the dialing side uses it; the other side must run 0.7.3 or later. Not allowed on carriers without TLS or on the listening side of a tunnel, and refused by a build made without the `browser-tls` feature. Compare with a browser using `eztunnel tlscheck`. It changes how the handshake looks, nothing else; whether a particular filter treats it differently has to be tested on the link. Can be combined with `tls_fragment`. |
| `listeners[].maps[].proxy_protocol` | Server | TCP maps only. `1` (text) or `2` (binary) makes the far end write a PROXY protocol header with the user's real address and the address the user connected to before any user data, so the service behind the tunnel (for example nginx with `proxy_protocol`) can see who is connecting. The destination MUST be set to expect it, otherwise it reads the header as garbage and every connection fails. Absent = off. Needs EZTunnel 0.7.1 or later on both servers. Manage tunnels → *PROXY protocol to the destination*. |
| `listeners[].raw.tls_hello`, `paths[].raw.tls_hello` | Both | Absent. `fec-raw` and `fec-raw-gaming` with the `tcp` profile and `tunnel_key`: a site name such as `www.example.com`. The packets then look like a browser's TLS connection to that site (the RAW-TLS entry of the manager and the dashboard). The same on both servers. See [Raw packets that look like a TLS connection](raw-protocol.md#raw-packets-that-look-like-a-tls-connection). |
| `listeners[].raw.kernel_filter`, `paths[].raw.kernel_filter` | Both | Default `true`. Raw carriers only: let the kernel drop frames that are not from the peer before they reach the program. See [raw-protocol.md](raw-protocol.md). |
| `listeners[].local_address`, `paths[].local_address` | Both | Optional. The local IP address the side that **dials** connects from, for a server with more than one address (by default the system picks one). It applies to `tcp`, `tcp6`, `ws`, `wss`, `http`, `https`, `xhttp`, `xhttps`, `kcp` and `fec-udp`; the raw carriers have `raw.local_ip`. Set it on the dialing side only (a `paths[]` entry without `server_dials`, a `listeners[]` entry with it); anywhere else the configuration is refused. It must be an address the server owns and of the same IP version as the peer, otherwise the connection fails with a clear error. Manage tunnels → Change settings → *Connect from address*. |
| `schedule` | Both | Planned restarts, see below. |
| `quota` | Both | Data limit per period, see below. |
| `tcp_congestion` | Both | Default `bbr`. TCP congestion control for this program's tunnel connections only (`bbr`, `cubic`, ...); `system` keeps the machine default. If the kernel does not offer it, the system default stays. |
| `listeners[].tcp_congestion`, `paths[].tcp_congestion` | Both | Optional (0.8.11). Overrides the top-level `tcp_congestion` for this one path/listener's TCP connections only; absent keeps the program-wide setting. Same values, including `system`. |
| `allowed_targets` | Client | Destinations the server may ask for: `host:port` strings (host names match in any letter case), `host:*` for every port of one host (for example `127.0.0.1:*`), or `"*"` for anything. Empty denies all. |
| `tun` | Both | Optional layer-3 mode described below. |
| `failover` | Both | Optional: several carriers behind the same user ports, described below. |

## Failover

A failover tunnel has several carriers, for example TCP, WSS and XHTTPS, behind the same user ports. The server (the side with the user ports) has one `listeners[]` entry per carrier and the client one `paths[]` entry per carrier, in the same order: the first is the main carrier, the others are backups in order of preference. The port maps belong on the first listener only.

```json
"failover": { "enabled": true, "return_after_sec": 300, "down_after_sec": 10 }
```

Every carrier stays connected all the time. The server judges each carrier every second from its own sessions and sends **new** users to the first carrier that is healthy:

- **Down:** no session of the carrier answers for `down_after_sec` (default 10, 5..3600), or it never connected within 30 seconds of the start. A session counts as not answering after twice `timeouts.probe_sec` without any frame, so a carrier that dies is left about 20 seconds later. New users move to the next healthy carrier at once; while it is being judged, new users already skip the sessions that do not answer.
- **Degraded:** over the last minute at least 30% of its heartbeats were lost, or its round trip stayed above three times its usual one (and at least 100 ms above it), or users opened on it got no data at all. New users move to a carrier that has been healthy for at least 10 seconds, at most once a minute.
- **Return:** once a carrier earlier in the order has been healthy for `return_after_sec` (default 300, 30..86400), new users go back to it, straight to the most preferred healthy one: a carrier in between that is ready a little sooner waits for it (up to a minute), so users move once.

Users already on a carrier stay on it until their connection ends; a connection on a carrier that goes down drops, and the user's next connection goes to the carrier in use. When every carrier is down the tunnel keeps trying the best one it has. Nothing changes on the wire: the client sees sessions on several carriers and needs no decision of its own. Both ends must run a version that knows `failover` (2 to 8 carriers; not for TUN tunnels).

The status (`{"cmd":"status"}`) of the server has a `failover` object: the carrier in use (`active`, counting from 1), the number of `switches`, and for every carrier its `state` (`healthy`, `degraded`, `down` or `starting`), the reason it is degraded or down, and how long it has been in that state. The status line in the journal ends with `carrier=` and the carrier in use, and every change is logged (`failover: new users now go to another carrier`). The dashboard shows the carriers on the tunnel's page and raises an alert while a backup carrier is in use or a carrier is down.

### Using every carrier at once

```json
"failover": { "enabled": true, "spread": true }
```

With `spread` (server side only; default off) every healthy carrier carries users at the same time. Each new user connection goes to a healthy carrier in proportion to the speed it has delivered: the server keeps, for every carrier, the most data it received in one second (fading by half in about two minutes), and a carrier four times as fast takes about four times the connections. A carrier is counted at a quarter of the best one's speed at least, so a slow or new one still gets users and can show what it carries; before anything is measured the carriers share equally. A carrier that becomes degraded or down gets no new users until it is healthy again; when none is healthy the tunnel falls back to the order above. One connection still rides one carrier, so a single download is not faster.

Use it when a filter slows one transport. Measured with TCP and KCP carriers on an 83 ms link, eight users downloading 20 MB each at once: with the TCP carrier held to 60 Mbit/s, 53-55 Mbit/s in total without `spread` and 173-189 Mbit/s with it (six users on KCP, two on TCP). Leave it off when the first carrier is fast and not limited: on the same link without the limit, TCP alone carried 338-540 Mbit/s and `spread` 233-244 Mbit/s, because the users it moves to a slower carrier are slower there. Users already on a carrier that goes down lose their connection, as without `spread`. The status shows `"spread": true` and, for every carrier, its open connections (`streams`) and its measured speed (`capacity_mbps`).

Create one from the dashboard: **New tunnel → Failover**, choose 2 to 4 transports in order and a tunnel port for each, and tick **Use all transports at once** to spread users. Open every carrier's tunnel port on the listening server's firewall.

## Carrier settings

Every listener and path can specify `transport`: `tcp` (default), `tcp-plain`, `kcp`, `http`, `https`, `ws`, `wss`, `xhttp`, `xhttps`, `grpc`, `http2`, `reality`, `tcp6`, `parallax`, `fec-udp`, `fec-raw`, `fec-raw-gaming`, or `tun`. Both ends must match. KCP and FEC-UDP use UDP; FEC-raw/gaming/TUN use raw IPv4; the other carriers use TCP. `tcp6` requires `[IPv6]:port` at both ends. Parallax has a nested `parallax` object whose `mode` (`stream` or `packet`) must match on both ends; see [Parallax](parallax.md).

`tcp-plain` does not encrypt the users' TCP data between the servers: whoever can watch or change that route can read and change what is not encrypted already. Each user connection (a forwarded TCP port or a SOCKS5 connection) takes one of the connections that the dialing side keeps ready, and its bytes cross as they are; on Linux the system moves them without a copy through the program. The tunnel's normal encrypted sessions stay open beside them for UDP and heartbeats, and carry a user when no connection is ready; with `failover.spread` all users go through sessions. `allowed_targets`, speed limits, user limits, `timeouts.tcp_idle_sec` and PROXY headers work as on `tcp`. The connections use the same tunnel port, and a dialing side needs up to 16 handshakes at once at the listening side (`max_pending_per_ip`).

`http_path` defaults to `/tunnel` and must match on both ends for HTTP/WebSocket modes. It is an ASCII absolute path, at most 512 bytes, without whitespace, control characters, query, or fragment. XHTTP has a nested `xhttp` object with `mode` (`stream-up`, `packet-up`, `auto`), optional `host` and `edge_addrs`, upload body/concurrency bounds, buffering limits, streaming-probe timeouts, User-Agent and query padding. See [XHTTP settings](xhttp.md).

`reality` needs `"reality": {"site": "www.example.com"}` on both servers and `tunnel_key`. `site` is the website the listening side stands in for, as a name with an optional port (443 when absent). The listening side connects to it for every connection it accepts; `reality.address` gives it the website's IP address when that server cannot look up names or gets wrong answers. It connects from the address the visitor reached, so a server with several addresses works when its default one does not. `tls_auto`, certificates and `server_name` do not apply: the certificate is the website's, and the dialing side checks it like a browser. `ca_file` on the dialing side replaces the built-in authorities.

TLS listeners (`https`, `wss`, `xhttps`, `grpc`, `http2`) need `tls_auto` (with `tunnel_key`) or `cert_file` and `key_file`. With `tls_auto` the dialing side pins the derived certificate and `server_name` only sets the name sent in TLS, so it can be any site name a filter allows (**TLS name (SNI)** under Customize, or **Site name shown in TLS** in the dashboard's new-tunnel and edit screens; only the connecting side needs it); without it, TLS clients require `server_name` matching the certificate, and may set `ca_file` to a PEM trust certificate. Without `ca_file`, bundled public roots are used. TLS settings are rejected on non-TLS carriers. Noise peer keys remain required in addition to certificates. `certgen --out keys/tls --name tunnel.example.com` generates local PEM files without overwriting existing files; copy only the certificate to the opposite machine.

With `server_dials: true`, the server's listener supplies the address it connects to and, for TLS, `ca_file`/`server_name` (or `tls_auto`); the client's path supplies its local listening address and, for TLS, `cert_file`/`key_file` (or `tls_auto`). The server still holds the port maps and SOCKS5 and the client still checks `allowed_targets`; only the direction of the connection between them changes. An XHTTP `host` override selects the HTTP authority and TLS SNI hostname. Over `kcp`, `fec-udp` and Parallax packet mode the dialing server sends one wake-up byte first, because those listeners notice a new session only when data arrives.

FEC transports accept a nested `fec` object: `mtu` defaults to 1350 (512..9000), `profile` defaults to `default` with optional `gaming`, `knock` defaults to true, `knock_timeout_ms` defaults to 3000 (500..30000), and `max_peers` defaults to 256 (1..4096). With knock enabled, FEC-UDP uses the tunnel port first. It also supports the secondary UDP port (data port + 10000, or data port − 1000 above 55535) for older peers. Both ends must agree on knock. Update both ends to use a single open port. Raw FEC-raw/gaming require `raw` settings and one connection; see [raw protocol](raw-protocol.md). The gaming transport forces its gaming profile. Send/receive windows, socket buffers, and an opt-in adaptive RTT/window controller are described in [FEC tuning](fec-tuning.md), including its memory accounting boundaries.

`fec.pacer` (default false) adds RTT-aware pacing to `fec-udp`, `fec-raw` and
`fec-raw-gaming`. Plain `kcp` does not use the FEC stream wrapper, so this setting
does not pace plain KCP. It complements window/resend settings rather than
changing wire framing. Measure loaded latency/throughput before enabling it;
sharing an underlying KCP crate does not imply sharing this wrapper's scheduler.

### Adaptive FEC

The FEC carriers send one parity packet for every 10 data packets, which repairs one lost packet
in the group. On a path that loses packets in bursts, groups often lose two or more, and those wait
for KCP to resend them. With `fec.parity_max` above 1 (default 4) each receiver reports once a
second how many groups lost 0, 1, 2, 3 or more packets, and the sender adds 1 to 3 extra parity
packets per group. Each extra one costs about a tenth more packets, so it is added only while it
would repair at least 3 in 100 groups (those that lost exactly one packet more than the parity in
use covers); on a path whose losses come in long bursts it adds none, since a resend is needed
there anyway. It removes one again after 10 calm reports in a row, and adds none on a clean path.
Each change is logged (`fec: extra parity per group of 10 changed`) with the share of groups that
lost 1, 2, 3 or more packets. Any `n` lost data packets
of a group are repaired by any `n` of its parity packets. A sender that hears no reports (a server
before 0.15.0) sends no extra parity, and an older receiver ignores the extra packets and the
reports, so mixed versions keep working as before. `fec.parity_max: 1` turns it off.

### Fewer repair packets on a clean line (FEC-UDP)

While the other end reports no losses worth mentioning (at most 1 packet in 1000, five reports in a
row), `fec-udp` sends one repair packet for up to `fec.parity_span` groups of 10 (default 4: one per
40 packets instead of one per 10). It still repairs one lost packet among those it covers. The first
report of more than 3 lost packets in 1000 brings back one per 10 at once. Both changes are logged.
Only a sender whose peer says that it understands these packets uses them, so mixed versions keep
working with one per 10. `fec.parity_span: 1` turns it off; the gaming profile and
`fec.parity_max: 1` never use it.

### Smart resends (FEC-UDP)

With `fec.smart_resend: 1` (the default) `fec-udp` decides by evidence what to resend: a packet is
lost when packets sent after it have arrived, not when a timer runs out or an acknowledgement repeats.
A missing packet no longer stops the sender: `fec.sndwnd` counts the packets on their way, not the
distance from the oldest missing one. One packet acknowledges up to 16 received ones, and the
unfinished last packet of a write waits up to 3 ms for more data while many are on their way (not in
the gaming profile).

The send window follows the line. It starts at 256 packets and doubles each round trip until the line
is full. While the delay stays low it may grow beyond `fec.sndwnd`, up to `fec.max_window` (default
4096 packets). A growing queue takes it back, to `fec.sndwnd` at the least. When packets are
lost, the sender briefly sends less and compares: losses that stay are chance and do not slow it down;
losses that go away mean the line is full, and the window settles at what the line delivers.
`fec.max_window: 0` keeps it at `fec.sndwnd`; so do `fec.adaptive` and `fec.tuner`, which set windows
of their own.

The receiver keeps what arrives behind a missing packet, so it offers eight times `fec.rcvwnd` (at most
8192 packets). Memory is used only while packets wait there.

The packets keep their format, and the other server may be any version: each direction gains from the
version of its sender, and fully once both ends have it. `fec.resend` and `fec.nodelay` have no effect
in this mode. `fec.congestion_control: true` turns it off, and so does `fec.smart_resend: 0`, which
restores the earlier rules. It applies to `fec-udp` only.

### Lookalikes (FEC-UDP and KCP)

```json
"fec": { "lookalike": "srtp" }
```

`srtp` makes the packets look like a voice or video call, `dtls` like a DTLS 1.2 connection; `none` is
the default. On `kcp` the same setting is `kcp.lookalike`. Both ends need the same value and
`tunnel_key`. FEC-UDP needs no knock with it. It takes 36 (`srtp`) or 37 (`dtls`) bytes of each packet,
which come out of the configured MTU. It cannot be combined with port hopping. When the opening is not
answered, the connecting server's log says so.

### Hiding the site name (ECH)

```json
"tls_profile": "chrome", "ech": "auto"
```

On the dialing side of a TLS carrier that goes to a real site, as `xhttps` and `grpc` do through a CDN,
`ech` encrypts the site name in the TLS handshake. A watcher sees only the CDN's public name. `"auto"`
looks the site's ECH key and its address up over DNS over HTTPS at 1.1.1.1 and 8.8.8.8, so one of the two
has to be reachable; nothing is asked in plain DNS. Instead of `"auto"` the key list can be given in
base64 (the `ech` value of the domain's HTTPS DNS record). A key that the site has changed since is
replaced by the new one the site sends. ECH must be on at the CDN, it needs `tls_profile` `chrome`, and
it does not apply with `tls_auto`, where any name can be shown with `server_name`. Some filters block
ECH itself.

### Port hopping (FEC-UDP and KCP)

```json
"fec": { "hopping": { "enabled": true, "first_port": 40000, "last_port": 40031 } }
```

On `kcp` the same block goes in `kcp.hopping`. The listening server also listens on every port from
`first_port` to `last_port` (1 to 256 ports from 1024 up; both 0 = the 32 ports after the tunnel
port). The other end sends from a new local port to a new port of the range after a random time
between `every_min_sec` and `every_max_sec` (default 30 and 120; both 0 = only when the path
stalls), and at once when it hears nothing back for `stall_ms` (default 3000) while sending. A
filter that throttles or blocks one long UDP flow then only sees short ones. Between moves it is as
fast as without hopping; each move costs a short dip while the new port gets going (on the test
link, moves every 20 to 40 seconds cost about 15% of the speed of long downloads), so leave it off
where UDP is not slowed down over time.

Every packet carries a 24-byte trailer: a random session id, a counter and a tag computed with a
key derived from `tunnel_key`. The server answers each session from the port of its newest
authenticated packet, to the address it came from; a packet with an old counter or a wrong tag is
dropped, so a replayed packet cannot move the answers elsewhere. Without the right key nothing gets
through, and FEC-UDP needs no knock with hopping. Both ends need it, with the same ports, and
`tunnel_key`; both servers need 0.15.0 or later. Open the whole range on the listening server's
firewall (the manager offers to).

### MTU discovery (FEC-UDP and KCP)

Before a session starts, the end that connects sends probes of several sizes, from the configured
MTU down to 600 bytes. The server answers each with a packet of the same size, so a size that comes
back works both ways. The largest one that came back is used for the session, by both ends, and
remembered for ten minutes; the configured MTU is never exceeded. It helps on paths that silently
drop full-size packets, where a tunnel connects but stalls on the first large transfer.

`fec.mtu_discovery` is on by default for `fec-udp`. A server before 0.15.0 does not answer, so the
configured MTU is used as before, after waiting about 1.5 seconds once per ten minutes.
`kcp.mtu_discovery` is off by default and on in KCP tunnels created by 0.15.0 or later: a plain KCP
server before 0.15.0 would take a probe for a new session. The probes leave from a socket of their
own, so even then the tunnel's own session is not affected. A KCP end with hopping or MTU discovery
runs on EZTunnel's own packet path; its packets are the same KCP packets as before.

The raw carriers (`fec-raw`, `fec-raw-gaming`, `tun`) accept `raw.profile` (`tcp`, `udp`, `icmp`, `gre`, `ipip`, `raw`, `dns`), required real `peer_ip`, optional interface/local address/next-hop settings, `l4_port`, socket buffers, `proto58_mode`, and optional `spoof_src_ip`/`spoof_dst_ip`. proto58 mode and spoof settings are mutually exclusive. Raw carriers use one configured peer and connection pool one. `addr` is configuration metadata; the actual raw peer is `raw.peer_ip`. The manager derives consistent endpoint metadata.

## TUN settings

```json
"tun": {
  "name": "ez0",
  "address": "10.77.0.1",
  "peer_address": "10.77.0.2",
  "mtu": 1400
}
```

Addresses are plain IP literals **without a prefix**, use the same address family, and must differ. Reverse local/peer addresses on the other host. Names contain 1..15 ASCII letters, digits, underscores, or hyphens. MTU defaults to 1400, ranges from 576 to 9000, and must be at least 1280 for IPv6. TUN requires exactly one server listener or one client path with `connection_pool: 1`. Optional `forwarding_port` (1024..65535) enables the existing authenticated port/SOCKS multiplexer over an inner TCP connection between the two TUN IPs. Set the same port on both peers; the manager defaults this relay to 47475. Maps, SOCKS and `allowed_targets` require that field in TUN mode. Without it, only IP packet forwarding runs. `transport: "tun"` selects independent raw IP datagrams and requires this block plus `raw` settings. Other carriers can also carry TUN packets. Raw TUN's inner MTU must fit the selected interface MTU after outer headers and 47 bytes of authenticated datagram overhead; an incompatible MTU is rejected at runtime, unless `fragment` is on.

`tun.fragment` (0.8.11, default false) lets `mtu` exceed what the chosen raw profile's single outer packet can carry: a bigger IP packet leaves in up to 64 numbered pieces and the far side reassembles them before re-injecting it, instead of the startup check refusing the configuration. An incomplete datagram (a lost piece) is dropped after 2 seconds. Meant for traffic whose own packets are bigger than the profile's budget (a 1420-byte inner MTU, for example); costs an extra packet exchange per oversized datagram and, unlike the unfragmented path, one lost piece loses the whole packet. See [raw-tun.md](raw-tun.md).

`--check` parses configuration, loads the private key, and validates relevant TLS files. It does not bind sockets, verify peer reachability, configure TUN, resolve target DNS, or establish a tunnel. `RUST_LOG=debug` enables operational diagnostics.

## Changing settings

Open the manager with `sudo eztunnel`, choose **Manage tunnels**, pick the tunnel, then:

- **Change settings** lists every setting that applies to that tunnel's side and carrier, with its current value (values that differ from the default are highlighted). Choose one, type a new value or `default`, then **Save and restart**.
- **Apply a preset** sets ready-made values for the tunnel's transport: **Balanced**, **Many users**, **Gaming / low delay**, **Streaming / big downloads** or **Max capacity**, which sizes the limits to this server's memory and CPU cores instead of fixed caps. It shows every value it changes before saving, and only changes the settings presets own (sessions, windows, buffers, connection limits, worker threads, keepalive); ports, the traffic limit, the schedule and the traffic shape stay as they are. Choosing another preset later puts back what the first one changed. Set the same preset on both servers. The dashboard's edit screen has the same presets, and `eztunnel preset FILE` lists them for a configuration file (`eztunnel preset FILE NAME --write` applies one; restart the tunnel afterwards).
- **Change forwarded ports** (Iran server) edits the port list in the same short form the wizard uses: `443, 8443, 2083=443, 9000-9010, 5000=10.0.0.5:5000`. The running tunnel takes the new list **without a restart**: a new port opens, a removed port takes nobody new while the connections on it finish (its UDP conversations end), a port with another destination uses it for new connections, and the other ports are not touched. If a new port is in use, nothing changes and you are told which one. The dashboard does the same. The tunnel still restarts when something else changed too, when it gets its first port below 1024, or once when it was started by a version without this.
- **Change tunnel port** (either server) changes the port the two servers use to reach each other; a failover tunnel asks once per carrier. Both servers must use the same port, so do the same on the other server afterwards: the tunnel is down until both match. A port the tunnel already uses (a forwarded port, SOCKS5, Game mode, another carrier) is refused. On a raw carrier `raw.l4_port` changes with it. The side that connects through a CDN on port 443 (80 without TLS) keeps that port; on any other port it changes like the rest. If ufw is on, the manager offers to open the new port. In the dashboard, the edit screen's **Tunnel port** changes both ends together when the other server is managed there too; if the other end cannot take the new port, this end is put back.
- **Edit the config file** opens the JSON in your editor (`$EDITOR`, otherwise nano or vi).

Every change is checked with the program's own validation before it replaces the file, and the previous version is kept as `NAME.json.bak`. A file that fails the check is never saved; the editor offers to edit again or discard.

## Tunable settings

Generated from `eztunnel settings`, which prints this list as JSON (name, default, allowed range). Nothing here is fixed in the program: set any of these in the configuration file. Values outside the range are rejected by `--check`. The manager's Customize and Change settings screens use this same list.

| Setting | Where | Used by | Default | Range | Meaning |
| --- | --- | --- | --- | --- | --- |
| `heartbeat_sec` | top level | both | 10 seconds | 1..3600 | How often each side checks that the other is alive. On XHTTP carriers it must be smaller than `xhttp.session_timeout_sec`, and on FEC carriers smaller than `fec.peer_idle_sec`: an idle tunnel only sends its heartbeat, and a session reaped before the next one would be rebuilt over and over. |
| `dead_timeout_sec` | top level | both | 40 seconds | 2..86400 | A silent peer is declared dead after this long. Must be larger than heartbeat_sec. |
| `max_streams` | top level | both | 1024 streams | 1..65536 | Most simultaneous user connections carried by one tunnel session. |
| `stream_early_data` | top level | both | true | true/false | A new user connection sends its first data right behind the request to open it instead of waiting for the other server's confirmation: one round trip less per new connection (about 90 ms instead of 180 ms on a 90 ms path). The other server queues the data until the destination is connected; every version does, so mixed versions work. With it, SOCKS5 clients are told "connected" at once, and a destination that fails closes the connection. `false` = wait for the confirmation first. |
| `stream_window` | top level | both | 512 frames | 16..1024 | Most data one user connection may have in flight, in 16 KiB frames. A connection starts with up to 64 frames and gets more only while it keeps using them. Its speed is at most window x 16 KiB per round trip (512 = 8 MiB, about 90 MB/s at 90 ms), and about half of that on a link with packet loss. A UDP conversation counts in datagrams instead: it gets a window of 1024 datagrams (or `stream_window`, if larger) for the same memory, so small datagrams are not held to a few hundred per second. A datagram larger than 16 KiB cannot cross the tunnel; it is dropped and counted in `udp_dropped`. |
| `memory_budget_mb` | top level | both | 0 MiB | 0..1048576 | Total memory the flow-control windows of all user connections may use beyond the first 256 KiB each. Connections that carry nothing for 5 seconds do not count. 0 = automatic: a quarter of the server's memory, between 64 MiB and 1 GiB (an eighth, between 32 and 128 MiB, on a server with 1 GiB or less). When it is used up, connections keep the window they have (a lower speed on long links) instead of the server running out of memory. |
| `worker_threads` | top level | both | 2 threads | 1..64 | Threads that run the tunnel. Two let a slower processor carry more users at full speed; one uses a little less CPU for the same traffic (see "CPU use" below). More help only a very fast tunnel. Needs a restart. |
| `stats_interval_sec` | top level | both | 60 seconds | 0..86400 | Log a one-line status summary this often. 0 turns it off. |
| `schedule.restart_every_hours` | top level | both | 0 hours | 0..8760 | Restart the tunnel after it has run this long: it exits cleanly and the service starts it again. 0 = never. |
| `quota.limit_gb` | top level | both | 0 GB | 0..1000000 | Most data (both directions together, 1 GB = 10^9 bytes) this tunnel carries per period. When it is reached the tunnel stops carrying traffic until the period ends. 0 = no limit. |
| `quota.period_days` | top level | both | 30 days | 1..3650 | Length of one quota period. The first period starts when the tunnel first runs. |
| `max_connections` | top level | both | 16 sessions | 1..1024 | Most simultaneous authenticated tunnel sessions. |
| `max_pending_handshakes` | top level | server | 64 connections | 1..4096 | Connections allowed to wait for the key handshake, over all listeners. |
| `max_pending_per_ip` | top level | server | 16 connections | 1..256 | Handshakes one source address may have waiting at once. |
| `max_streams_per_ip` | top level | server | 512 streams | 0..65536 | Forwarded connections and UDP conversations one source address may have open at once through the maps and SOCKS5, enforced while the sessions are more than 75 % full; 0 = no limit. |
| `timeouts.handshake_sec` | top level | server | 10 seconds | 1..300 | Time a new connection has to finish the key handshake. |
| `timeouts.connect_sec` | top level | both | 10 seconds | 1..300 | Time allowed to reach the real destination, and for a SOCKS5 greeting. |
| `timeouts.open_sec` | top level | both | 15 seconds | 1..300 | Time a stream may wait for the far side to confirm it opened. |
| `wire_version` | top level | both | 1 (new manager tunnels: 3) | 1, 2 or 3 | 1 retains unshaped framing; 2 adds probe-resistance shaping; 3 also rotates frame bytes using authenticated session-specific directional keys. Both endpoints must use the same value and the 0.9 protocol. A missing value means 1. Raw sessions also bind this value into their handshake. |
| `stealth.pad_min` | top level | both | 64 bytes | 0..4095 | Wire version 2: printable padding at the start of each direction of a masked stream, at least this long. A long printable start keeps the first packet from looking like uniform noise, which the tested Iranian network cut after the first packets. |
| `stealth.pad_max` | top level | both | 255 bytes | 0..4095 | Wire version 2: padding at most this long (must not be below `stealth.pad_min`). |
| `stealth.probe_hold_sec` | top level | both | 5 seconds | 0..120 | Wire version 2: how long a failed connection is ignored before it is closed (random between half and all of this). 0 closes at once. |
| `stealth.decoy_status` | top level | both | 404 | 200, 400, 403, 404, 421 | Wire version 2: status of the web-server page a wrong HTTP request gets. Not in the settings menu. |
| `stealth.record_pad_max` | top level | both | 0 bytes | 0..255 | Wire version 2: pad every record this side sends by a random 0..this many bytes, so record sizes no longer show what is inside (acknowledgements, heartbeats, small requests). Costs about half this many bytes per record. 0 = off. Each side sets its own. Needs `wire_version: 2` on both servers and 0.7.1 or later. |
| `stealth.jitter_ms` | top level | both | 0 ms | 0..1000 | Wire version 2: delay the start of each burst of sending by a random 0..this many milliseconds, so the timing of sporadic traffic is not a copy of the user's. Records that follow within 20 ms of the previous one are not delayed, so bulk transfers keep their speed. 0 = off. Each side sets its own. |
| `timeouts.udp_idle_sec` | top level | both | 120 seconds | 5..86400 | A forwarded UDP conversation with no traffic for this long is closed. |
| `timeouts.goodbye_wait_ms` | top level | both | 500 ms | 0..5000 | When the tunnel stops (restart, update, stop, planned restart, used-up quota) it first tells the other server goodbye inside the encrypted session; the other server drops those sessions at once and reconnects as soon as this side is back, instead of after `dead_timeout_sec`. This is how long the tunnel keeps running so the notice is sent; 0 = stop at once. Needs 0.7.8 on the receiving side (an older one ends the session too, with a decode error in its log). |
| `timeouts.probe_sec` | top level | both | 3 seconds | 1..60 | How long a session may go without any answer while this side waits for one. After this long a ping asks (any frame back counts); after twice this long the session takes no new users, and the side that dialed it tries a fresh connection: if that works while the old session is still silent (the other server crashed and came back, or that session's path is stuck), the fresh one replaces it. A session carrying traffic is replaced about 6 s after the other server died, an idle one after at most `heartbeat_sec` + 6 s, instead of `dead_timeout_sec`. Also (0.8.4): when the other server connects again, its older sessions get a ping and those silent for this long are closed. Raw TUN uses it the same way (a new handshake after twice this long without an answer to its pings). |
| `timeouts.tcp_idle_sec` | top level | both | 3600 seconds | 0..86400 | A forwarded TCP connection with no data in either direction for this long is closed; 0 = never. Idle connections otherwise hold stream slots for ever. |
| `timeouts.retry_max_sec` | top level | both | 30 seconds | 1..3600 | Longest pause between reconnect attempts (each wait also gets a random extra of up to 25%, so pooled sessions do not retry in lockstep). |
| `timeouts.server_dial_sec` | top level | both | 30 seconds | 1..300 | When the server dials (server_dials): time to reach the client and finish the handshake. |
| `queues.stream_frames` | top level | both | 32 frames | 20..4096 | Frames that may wait in memory for one stream. |
| `queues.session_frames` | top level | both | 128 frames | 16..65536 | Frames that may wait in memory for one session. |
| `kcp.mtu` | each `listeners[]` entry | server | 1350 bytes | 512..9000 | Packet size of the plain kcp carrier. Use the same value on both ends. |
| `kcp.send_window` | each `listeners[]` entry | server | 1024 packets | 16..8192 | Plain kcp send window: packets in flight. Speed is at most window x MTU per round trip. |
| `kcp.recv_window` | each `listeners[]` entry | server | 1024 packets | 16..8192 | Plain kcp receive window. |
| `kcp.session_expire_sec` | each `listeners[]` entry | server | 60 seconds | 5..3600 | Inactive plain kcp sessions are closed after this long. |
| `kcp.mtu` | each `paths[]` entry | client | 1350 bytes | 512..9000 | Packet size of the plain kcp carrier. Use the same value on both ends. |
| `kcp.send_window` | each `paths[]` entry | client | 1024 packets | 16..8192 | Plain kcp send window: packets in flight. Speed is at most window x MTU per round trip. |
| `kcp.recv_window` | each `paths[]` entry | client | 1024 packets | 16..8192 | Plain kcp receive window. |
| `kcp.session_expire_sec` | each `paths[]` entry | client | 60 seconds | 5..3600 | Inactive plain kcp sessions are closed after this long. |
| `kcp.interval_ms` | each `listeners[]` entry | server | 10 ms | 10..5000 | Plain kcp: how often packets are sent and resent. Lower reacts faster and uses more CPU. |
| `kcp.resend` | each `listeners[]` entry | server | 2 packets | 0..255 | Plain kcp: resend a packet after this many later ones arrived (0 = wait for the timer). |
| `kcp.socket_buf_bytes` | each `listeners[]` entry | server | 4194304 bytes | 65536..67108864 | Plain kcp: UDP socket buffer. Must hold a full window; the kernel caps it at net.core.rmem_max. |
| `fec.sndwnd` | each `listeners[]` entry | server | 1024 packets | 128..8192 | FEC: packets in flight. With the buffers it bounds speed: window x packet size per round trip. |
| `fec.rcvwnd` | each `listeners[]` entry | server | 1024 packets | 128..8192 | FEC: packets this side accepts ahead of the reader. |
| `fec.socket_buf_bytes` | each `listeners[]` entry | server | 4194304 bytes | 262144..67108864 | FEC: UDP socket buffers (outside and internal). The kernel caps them at net.core.rmem_max. |
| `kcp.interval_ms` | each `paths[]` entry | client | 10 ms | 10..5000 | Plain kcp: how often packets are sent and resent. Lower reacts faster and uses more CPU. |
| `kcp.resend` | each `paths[]` entry | client | 2 packets | 0..255 | Plain kcp: resend a packet after this many later ones arrived (0 = wait for the timer). |
| `kcp.socket_buf_bytes` | each `paths[]` entry | client | 4194304 bytes | 65536..67108864 | Plain kcp: UDP socket buffer. Must hold a full window; the kernel caps it at net.core.rmem_max. |
| `fec.sndwnd` | each `paths[]` entry | client | 1024 packets | 128..8192 | FEC: packets in flight. With the buffers it bounds speed: window x packet size per round trip. |
| `fec.rcvwnd` | each `paths[]` entry | client | 1024 packets | 128..8192 | FEC: packets this side accepts ahead of the reader. |
| `fec.socket_buf_bytes` | each `paths[]` entry | client | 4194304 bytes | 262144..67108864 | FEC: UDP socket buffers (outside and internal). The kernel caps them at net.core.rmem_max. |
| `kcp.max_sessions` | each `listeners[]` entry | server | 1024 sessions | 1..65536 | Plain kcp: most simultaneous sessions. |
| `kcp.max_sessions_per_ip` | each `listeners[]` entry | server | 64 sessions | 0..65536 | Plain kcp: most sessions from one source address; 0 = no limit. |
| `fec.peer_idle_sec` | each `listeners[]` entry | server | 60 seconds | 5..3600 | A FEC peer with no traffic for this long is forgotten. |
| `fec.knock_ttl_sec` | each `listeners[]` entry | server | 30 seconds | 5..3600 | How long a knock keeps its source address admitted. |
| `fec.session_expire_sec` | each `listeners[]` entry | server | 60 seconds | 5..3600 | Inactive FEC KCP sessions are closed after this long. |
| `fec.session_expire_sec` | each `paths[]` entry | client | 60 seconds | 5..3600 | Inactive FEC KCP sessions are closed after this long. |
| `fec.partial_flush_ms` | each `listeners[]` entry | server | 10 ms | 0..1000 | FEC: when fewer than 10 packets were sent and nothing follows for this long, a parity packet for those few is sent, so a loss among them is repaired at once instead of waiting for a retransmission (the end of every transfer, short requests and answers). Costs at most one packet per pause. 0 = off. A receiver older than 0.8.4 ignores these packets. |
| `fec.partial_flush_ms` | each `paths[]` entry | client | 10 ms | 0..1000 | FEC: when fewer than 10 packets were sent and nothing follows for this long, a parity packet for those few is sent, so a loss among them is repaired at once instead of waiting for a retransmission (the end of every transfer, short requests and answers). Costs at most one packet per pause. 0 = off. A receiver older than 0.8.4 ignores these packets. |
| `fec.parity_span` | each `listeners[]` entry | server | 4 groups | 1..4 | FEC-UDP: while nothing is lost, one repair packet covers this many groups of 10 (see [Fewer repair packets](#fewer-repair-packets-on-a-clean-line-fec-udp)). 1 = always one per 10. |
| `fec.parity_span` | each `paths[]` entry | client | 4 groups | 1..4 | FEC-UDP: while nothing is lost, one repair packet covers this many groups of 10 (see [Fewer repair packets](#fewer-repair-packets-on-a-clean-line-fec-udp)). 1 = always one per 10. |
| `fec.smart_resend` | each `listeners[]` entry | server | 1 | 0..1 | FEC-UDP: resends by evidence and does not stop at a missing packet (see [Smart resends](#smart-resends-fec-udp)). 0 = the earlier rules. |
| `fec.smart_resend` | each `paths[]` entry | client | 1 | 0..1 | FEC-UDP: resends by evidence and does not stop at a missing packet (see [Smart resends](#smart-resends-fec-udp)). 0 = the earlier rules. |
| `fec.max_window` | each `listeners[]` entry | server | 4096 packets | 0..8192 | FEC-UDP with `fec.smart_resend`: `fec.sndwnd` may grow by itself up to this many packets while the delay stays low. 0 = fixed. |
| `fec.max_window` | each `paths[]` entry | client | 4096 packets | 0..8192 | FEC-UDP with `fec.smart_resend`: `fec.sndwnd` may grow by itself up to this many packets while the delay stays low. 0 = fixed. |
| `kcp.resend_burst` | each `listeners[]` entry | server | 128 packets | 0..8192 | Plain kcp: most packets resent at once (per `kcp.interval_ms`) because their retransmission timer expired; the others follow in the next intervals, oldest first. Without a limit a timeout resends the whole window in one burst, and a short queue on the path drops most of it again (the transfer then stalls for seconds). 0 = no limit (the behaviour before 0.8.5). |
| `kcp.resend_burst` | each `paths[]` entry | client | 128 packets | 0..8192 | Plain kcp: most packets resent at once (per `kcp.interval_ms`) because their retransmission timer expired; the others follow in the next intervals, oldest first. Without a limit a timeout resends the whole window in one burst, and a short queue on the path drops most of it again (the transfer then stalls for seconds). 0 = no limit (the behaviour before 0.8.5). |
| `fec.resend_burst` | each `listeners[]` entry | server | 128 packets | 0..8192 | FEC: most packets resent at once (per interval) because their retransmission timer expired; the others follow in the next intervals, oldest first. Without a limit a timeout resends the whole window in one burst, and a short queue on the path drops most of it again (the transfer then stalls for seconds). 0 = no limit (the behaviour before 0.8.5). |
| `fec.resend_burst` | each `paths[]` entry | client | 128 packets | 0..8192 | FEC: most packets resent at once (per interval) because their retransmission timer expired; the others follow in the next intervals, oldest first. Without a limit a timeout resends the whole window in one burst, and a short queue on the path drops most of it again (the transfer then stalls for seconds). 0 = no limit (the behaviour before 0.8.5). |
| `fec.parity_max` | each `listeners[]` entry | server | 4 packets | 1..4 | FEC: most parity packets per group of 10. Above 1, extra parity is added while the other end reports losses one parity cannot repair (see [Adaptive FEC](#adaptive-fec)). 1 = always one. Both ends need 0.15.0 or later for extra parity. |
| `fec.parity_max` | each `paths[]` entry | client | 4 packets | 1..4 | FEC: most parity packets per group of 10. Above 1, extra parity is added while the other end reports losses one parity cannot repair (see [Adaptive FEC](#adaptive-fec)). 1 = always one. Both ends need 0.15.0 or later for extra parity. |
| `xhttp.max_requests` | each `listeners[]` entry | server | 256 connections | 1..65536 | XHTTP: simultaneous HTTP connections accepted. |
| `xhttp.max_sessions_per_ip` | each `listeners[]` entry | server | 0 (no limit) | 0..65536 | XHTTP: most simultaneous sessions from one source address, counted for the whole life of the session. Behind a CDN every user shares a few edge addresses: leave it at 0 there. |
| `fec.max_peers_per_ip` | each `listeners[]` entry | server | 64 conversations | 0..4096 | FEC: most conversations (one per client connection) one source address may have at once; 0 = no limit. |
| `xhttp.max_requests_per_ip` | each `listeners[]` entry | server | 64 connections | 0..65536 | XHTTP: most simultaneous HTTP connections from one source address; 0 = no limit (use 0 or a high value behind a CDN). |
| `xhttp.max_sessions` | each `listeners[]` entry | server | 64 sessions | 1..65536 | XHTTP: simultaneous sessions. |
| `xhttp.edge_retry_sec` | each `paths[]` entry | client | 60 seconds | 1..3600 | XHTTP: how long a failed edge address is skipped. |
| `xhttp.up_concurrency` | each `listeners[]` entry | server | 8 requests | 1..16 | XHTTP packet-up: uploads in flight at once. Upload speed is at most this x up_max_bytes per round trip, so long links need more. |
| `xhttp.up_concurrency` | each `paths[]` entry | client | 8 requests | 1..16 | XHTTP packet-up: uploads in flight at once. Upload speed is at most this x up_max_bytes per round trip, so long links need more. |
| `retry_interval` | each `paths[]` entry | client | 1 seconds | 1..30 | First pause before reconnecting; it doubles up to timeouts.retry_max_sec. |
| `dial_timeout` | each `paths[]` entry | client | 10 seconds | 1..300 | Time allowed to connect and finish the handshake. |
| `connection_pool` | each `paths[]` entry | client | 0 (automatic) | 0..1024 | Parallel tunnel sessions to keep open; 0 = automatic (6 for TCP, HTTP and WebSocket carriers, 3 for KCP, FEC-UDP and Parallax). More sessions spread users and limit the effect of one dropping. |
| `connection_pool_max` | each `paths[]` entry | client | 0 (automatic) | 0..1024 | Most sessions under load: the pool opens more while its sessions are busy and closes the extra ones after 3 idle minutes; 0 = automatic (16, or 8 for packet carriers), the pool size = no growth. Also capped by max_connections. |
| `ready_connections` | each `listeners[]` entry | server | 0 (automatic) | 0..512 | tcp-plain: connections kept ready for new users; 0 = automatic (16). While many users come at once it keeps up to 16 times as many (at most 1024) and closes the extra ones after 3 minutes. |
| `ready_connections` | each `paths[]` entry | client | 0 (automatic) | 0..512 | tcp-plain: connections kept ready for new users; 0 = automatic (16). While many users come at once it keeps up to 16 times as many (at most 1024) and closes the extra ones after 3 minutes. |
| `xhttp.socket_buf_bytes` | each `listeners[]` entry | server | unset | 65536..67108864 | XHTTP: fixed TCP socket buffer. Unset lets the kernel grow it with the link (fastest); a fixed value caps one connection's speed. |
| `xhttp.socket_buf_bytes` | each `paths[]` entry | client | unset | 65536..67108864 | XHTTP: fixed TCP socket buffer. Unset lets the kernel grow it with the link (fastest); a fixed value caps one connection's speed. |
| `tls_fragment.min_bytes` | each `listeners[]` entry | server | 10 bytes | 1..1024 | TLS fragmentation (when on): smallest piece of the ClientHello per TLS record. |
| `tls_fragment.max_bytes` | each `listeners[]` entry | server | 60 bytes | 1..1024 | TLS fragmentation (when on): largest piece of the ClientHello per TLS record. |
| `tls_fragment.delay_ms` | each `listeners[]` entry | server | 5 ms | 0..1000 | TLS fragmentation (when on): longest random pause between pieces; 0 = none. |
| `tls_fragment.min_bytes` | each `paths[]` entry | client | 10 bytes | 1..1024 | TLS fragmentation (when on): smallest piece of the ClientHello per TLS record. |
| `tls_fragment.max_bytes` | each `paths[]` entry | client | 60 bytes | 1..1024 | TLS fragmentation (when on): largest piece of the ClientHello per TLS record. |
| `tls_fragment.delay_ms` | each `paths[]` entry | client | 5 ms | 0..1000 | TLS fragmentation (when on): longest random pause between pieces; 0 = none. |
| `max_open_files` | top level | both | unset | 256..16777216 | Open-file limit to request. When unset, the hard limit is used. |

Not settings (fixed by the wire protocol, both ends must agree): frame size 16 KiB, the initial flow-control window of 16 frames that every stream starts with (each receiver then opens its own `stream_window`), the Noise handshake and its prologue, and the packet markers.

### Speed on long links

One user connection can only have a limited amount of data in flight before the other side confirms it, so its speed is at most *data in flight ÷ round-trip time*. At the 90 ms typical between Iran and Europe:

| Carrier | What limits one connection | Default | About |
| --- | --- | --- | --- |
| all | `stream_window` (frames of 16 KiB) | up to 512 = 8 MiB | 90 MB/s; 1024 gives about 180 MB/s. About half of that with packet loss |
| `kcp` | `kcp.send_window`/`recv_window` × MTU, and `kcp.socket_buf_bytes` | 1024 packets, 4 MiB | 15 MB/s |
| `fec-udp`, `fec-raw` | `fec.sndwnd`/`rcvwnd` × MTU, and `fec.socket_buf_bytes` | 1024 packets, 4 MiB | 15 MB/s; `fec-udp` grows to `fec.max_window` on a clean line, about 60 MB/s |
| `xhttp`, `xhttps` | `xhttp.socket_buf_bytes` when set (unset = the kernel sizes it) | unset | link speed |

The *Balanced*, *Streaming / big downloads* and *Max capacity* presets raise the FEC windows to 2048 packets (about twice the speed ceiling at 90 ms); on the real test link one connection went from about 100 to 165-185 Mbit/s with no extra loss on a full line. KCP keeps 1024 packets in every preset: larger KCP windows built up several seconds of delay and heavy UDP loss once the line was full. *Streaming* and *Max capacity* let `stream_window` grow to 1024. Set the same preset on both servers: each one decides the window for the data it receives, so a preset on one server only speeds up one direction.

Linux caps UDP socket buffers at `net.core.rmem_max`/`wmem_max` (208 KB on many systems). When a KCP or FEC tunnel asks for more, the manager raises that ceiling in `/etc/sysctl.d/60-eztunnel.conf`. Larger windows use more memory only for users that read slower than the tunnel delivers.

### Memory budget for the windows

Everything in a connection's window can end up queued in memory when its user reads slowly, so
windows are not given away:

- A connection starts with up to 64 frames (1 MiB; 16 frames when more than half of the budget is in
  use).
- While it keeps using what it has (half a window within about one round trip), the window doubles, up to
  `stream_window`. A user who reads slowly never gets there.
- A window larger than the connection's speed needs is taken back: one busy connection keeps up to four
  times what it moves in a round trip (room for resent packets), many busy ones about twice. The rest
  would only wait in a queue, and games and calls would wait behind it.
- A connection that receives nothing for 5 seconds no longer counts, however many are open. When it
  becomes active again it is paid for again; what the budget cannot pay is taken back from it.

`memory_budget_mb` caps the total beyond the first 16 frames of each connection. `0` (the default)
means automatic: a quarter of the machine's memory, between 64 MiB and 1 GiB; on a server with 1 GiB
or less an eighth, between 32 and 128 MiB, because every tunnel has its own budget. If many idle
connections become active at once, up to the same amount can be in use once more until they have
given it back. Nothing changes on the wire: only the receiving side decides how many credits to
hand out, so the two servers need not agree. The log shows the chosen budget at start (`memory
budget for flow-control windows`) and Live status shows how much is in use.

### Downloads and light traffic share a tunnel connection

Each user connection has its own line in front of the tunnel. Downloads take turns, and connections
that send little (a game, a call, a page) go first, so a download does not hold them up. Light
traffic can never stop the downloads: after eight light frames a waiting download gets its turn.
`queues.session_frames` limits how much all lines together may hold.

### Speed modes (KCP and FEC carriers)

KCP resends and acknowledges on a timer. The manager (New tunnel → Customize, and Manage tunnels →
Change settings) offers a **Speed mode** for `kcp`, `fec-udp`, `fec-raw` and `fec-raw-gaming`. A
mode is only a shortcut for the timing fields below; nothing changes on the wire, and the two
servers may use different modes.

| Mode | `nodelay` | `interval_ms` | `resend` | `congestion_control` | `write_delay` (FEC) | `ack_no_delay` (FEC) |
| --- | --- | --- | --- | --- | --- | --- |
| default | not set: the program's own values (already fast) | | | | | |
| normal | false | 40 | 2 | false | true | false |
| fast | false | 30 | 2 | false | true | false |
| fast2 | true | 20 | 2 | false | false | true |
| fast3 | true | 10 | 2 | false | false | true |

The program's defaults are already at the fast end, so the gentler modes are for servers that run
out of CPU, not for more speed. On the real Iran link used for testing (88 ms, two small VPSs) the
four modes gave the same speed within the noise of the path, and `fast3` used the most CPU. The FEC
carriers are limited by CPU there: the tunnel process used about 90-100 % of one core during a
transfer in every mode, which is why `fec-udp` stops near 100 Mbit/s. If you set these fields by hand,
the manager shows the mode as "custom".

`nodelay` is off by default for `kcp`, `fec-udp` and Parallax packet mode (the gaming profile keeps it on). With it on,
a packet is resent about one round trip plus 10 ms after it was sent, which is usually before its
acknowledgement can arrive, so packets that were not lost are sent twice. On the same test link a
100 MB upload cost 36 % extra traffic over `kcp` with it on and 13 % with it off, and was not
slower with it off.

### CPU use

The tunnel does a great many small network operations, so most of its CPU goes to the system calls and thread
wake-ups around them, not to encryption. Three things keep that low:

- **Few worker threads** (`worker_threads`, 2 by default). One thread needs the least CPU for the same
  traffic: on a loopback pair on a 6-core machine the `kcp` carrier carried 1.46 Gbit/s using 10
  CPU-seconds per gigabyte with one thread, and 0.73 Gbit/s using 28 with six. But one thread is limited
  to one core, which a slower server reaches at a few hundred Mbit/s, so the default is two.
- **Datagrams in batches.** KCP and FEC send and receive up to 64 UDP datagrams per system call on Linux
  (`sendmmsg`/`recvmmsg`) instead of one.
- **Faster FEC parity.** The parity shard is computed with a multiplication table instead of bit by bit; the bytes on
  the wire are unchanged.

Together: `fec-udp` download on that loopback pair went from 317 Mbit/s using 64 CPU-seconds per GB to about 460
Mbit/s using 25, and `kcp` from 625 Mbit/s using 34 to 1460 using 10. A loopback pair has no real network, so
expect smaller figures between real servers; the saving in CPU per GB is what carries over. On the two real test
servers (88 ms apart, speeds of 80-90 Mbit/s) the tunnel process of `fec-udp` went from 113 % to 55 % of a core and
that of `kcp` from 75 % to 48 %, with the same or better speed.

### Speed limits

```json
"speed_limit": { "download_mbps": 100, "upload_mbps": 20 },
"listeners": [{ "maps": [
  { "type": "tcp", "bind": "0.0.0.0:443", "target": "127.0.0.1:443",
    "speed_limit": { "download_mbps": 20 } }
] }]
```

Set on the server the users connect to (the one with the forwarded ports or SOCKS5). The top-level
`speed_limit` caps everything the tunnel carries for its users: the forwarded ports and SOCKS5
together. A forwarded port's own `speed_limit` applies on top of it. Download is what goes to the
users and upload what comes from them, in megabits per second; each is 0 (or absent) for no limit,
or 0.1 to 100000. TCP slows down to the cap (the other side waits through the tunnel's flow
control); a UDP datagram over the cap is dropped, as on a slower link. Up to a quarter of a second
of the rate can go at once after a pause. SOCKS5 UDP is not capped.

### Planned restarts and the traffic quota

Both are per server (a pairing code never carries them) and both rely on the service manager: the
program ends cleanly and `Restart=always` of the manager's units starts it again. Run by hand without
such a supervisor, the tunnel simply stops.

- `schedule.restart_every_hours` restarts the tunnel after that many hours of running. A restart drops the
  tunnel sessions for a few seconds; users reconnect by themselves.
- `quota` counts the data the tunnel carries for users (what it sends to and receives from the other server,
  heartbeats excluded). When `quota.limit_gb` is reached the tunnel logs `traffic quota used up`, closes
  all connections and stops serving: the process stays alive but idle, holds no port and opens no connection,
  until the period ends (`quota.period_days` after the period started; a tunnel that was off for several
  periods lands in the one that contains the present). Then it starts again with a fresh count. The count
  is kept in a small file (`/var/lib/eztunnel-NAME/quota.json` for the manager's services, which add
  `StateDirectory=` to the unit when a quota is set) so restarts and reboots do not lose it; deleting the
  file starts a new period. Manage tunnels shows the used amount and the time to the next period, and has
  *Reset the quota counter*. A quota set on only one server stops only that server's side: the other side
  keeps trying to reconnect.

## Status line

Every `stats_interval_sec` seconds (default 60; 0 turns it off) the program logs one summary line at `info` level, for example:

```
status: sessions=4 connects=4 streams=118 streams_total=9812 refused=0 rejected=3 sent=1.2 GiB received=3.4 GiB
```

`sessions` and `streams` are open right now; `connects` counts tunnel sessions opened since start (if it keeps growing while `sessions` stays the same, the link between the servers keeps dropping; each drop is logged as `tunnel session ended` with its reason and duration); `streams_total` counts all user connections since start; `refused` counts user connections turned away for lack of a session or capacity; `rejected` counts tunnel connections dropped (too many waiting, failed handshake, no free slot).
