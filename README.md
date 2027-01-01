<p align="center">
  <img src="docs/assets/banner.svg?v=0.18.3" alt="EZTunnel: encrypted tunnels, made simple" width="100%">
</p>

<p align="center">
  <a href="https://github.com/B3hnamR/EZTunnel/releases/latest"><img src="https://img.shields.io/badge/release-v0.18.3-00afff?style=for-the-badge" alt="Release v0.18.3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-875fff?style=for-the-badge" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/built_with-Rust-dea584?style=for-the-badge&logo=rust&logoColor=white" alt="Built with Rust">
  <img src="https://img.shields.io/badge/Linux-x86__64%20%7C%20ARM64-0087ff?style=for-the-badge&logo=linux&logoColor=white" alt="Linux x86_64 and ARM64">
</p>

<p align="center">
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#how-it-works"><b>How it works</b></a> ·
  <a href="#transports"><b>Transports</b></a> ·
  <a href="#what-can-it-carry"><b>What it carries</b></a> ·
  <a href="#mirage"><b>Mirage</b></a> ·
  <a href="#web-dashboard"><b>Web dashboard</b></a> ·
  <a href="#roadmap"><b>Roadmap</b></a> ·
  <a href="#documentation"><b>Docs</b></a>
</p>

---

**EZTunnel** connects two Linux servers with an encrypted tunnel. Forward TCP and
UDP ports, offer a SOCKS5 proxy, or carry whole IP networks through a TUN
interface, all from a guided terminal manager or an optional web dashboard, with no
config files to write.

- **Simple:** answer a few questions on one server, paste one code on the other. Done.
- **Secure:** every tunnel uses Noise IK authentication, encryption with separate keys
  per direction, and automatic session renewal. (Only TCP-PLAIN, which you have to choose
  yourself, leaves users' TCP data unencrypted.)
- **Flexible:** 26 transports, from plain TCP to WebSocket, CDN-friendly XHTTP,
  loss-resistant FEC and raw IPv4 carriers.
- **Yours:** open source and self-hosted, with no telemetry. It only talks to the
  servers you configure.

## What's new

See the full list of changes in every release in the [changelog](CHANGELOG.md).

## How it works

<p align="center">
  <img src="docs/assets/how-it-works.svg" alt="Users connect to the Iran server, the encrypted tunnel carries traffic to the Foreign server, which reaches your service" width="100%">
</p>

You install EZTunnel on **two servers** and give each one a role:

| Role | What it does |
|---|---|
| **Iran** (entry) | Accepts your users' connections on the ports you choose. |
| **Foreign** (exit) | Receives the traffic through the tunnel and reaches the real destination. |

The role names are just labels; any two servers you are allowed to use will work.
Traffic between the two is encrypted and authenticated, whatever transport carries it.
The one exception is TCP-PLAIN, which trades that for speed.

## Quick start

### 1. Install on both servers

Run this as root on **each** server:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/B3hnamR/EZTunnel/main/scripts/install-latest.sh)
```

The installer picks the right build for your CPU (x86_64 or ARM64), checks it
against the release's `SHA256SUMS`, installs `/usr/local/bin/eztunnel` and then opens the manager. It
never starts, stops or changes existing tunnels.

<details>
<summary><b>Prefer to read the installer first, or pin a version?</b></summary>

```bash
curl -fsSLo install-eztunnel.sh https://raw.githubusercontent.com/B3hnamR/EZTunnel/main/scripts/install-latest.sh
less install-eztunnel.sh
sudo bash install-eztunnel.sh                      # latest release
sudo bash install-eztunnel.sh --version v0.18.3    # a specific release
sudo bash install-eztunnel.sh --no-menu            # install only, do not open the manager
```

**Requirements:** Linux, Bash, `curl`, `tar`, coreutils and `flock` (from
util-linux). systemd for managed services. TUN needs `/dev/net/tun` and iproute2;
raw transports need root and an Ethernet interface.

| `uname -m` | Release asset |
|---|---|
| `x86_64` / `amd64` | `eztunnel-linux-x86_64.tar.gz` |
| `aarch64` / `arm64` | `eztunnel-linux-aarch64.tar.gz` |

Checksums catch corrupted or mismatched downloads; they do not protect against a
compromised GitHub account. The installer backs up an existing binary and will not
fall back to an older or wrong-CPU release.

</details>

### 2. Open the manager

```bash
sudo eztunnel menu
```

<p align="center">
  <img src="docs/assets/manager.svg" alt="The EZTunnel manager main menu" width="90%">
</p>

### 3. Create the tunnel on the first server

Choose **New tunnel → Step by step** and answer the questions:

1. **This server's role:** Iran or Foreign.
2. **Who connects to whom:**
   - **Reverse:** the Foreign server connects to the Iran server.
   - **Direct:** the Iran server connects to Foreign.
3. **Transport:** start with **TCP**. Not sure? See [Choosing a transport](#choosing-a-transport).
4. **Key and address:** let it generate a fresh tunnel key, then enter the other
   server's real IP and the tunnel port.
5. **What to carry:** port forwarding, SOCKS5, TUN, or TUN + ports.
6. **Save and start.** The manager shows a **pairing code** (`ezt1-…`). Copy it.

> [!IMPORTANT]
> The pairing code contains the tunnel's secret key. Send it only through a private channel.

### 4. Paste the code on the second server

On the other server choose **New tunnel → Paste a pairing code**, paste it, review
the settings and choose **Save and start**. No SSH access between the servers is
needed.

### 5. Check it works

Open **Manage tunnels → your tunnel → Live status**. You should see connected
sessions and traffic. Then test your real application.

<details>
<summary><b>Example: forward a web service on port 443</b></summary>

You run a web service on the Foreign server at `127.0.0.1:443` and want users to
reach it through the Iran server on port `8443`:

```text
Users ──▶ Iran:8443 ══ encrypted tunnel ══▶ Foreign ──▶ 127.0.0.1:443
```

In the forwarding step, enter `8443=443`. That's it. Users now connect to
`IRAN_IP:8443`.

The service must already be running on the Foreign server; the tunnel does not
create it. Open port 8443 in the Iran server's firewall or provider panel if needed.

</details>

> [!TIP]
> Not sure which transport works on your route? Run **Tools → Transport checker**
> first. It tests real temporary tunnels between your two servers and shows which
> transports connect, how fast, and with what latency, then creates the tunnel for you.

## Transports

All transports except **TCP-PLAIN** carry the same encrypted, authenticated tunnel. They only
change **how the packets look on the network and how they handle loss.** Both servers must
use the same transport.

### Choosing a transport

| Your situation | Try |
|---|---|
| Just starting, or the network is clean | **TCP** |
| Plain TCP gets blocked or throttled | **WSS**, then **XHTTPS** |
| Speed or a weak processor matters most, the route is not filtered, and the users' traffic is already encrypted | **TCP-PLAIN** |
| Hundreds of users at once | **TCPMUX**, or **WSSMUX** where TCP is filtered |
| Only ping passes between the servers | **ICMP** |
| A filter lets TLS to known sites through, and you want error correction as well | **RAW-TLS** |
| A filter blocks TLS by site name | **WSS**, **HTTPS** or **XHTTPS** with a site name of your choice (SNI) |
| You want to go through a CDN or HTTP proxy | **XHTTPS** (or **XHTTP**), or **GRPC** with a CDN that forwards gRPC |
| Web traffic passes, but WebSocket gets blocked | **GRPC** or **HTTP2** |
| The server gets probed, or only known websites pass | **REALITY** |
| The link loses many packets | **FEC-UDP** |
| UDP passes for calls and known protocols, but unknown UDP gets blocked | **SRTP** or **DTLS** |
| Your CDN domain itself gets blocked by name | a CDN tunnel with **ECH** on |
| UDP and TCP are both filtered, and you control both servers fully | **FEC-RAW** |
| Games or real-time traffic | **GAME** (on a raw path: **FEC-RAW** with the Gaming profile) |
| The route between the servers blocks IPv4, and both servers have IPv6 | **IPv6** (with any transport above) |
| You need a full IP network (TUN) over raw packets | **RAW-TUN** |
| Your provider allows source-address spoofing and you have tested it | **Mirage** |

> [!NOTE]
> No transport is invisible. How a carrier looks is not a guarantee against traffic
> analysis or provider filtering. Measure on your own route.

### All transports

Click a transport for what it does, when to use it, and how to set it up.

<details>
<summary><b>TCP</b>: plain and fast, the best first choice</summary>

**What it is:** the encrypted tunnel sent directly over TCP connections.

**Use it when:** you are setting up your first tunnel, or TCP works fine on your route.
It has the lowest overhead and the simplest setup.

**Set up:** in the wizard pick **TCP**. In JSON: `"transport": "tcp"` (the default).
Open the tunnel port on the server that listens.

</details>

<details>
<summary><b>TCP-PLAIN</b>: the fastest, without encryption of the users' TCP data</summary>

**What it is:** each user connection gets a TCP connection of its own between the servers, taken
from a stock of ready ones. The servers prove who they are with the tunnel key and the destination
is named encrypted; after that the user's bytes cross as they are, and on Linux the system moves
them without passing them through the program. UDP and the tunnel's own messages stay encrypted.

> [!WARNING]
> Whoever can watch the route between the servers can read and change the users' TCP data that is
> not already encrypted, and can recognize what kind of traffic it is. Use it only for traffic
> that has encryption of its own, on a route that is not filtered. It is never chosen for you.

**Use it when:** one connection must be as fast as the route allows, or the servers' processors
are the limit. It opens more connections between the servers than the other transports.

**Set up:** pick **TCP-PLAIN**. In JSON: `"transport": "tcp-plain"` on both servers.
`ready_connections` on the side that dials sets how many connections wait ready (automatic: 16,
more while many users come at once).

</details>

<details>
<summary><b>TCPMUX, WSSMUX, WSMUX</b>: TCP, WSS and WS set up for many users</summary>

**What they are:** every transport here already multiplexes: many users share a few encrypted
connections. These entries are TCP, WSS and WS with the **Many users** settings already applied:
more shared connections (9, growing to 16) and room for 8192 user connections at once.

**Use them when:** hundreds of people use the tunnel at the same time. For a few users the plain
entry is just as good.

**Set up:** pick the name in the terminal or the dashboard; there is nothing to configure. On the
wire it is the plain transport, so the other server only needs the same transport. You can go back
with the **Balanced** preset.

</details>

<details>
<summary><b>ICMP</b>: packets that look like ping</summary>

**What it is:** the FEC-RAW carrier with its packets shaped like ping, encrypted and with error
correction.

**Use it when:** TCP and UDP are blocked between the servers but ping passes. The transport check
shows whether it does: its raw TUN test tries ICMP packets.

**Set up:** pick **ICMP** and give the real IPv4 address of each server (the dashboard fills them
in). It needs root and only runs between those two addresses. One firewall rule keeps the Linux
kernel from answering the tunnel's own packets; without it the tunnel hardly works. The terminal asks before adding it, the dashboard
adds it, and deleting the tunnel removes it. In JSON: `"transport": "fec-raw"` with
`"raw": {"profile": "icmp", ...}`.

</details>

<details>
<summary><b>RAW-TLS</b>: raw packets that look like a TLS connection</summary>

**What it is:** the FEC-RAW carrier, whose TCP packets look like a browser's TLS connection to a site
you choose: the TCP opening, the browser's hello with that name, a server's answer, and then every
packet as one encrypted record, with TCP numbers that fit. The site itself is never contacted.

**Use it when:** a filter reads the site name in the first packets and lets known sites through, and
the route loses packets, so that a real TCP connection is slow. A filter that compares the traffic
with a real visit to that site can still tell; then use **REALITY**.

**Set up:** pick **RAW-TLS**, give the real IPv4 address of each server, a busy site that is allowed,
and a port such as 443 that no program listens on, on either server. It needs root. Firewall rules
keep the Linux kernel from answering the packets: the terminal asks before adding them, the dashboard
adds them. In JSON: `"transport": "fec-raw"` with
`"raw": {"profile": "tcp", "tls_hello": "www.example.com", ...}`, the same on both servers.

</details>

<details>
<summary><b>IPv6</b>: any transport over IPv6</summary>

**What it is:** the servers talk over their IPv6 addresses, with the transport you choose next
(TCP, WSS, KCP, FEC-UDP, Parallax, GAME and the others; the raw ones stay IPv4).

**Use it when:** the route between the servers blocks or filters IPv4 but carries IPv6 (the
transport check tests both and says which works), and both servers have an IPv6 address.

**Set up:** pick **IPv6**. It checks that this server has an IPv6 address, then asks for the
transport and the other server's IPv6 address; the listening server listens on IPv6. In the
dashboard, IPv6 is in the transport list and the address is filled in. In JSON: the dialing side's
`addr` is `[IPv6]:port` and the listening side's is `[::]:port`.

</details>

<details>
<summary><b>WSS</b>: WebSocket inside TLS, looks like HTTPS</summary>

**What it is:** the tunnel inside binary WebSocket messages, wrapped in TLS.

**Use it when:** plain TCP is filtered and HTTPS traffic passes. A good second choice
after TCP.

**Set up:** pick **WSS**. The manager can create the TLS certificate from the tunnel
key automatically (`tls_auto`), so there are no certificate files to copy. Both ends
must use the same HTTP path (default `/tunnel`). In JSON: `"transport": "wss"`.

</details>

<details>
<summary><b>WS</b>: WebSocket without TLS</summary>

**What it is:** WSS without the TLS layer.

**Use it when:** only for testing, or behind your own TLS-terminating proxy. Plain WS
is often blocked, especially when the Foreign server dials in. Prefer **WSS**.

**Set up:** pick **WS**. In JSON: `"transport": "ws"`.

</details>

<details>
<summary><b>XHTTPS</b>: HTTP requests inside TLS, works through a CDN</summary>

**What it is:** the tunnel split into ordinary HTTP requests: uploads as POST
requests and downloads as a streaming response. Proxies and CDNs can forward it
without understanding the tunnel.

**Use it when:** you want to put a CDN or HTTP reverse proxy between your users and
the server, or WebSocket is blocked.

**Set up:** pick **XHTTPS**. For a CDN, point your CDN hostname at the server, set
the host name and, optionally, specific CDN edge addresses in the XHTTP settings, and use a tunnel
port the CDN passes on, such as 8443.
Upload mode: `auto` detects what the path supports; `packet-up` is the safest
through buffering proxies. In JSON: `"transport": "xhttps"` with an `xhttp` block.
See [XHTTP and CDN setup](docs/xhttp.md).

</details>

<details>
<summary><b>GRPC</b>: gRPC calls over HTTP/2, works through a CDN with gRPC on</summary>

**What it is:** every tunnel connection is one gRPC call that streams both ways over HTTP/2 and
TLS, with gRPC's own messages and ending, as an app talking to its server sends them.

**Use it when:** HTTPS passes but WebSocket is blocked or slowed, or you want to go through a CDN
that forwards gRPC (Cloudflare: switch gRPC on under Network, and proxy the domain). A CDN puts
several calls on one connection to the server; the server takes them all.

**Set up:** pick **GRPC**. TLS works like WSS (`tls_auto` or your own certificate). Through a CDN
the connecting side dials the CDN's domain and the server is the origin, as for XHTTPS; use a
tunnel port the CDN passes on, such as 8443. The request path is `http_path` with `/Stream` added when it has only one part
(`/tunnel` becomes `/tunnel/Stream`; with wire version 2 or later the default path is derived from the tunnel key, so a stranger cannot guess it). In JSON: `"transport": "grpc"`.

</details>

<details>
<summary><b>HTTP2</b>: one long HTTP/2 request inside TLS</summary>

**What it is:** every tunnel connection is one HTTP/2 request whose request and answer stream at
the same time, without gRPC's framing.

**Use it when:** the servers connect directly and HTTP/2 traffic passes better than WebSocket.
Most CDNs and proxies hold a request until it is complete, so use **GRPC** through them.

**Set up:** pick **HTTP2**. TLS works like WSS. In JSON: `"transport": "http2"`.

</details>

<details>
<summary><b>REALITY</b>: the server stands in for a real website</summary>

**What it is:** you choose a real website, and the listening server passes everybody who connects
on to it. A filter, a scanner or a browser that tries the port gets that website's own handshake,
certificate and pages. The other server makes a real TLS 1.3 handshake with the website too, then
sends one record that only a holder of the tunnel key can make; from there on the connection is
the tunnel's. A recorded connection that is played back reaches the website and nothing else.

**Use it when:** the server gets probed, or TLS with an unknown certificate or name is blocked.

**Set up:** pick **REALITY** and enter the website, for example `www.example.com`. Choose one that

- is busy and allowed in Iran,
- speaks TLS 1.3, and
- the listening server can reach. Creating the tunnel tries it and tells you if it cannot; for a
  server that cannot look up names you can give the website's IP address.

Both servers need the same website. Tunnel port 443 looks most natural, if nothing else uses it.
The connecting side looks like Chrome by default. In JSON: `"transport": "reality"` with
`"reality": {"site": "www.example.com"}` on both sides.

**Know the limits:** the server's IP address is still its own, not the website's, and a filter
that compares the two can tell. A CDN cannot be put in front, and it is not a failover
carrier. The transport check tests it when you choose it and enter the website.

</details>

<details>
<summary><b>XHTTP</b>: HTTP requests without TLS</summary>

**What it is:** XHTTPS without TLS, for paths where TLS is added by a CDN or proxy in
front of the server.

**Use it when:** your CDN or proxy terminates TLS for you.

**Set up:** pick **XHTTP**. In JSON: `"transport": "xhttp"`. See [XHTTP setup](docs/xhttp.md).

</details>

<details>
<summary><b>HTTPS</b>: HTTP upgrade inside TLS</summary>

**What it is:** an HTTP/1.1 connection upgrade carrying the tunnel, inside TLS.

**Use it when:** HTTPS passes but you want a different shape from WebSocket.

**Set up:** pick **HTTPS**. TLS works like WSS (`tls_auto` or your own certificate),
and both ends use the same HTTP path. In JSON: `"transport": "https"`.

</details>

<details>
<summary><b>HTTP</b>: HTTP upgrade without TLS</summary>

**What it is:** HTTPS without the TLS layer.

**Use it when:** testing only. It is often blocked, especially when the Foreign
server dials in. Prefer **HTTPS**.

**Set up:** pick **HTTP**. In JSON: `"transport": "http"`.

</details>

<details>
<summary><b>KCP</b>: reliable stream over UDP</summary>

**What it is:** the tunnel over UDP using the KCP protocol, which resends lost packets
faster than TCP.

**Use it when:** UDP passes well and TCP is slow on long or busy routes. Plain KCP is
easy to recognize and often blocked, especially when the Foreign server dials in.

**Set up:** pick **KCP** and open the UDP tunnel port. In JSON: `"transport": "kcp"`.
Window size, MTU and resend settings are in the [configuration reference](docs/configuration.md).

</details>

<details>
<summary><b>FEC-UDP</b>: UDP with error correction, for very lossy links</summary>

**What it is:** KCP plus forward error correction: for every 10 data packets one
repair packet is sent, so many losses are repaired without waiting for a resend.

**Use it when:** your link drops a lot of packets and TCP-based transports stall.

**Set up:** pick **FEC-UDP**. Allow the peer to reach the UDP tunnel port.
If either end still uses the older two-port startup, also allow the secondary
UDP port (tunnel port + 10000, or − 1000 above 55535). In JSON:
`"transport": "fec-udp"`. Tuning is explained in [FEC tuning](docs/fec-tuning.md).

</details>

<details>
<summary><b>SRTP, DTLS</b>: FEC-UDP that looks like other UDP traffic</summary>

**What they are:** FEC-UDP whose packets look like something common. **SRTP** looks like a voice or
video call: the connection check calls use, repeated every few seconds, and media packets. **DTLS**
looks like a DTLS 1.2 connection (TLS over UDP): its handshake, then encrypted records. Every packet
is encrypted again under the tunnel key, and a packet from anyone else gets no answer.

**Use them when:** FEC-UDP gets blocked or throttled although UDP as such works on the route. The
transport check tests both next to plain FEC-UDP.

**Set up:** pick **SRTP** or **DTLS**; only the UDP tunnel port has to be open, there is no knock
port. KCP can have the same look: choose it under **Looks like** in its settings. In JSON:
`"fec": {"lookalike": "srtp"}` (or `"dtls"`), and `"kcp": {"lookalike": ...}` for KCP, on both
sides.

**Know the limits:** it cannot be used together with port hopping, and Game mode's own packets (on
their own port) are not changed. The look is in the packets: a filter that studies how much is sent,
and when, can still tell a big download from a call.

</details>

<details>
<summary><b>FEC-RAW</b>: raw IP packets with error correction (advanced)</summary>

**What it is:** the FEC stream inside hand-built IPv4 packets. You choose how the
outer packets look: TCP, UDP, ICMP, GRE, IPIP, DNS and other profiles.

**Use it when:** normal TCP and UDP sockets are filtered, and you have root on both
servers.

**Set up:** pick **FEC-RAW**, choose a packet profile (TCP-looking is recommended),
the network interface, and both servers' real IPs. Uses one connection. For the
TCP-looking profile the manager adds, and later removes, its own firewall rule so the
kernel does not reset the fake connection. In JSON: `"transport": "fec-raw"` with a
`raw` block. See [raw carriers](docs/raw-protocol.md).

</details>

<details>
<summary><b>GAME</b>: built for games (FEC-UDP plus Game mode)</summary>

**What it is:** FEC-UDP with [Game mode](docs/game-mode.md): game UDP skips the
reliable stream and goes as authenticated datagrams, each sent as several copies over
different ports; the first copy to arrive is used.

**Use it when:** you carry games or other real-time UDP. It is not a promise of lower
game latency on every route; compare with the transport checker.

**Set up:** pick **GAME**. It forwards TCP and UDP and uses the Gaming profile. Open the
tunnel port and the next one (TCP and UDP) on both servers. On a raw path, pick
**FEC-RAW** and the Gaming profile instead: it applies the low-delay tuning
(`"fec": {"profile": "gaming"}`).

</details>

<details>
<summary><b>RAW-TUN</b>: raw IP packets for a TUN network (advanced)</summary>

**What it is:** carries a TUN interface's IP packets as individual authenticated
raw datagrams instead of a reliable stream, like a lightweight VPN.

**Use it when:** you want a TUN network over raw packets and your applications
handle their own loss (for example a VPN or games inside the TUN).

**Set up:** choose **TUN** as what to carry and **RAW-TUN** as the transport. Needs
root, raw settings and matching TUN addresses on both servers. In JSON:
`"transport": "tun"` with `tun` and `raw` blocks. See [raw TUN](docs/raw-tun.md).

</details>

<details>
<summary><b>Parallax</b>: authenticated directional TCP lanes</summary>

**What it is:** the tunnel over several real TCP connections ("lanes"). In the default
**stream mode** there are two lanes, one per direction, with bounded packet batching. In
**packet mode** the tunnel's packets, with error correction, travel over several lanes at
once; a lane that breaks is dialed again and the tunnel keeps going, so open connections
survive it.

**Use it when:** a single two-way TCP connection performs badly on your route, or long TCP
connections get cut (packet mode). Both servers need the same mode.

**Set up:** pick **Parallax** on both servers, then the mode. In JSON:
`"transport": "parallax"`, plus `"parallax": {"mode": "packet"}` for packet mode. See
[Parallax](docs/parallax.md).

</details>

<details>
<summary><b>Mirage</b>: experimental spoofed-source raw transport</summary>

**What it is:** raw IPv4 packets whose source address can be set to an address you
are permitted to use, with independent packet profiles per direction.

**Use it when:** your providers allow it and you have **tested** which sources and
profiles work on your route. See [Mirage](#mirage) below for the guided test-first setup.

**Set up:** start with **Tools → Mirage source tests**, which tests first and then
creates the tunnel. In JSON:
`"transport": "mirage"`. See the [Mirage guide](docs/mirage-guided.md).

</details>

## What can it carry?

| Mode | What you get | Typical use |
|---|---|---|
| **Port forwarding** | TCP and UDP ports on Iran forwarded to targets on Foreign | Web servers, proxies, game servers |
| **SOCKS5** | A SOCKS5 proxy on one side that exits on the other | Apps that support a proxy |
| **TUN** | A virtual network interface; whole IPv4/IPv6 networks | Site-to-site links, VPN-like setups |
| **TUN + ports** | A TUN network plus port forwarding over it | Both at once |

<details>
<summary><b>Details and limits</b></summary>

- **TCP forwarding:** many streams at once, with backpressure and half-close.
- **UDP forwarding:** datagrams up to 16 KiB. Delivery depends on the transport's
  reliable or direct datagram path.
- **SOCKS5:** TCP CONNECT and UDP ASSOCIATE. No username/password, BIND or
  fragmentation, so keep the listener private or firewalled.
- **TUN:** layer-3 IPv4/IPv6 packets over stream or raw transports.
- **Exit control:** the Foreign side only connects to destinations on its allowlist.

</details>

## Mirage

Mirage sends raw IPv4 packets with a source address you choose, with separate
packet profiles for each direction. Use it **only with servers, networks and source
addresses you are permitted to use.** Whether it works depends on your providers'
filtering and routes, so EZTunnel makes you **test first**.

<details>
<summary><b>Step-by-step: test, then create a Mirage tunnel</b></summary>

```bash
sudo eztunnel spooftest menu
```

1. **On Iran:** choose **Start on Iran**, enter both servers' real addresses and your
   permitted spoof IPs, then pick profiles and a quick or extended sample.
2. Copy the temporary `ezm-test1-…` invitation, then **press Enter** to open the live
   results table. Press `i` any time to show the invitation again.
3. **On Foreign:** choose **Join on Foreign** and paste the invitation. It is valid
   for 10 minutes and one run.
4. Watch receipt, loss and return delay for each source, profile and direction.
   Results are saved, even partial ones.
5. Pick a working result and **create the tunnel**. A fresh permanent key is made;
   the test key is never reused.
6. Paste the `ezm-setup1-…` code on the other server through **New tunnel → Paste a
   pairing code** and confirm **Save and start** on each server.

| Profile | Outer IPv4 protocol |
|---|---:|
| TCP | 6 |
| UDP | 17 |
| ICMP | 1 |
| GRE | 47 |
| IPIP | 4 |
| BIP (bare protocol 58) | 58 |
| Echo-shaped protocol 58 | 58 |

Uplink is Foreign → Iran and downlink is Iran → Foreign; each can use a different
profile. No address scanning, firewall opening or remote SSH is done for you. Advanced
options (source pools, TTL/DSCP, padding, repair) cost bandwidth; cosmetic framing is
not real TLS.

[Guided Mirage setup](docs/mirage-guided.md) · [Mirage reference](docs/mirage.md)

</details>

## Web dashboard

<p align="center">
  <img src="docs/assets/dashboard.svg" alt="The EZTunnel web dashboard: live traffic, tunnels on every server, health, updates and alerts in the browser" width="100%">
</p>

An optional dashboard in the browser, in English and Persian. Set it up on one server (usually the
Iran server) with **Tools → Web dashboard**, then join your other servers to it with one command or
over SSH. From there you can:

- watch every tunnel on every server live, with 24 hours to 30 days of history;
- create a tunnel on any two servers, edit, start, stop and delete tunnels, and read their logs;
- run the transport checker (a preset or your own choices), the path finder and the Mirage source
  test between two servers, and create a tunnel from the best result;
- check each server's health and fix what it finds, update EZTunnel on one server or all of them
  in turn, and keep and restore backups;
- get alerts in the dashboard and on Telegram.

It runs as its own service over HTTPS with a random port and password, and tunnels never depend on
it. See [the dashboard guide](docs/dashboard.md).

## Managing tunnels

| In the manager | What you can do |
|---|---|
| **Manage tunnels** | Live status, traffic, latency, reconnects, logs, start/stop/restart, ports (changed without a restart), settings, presets, speed tests, delete |
| **All tunnels** | Start, stop or change settings on many tunnels at once |
| **Tools → Web dashboard** | Set up, run and manage the optional browser dashboard, or join this server to one |
| **Tools → Transport checker** | Test which transports work between your servers, then create a tunnel |
| **Tools → Mirage source tests** | Find working spoof sources and profiles per direction |
| **Tools → Link test** | Check TCP, UDP, reachability and MTU between two servers |
| **Backup / import** | Export and restore your tunnel configurations |
| **Optimize / undo** | Preview and apply optional kernel tuning, or undo it |

Each tunnel is one private JSON file in `/etc/eztunnel/tunnels/` and one systemd
service named `eztunnel-NAME.service`. Keep configs, backups and codes private.

<details>
<summary><b>Presets: what each one changes</b></summary>

Choose a preset when you make a tunnel: the dashboard's New tunnel form sets it on both servers,
each sized to its own memory and CPU. Later, apply one from **Manage tunnels → Apply a preset**, the dashboard's edit screen, or
`eztunnel preset FILE [NAME] [--write]`. It shows every change before saving. Use the same preset
on both servers. A preset never changes ports, the traffic limit, the schedule or the traffic shape.

| Preset | Use it when |
|---|---|
| **Balanced** (recommended) | Most links. Good speed with default limits. |
| **Many users** | Many people share the tunnel at once. |
| **Gaming / low delay** | Steady low delay and fast detection of a dead link matter more than top speed. |
| **Streaming / big downloads** | A few users need fast single downloads. |
| **Max capacity** | A dedicated server. Limits follow its memory and CPU cores instead of fixed numbers. |

In the tables, "No preset" is the default and "–" means the preset keeps the default.

**Sessions (connection pool)**

| Transport | No preset | Balanced | Many users | Gaming | Streaming | Max capacity |
|---|---|---|---|---|---|---|
| TCP, HTTP(S), WS(S), XHTTP(S) | 6 | 6 | 9 | 4 | 8 | 6–12 (one per core, at least 6) |
| KCP, FEC-UDP, Parallax | 3 | 3 | 4 | 3 | 4 | 3–6 (one per core, at least 3) |
| Mirage, FEC-RAW, TUN | 1 | 1 | 1 | 1 | 1 | 1 |

**Settings for every transport**

| Setting | No preset | Balanced | Many users | Gaming | Streaming | Max capacity |
|---|---|---|---|---|---|---|
| Largest stream window (per user connection) | 512 frames (8 MiB) | – | – | **64** (1 MiB) | **1024** (16 MiB) | **1024** (16 MiB) |
| User connections in total (`max_streams`) | 1024 | – | **8192** | – | – | **memory in MB × 16** (1024–65536) |
| User connections per IP | 512 | – | **8192** | – | – | same as in total |
| Tunnel sessions accepted (`max_connections`) | 16 | – | **64** | – | – | **cores × 16** (16–1024) |
| Worker threads | 2 | – | **cores** (up to 8) | – | – | **cores** (up to 64) |
| Session queue | 128 frames | – | **512** | – | – | **1024** |
| Memory for windows | automatic | – | – | – | – | **half of the memory** |
| Open files limit | automatic | – | – | – | – | **user connections × 2 + 4096** |
| Heartbeat | 10 s | – | – | **5 s** | – | – |
| Dead link after | 40 s | – | – | **20 s** | – | – |
| No-answer check | 3 s | – | – | **2 s** | – | – |

**Extra settings by transport**

| Transport | Setting | No preset | Balanced | Many users | Gaming | Streaming | Max capacity |
|---|---|---|---|---|---|---|---|
| FEC-UDP, FEC-RAW, Mirage, Parallax packet | FEC send / receive window | 1024 / 1024 | **2048 / 2048** | – | – | **2048 / 2048** | **2048 / 2048** |
| FEC-UDP, FEC-RAW, Mirage, Parallax packet | FEC socket buffer | 4 MiB | – | – | – | – | **8 MiB** |
| FEC-UDP, FEC-RAW, Mirage, Parallax packet | Peers per IP | 64 | – | **1024** | – | – | **4096** |
| XHTTP(S) | Upload requests at once | 8 | – | – | – | **16** | **16** |
| XHTTP(S) | Requests in total / per IP | 256 / 64 | – | **4096 / 4096** | – | – | **= user connections** |
| XHTTP(S) | Sessions | 64 | – | **512** | – | – | **cores × 64** |
| KCP | Sessions in total / per IP | 1024 / 64 | – | **8192 / 1024** | – | – | **= user connections** |
| Parallax (stream mode) | Buffer | 64 KiB | – | – | – | **512 KiB** | – |
| Parallax (stream mode) | Sessions | 64 | – | **512** | – | – | **4096** |

**Max capacity on two example servers**

| Server | Memory for windows | User connections | Tunnel sessions | Threads |
|---|---|---|---|---|
| 2 GB memory, 2 cores | 1024 MiB | 32,768 | 32 | 2 |
| 8 GB memory, 4 cores | 4096 MiB | 65,536 | 64 | 4 |

</details>

<details>
<summary><b>Updating to a new version</b></summary>

The easiest way is **Update** in the manager's main menu, or one command:

```bash
sudo eztunnel upgrade
```

It downloads the newest release for this server's CPU from GitHub, checks it against the published
checksum and the official signature, installs it, restarts the running tunnels (and puts the old
version back by itself if one does not stay up), and restarts the dashboard and the agent so they
run the new version. If the server cannot reach GitHub, use a proxy:
`sudo eztunnel upgrade --proxy socks5h://127.0.0.1:1080`. The dashboard's **Maintenance** page
updates every server from one place.

Running the installer again also updates the program file and restarts the dashboard and the
agent, but **not** the tunnels, which keep the old version until you restart them:

```bash
sudo systemctl restart eztunnel-NAME.service
```

A restart briefly drops that tunnel. If your SSH session runs through it, use another
connection first. Update both servers to the same version: the transport checker
requires equal versions, and 0.9.x cannot connect to versions before 0.9.0.

</details>

<details>
<summary><b>Optional transport extensions (advanced, off by default)</b></summary>

| Option | Purpose |
|---|---|
| Adaptive controller | RTT- and queue-aware scheduling for FEC transports |
| Shared bandwidth allocation | Share a path fairly between loaded sessions |
| TCP packet fallback | An authenticated backup lane when the raw path stops working |
| Adaptive port hopping | Authenticated, bounded raw port changes |
| UDP migration | Keep UDP flows alive when the channel changes |
| Direct gaming datagrams | A separate unreliable UDP path for ports and SOCKS UDP |

Don't turn them all on hoping for better gaming. Start with the defaults, measure,
and enable one only for a specific problem. See [transport extensions](docs/transport-upgrade.md).

</details>

## Roadmap

Coming next to EZTunnel:

| Feature | What it brings |
|---|---|
| **Three new anti-censorship transports** | New carriers built to get through heavy filtering where today's transports are blocked or throttled. |

Planned features may change before they ship. Follow the [releases](https://github.com/B3hnamR/EZTunnel/releases) to see them land.

## Using JSON instead of the menu

<details>
<summary><b>Configure and run from the command line</b></summary>

```bash
eztunnel key                            # make a tunnel key
eztunnel --gen server > server.json     # starter config for the listening side
eztunnel --gen client > client.json     # starter config for the dialing side
chmod 600 server.json client.json
# edit the peer address, key, port maps and the exit allowlist
eztunnel --config server.json --check   # validate the file
eztunnel --config server.json           # run it
```

`--check` validates the file only; it does not test the network. `eztunnel --help`
lists every command and `eztunnel settings` prints every numeric setting with its range.
Examples are in [`examples/`](examples/); every field is described in the
[configuration reference](docs/configuration.md).

</details>

## Building from source

<details>
<summary><b>Build on Linux or WSL</b></summary>

```bash
git clone https://github.com/B3hnamR/EZTunnel.git
cd EZTunnel
cargo build --locked --release
cargo test --locked --release --all-targets
```

The default build includes browser-compatible TLS and needs a C/C++ toolchain, CMake
and libclang. `--no-default-features` builds without browser TLS (not full feature
parity). Releases are validated with Rust 1.98.1.

Static release builds:

```bash
rustup target add x86_64-unknown-linux-musl
# set EZTUNNEL_ZIG, EZTUNNEL_CLANGXX and LIBCLANG_PATH as in docs/build-from-source.md
bash scripts/build-x86_64-musl.sh
bash scripts/package-linux.sh target/x86_64-unknown-linux-musl/release/eztunnel dist
```

For ARM64 use [`scripts/build-aarch64-cross.sh`](scripts/build-aarch64-cross.sh).
Never rename an x86 binary as ARM. Run privileged TUN/raw tests only in disposable
namespaces or VMs. Full details: [build from source](docs/build-from-source.md) ·
[architectures](docs/architectures.md).

</details>

## Documentation

| Get started | Reference |
|---|---|
| [Your first tunnel](docs/first-tunnel.md) | [Configuration](docs/configuration.md) |
| [Transport checker](docs/checker.md) | [Security model](docs/security.md) |
| [Mirage guided setup](docs/mirage-guided.md) | [Mirage reference](docs/mirage.md) |
| [XHTTP and CDN setup](docs/xhttp.md) | [Wire protocol](docs/protocol.md) |
| [Link diagnostics](docs/linktest.md) | [Raw carriers](docs/raw-protocol.md) |
| [FEC tuning](docs/fec-tuning.md) | [Raw TUN](docs/raw-tun.md) |
| [Two-server validation](docs/two-server-test.md) | [Architecture](docs/architecture.md) |
| [Transport extensions](docs/transport-upgrade.md) | [Build from source](docs/build-from-source.md) |
| [Web dashboard](docs/dashboard.md) | [Parallax](docs/parallax.md) |
| [Game mode](docs/game-mode.md) | |

## License

Copyright (C) 2026 EZTunnel contributors.

EZTunnel is free software under the **GNU Affero General Public License v3.0 only**
(AGPL-3.0-only); see [LICENSE](LICENSE). If you modify EZTunnel and share it, or let
others use your modified version over a network, you must publish your changes under
the same license.

The vendored KCP crates keep their own licenses in [`vendor/`](vendor/), and the XDP
monitor in `scripts/xdp/` keeps its GPL-2.0 header. Release archives include the
notices of all third-party components built into the binaries.

Use raw and spoofing features only where you are authorized and your providers allow it.

<p align="center">
  <sub>Made by <a href="https://github.com/B3hnamR">B3hnamR</a> · Telegram <a href="https://t.me/B3hnamR">@B3hnamR</a></sub>
</p>
