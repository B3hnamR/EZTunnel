# Web dashboard

The web dashboard is optional. It runs on one server, usually the Iran server, and shows every
tunnel on that server and on the servers you join to it, live, in a browser. From it you can
create, edit, start, stop and delete tunnels, read their logs, run connection checks, update
EZTunnel, keep backups and get alerts on Telegram. It comes in English and Persian, with
dark, light and coloured themes.

Everything the dashboard does, the terminal manager (`sudo eztunnel`) still does too. Tunnels do
not depend on the dashboard: stopping or removing it never stops a tunnel.

## Set it up

On the server that should run it:

```sh
sudo eztunnel
```

**Tools → Web dashboard → Set up the web dashboard on this server.** Choose a random port
(recommended) or your own. The screen shows the address and a random password, once:

```text
  Address:   https://203.0.113.10:41873
  Password:  k7Qm2xRtaP9vYhW3nBcE
```

Keep the password somewhere safe. The dashboard now runs as the `eztunnel-dashboard` service and
starts with the server. Open the address in a browser and sign in. The certificate is self-signed
at first, so the browser warns once; see [Certificate](#certificate) to remove the warning.

If a firewall is in use, open the dashboard's port (TCP) on this server.

The same from the command line:

```sh
sudo eztunnel dashboard setup            # random port; --port 41873 for your own
sudo eztunnel dashboard status
```

## Add your other servers

Each managed server runs an agent with a persistent encrypted connection to the
dashboard. The default setup needs no inbound port on the agent. On the dashboard's
**Servers** page, choose how to add a server.

- **Join command.** Create a join command and run it on the other server as root. It installs
  EZTunnel from the official release if the server does not have a version that can join, then
  joins and starts the `eztunnel-agent` service. A join command works once and expires.
- **Over SSH.** Add the dashboard's own SSH key (shown on the page) to the other server's
  `authorized_keys`, then give the address, SSH port and user. The dashboard logs in with its key
  and runs the join for you. No password is used or stored; the server's host key is remembered the
  first time.

On the other server, **Tools → Web dashboard → Join this server to a dashboard on another server**
does the same with a join code, and **Leave the dashboard** ends it. Leaving never stops a tunnel.

### Connection direction

In **Servers → Easy connect**, select a direction before creating the command.

- **Auto** starts with outbound connections. Turn on **Also try connecting from the
  dashboard** for reverse fallback. The dashboard learns the source IP from the first
  authenticated join. If the agent cannot reach the dashboard, or the observed IP is
  a proxy or a NAT gateway, choose **Set IP or port manually** and enter the reachable
  agent address so both directions can be tried from the start. If a usable IP is
  unavailable or the automatically selected port is busy, the outbound link still works.
- **Normal** uses only agent-to-dashboard connections.
- **Reverse** uses a dashboard-to-agent TCP connection. When the dashboard's carrier
  key is available, it verifies the agent's TLS certificate against that key before
  starting the authenticated management link. Use it when the agent cannot dial the
  dashboard. The agent must already have a compatible build if it cannot download the
  installer. Use the short join command in that case.

Reverse-only connections need the agent IP before the first dial. Leave the port
empty to pick a random TCP port from 32768 through 49151. The command page shows the
chosen port. To use a specific port, enter a number from 1024 through 65535.
Use a different agent port for each dashboard. Allow that TCP
port from the dashboard's address in the agent firewall. The agent listens on the chosen
address family while searching. No firewall rules or forwarding settings are changed.
The dashboard starts dialing when the command is generated and stops trying unused codes
after ten minutes. Registered endpoints survive dashboard restarts. The agent still verifies
the dashboard key, and the dashboard verifies the registered agent key. A reverse link
carries management traffic only. An existing outbound registration stays outbound after
an upgrade. To change direction later, generate a fresh command for the same
dashboard and run it on the agent. Its identity, display name and history stay
the same. If the old listener still occupies a port, choose another free port.

### When the route blocks the connection

The agent tries its remembered route first. The primary options are HTTPS, encrypted
agent traffic over TCP and KCP over UDP on the dashboard port. Alternate ports are
listed below. Up to five attempts run concurrently with a short stagger. Updated peers
exchange two encrypted probes on each candidate before selecting a link. Only the
selected connection receives the single-use join token. If registration times out,
check the server list before generating a new command.

Pairing and live connectivity are separate. The agent waits for a heartbeat or request
from a dashboard that supports heartbeats. Updated peers also acknowledge heartbeats
before the dashboard shows the agent online. A silent direction expires after about
20 seconds. Older registrations learn probe support during reconnection.

A route that fails to connect or stalls after authentication sits out the rest of the round. Each
dashboard has its own search. The agent continues through the remaining compatible
routes and ports until one carries traffic. If all fail, the agent waits briefly and
starts a fresh round. A working connection stays in use without periodic switching.

The web transport checker checks agent responsiveness before starting either side. It can
coordinate over the agent connection. The terminal checker
establishes its own control connection. Both measure test traffic directly between the
two servers. Update both the dashboard and the agent for two-way health checks.

`sudo eztunnel agent status` on the other server shows whether it is connected, over which way, and
for each way that failed where it stopped and what that usually means (the port is closed, the
route blocks HTTPS, the dashboard is an older version). The join command prints the same reasons
while it tries, and the dashboard's **Servers** page says when a server is connected over a way
other than HTTPS. If the join command itself cannot download the script, run the second command
the page shows (`sudo eztunnel agent join CODE`) on a server that already has EZTunnel.

### Watch the agent

Run `sudo eztunnel agent status --watch` or choose **Tools → Web dashboard → Watch live
dashboard connections**. Add `--id ID` to focus on a single dashboard. The terminal shows
individual ports, connection stages, elapsed time and the selected route. Ctrl+C leaves
the viewer without stopping the agent. Use `sudo eztunnel agent status` for the detailed
failure list and `sudo eztunnel agent list` for dashboard IDs.

### Alternate ports

The dashboard starts dedicated agent listeners on its bind address. Only agent traffic
is served on these ports. The terminal checker uses the same rule with its own control
port and temporary listeners. Each row has one assigned port. For row number `i` starting
at 1, use `20000 + ((primary_port + 997 * i) % 12000)`. If that equals the primary port,
add one. A busy listener is skipped. Firewalls and port forwarding are never changed.
Allow only the paths you want to use, with the same alternate port numbers at both ends.

| Row | Carrier | Socket | Example with control port 47100 |
|---|---|---|---:|
| 1 | WSS | TCP | 20097 |
| 2 | KCP | UDP | 21094 |
| 3 | HTTPS | TCP | 22091 |
| 4 | XHTTPS | TCP | 23088 |
| 5 | gRPC | TCP | 24085 |
| 6 | HTTP/2 | TCP | 25082 |
| 7 | FEC-UDP | UDP | 26079 |
| 8 | Parallax | TCP | 27076 |
| 9 | WS | TCP | 28073 |
| 10 | HTTP | TCP | 29070 |
| 11 | XHTTP | TCP | 30067 |
| 12 | TCP | TCP | 31064 |

New join codes include the settings for the outer carriers. Keep them private. Only the
agent handshake and a valid one-time token can register a server. An upgraded agent with
older settings can also try alternate KCP, FEC-UDP, WS, HTTP and TCP ports. It learns the
remaining carrier settings on an authenticated connection. If those paths are all blocked,
use a new code for initial setup. The generated command uses a matching installed binary
directly. A first installation still requires a way to obtain the software.

Raw packet transports, TUN and modes that need a separate site or dedicated network
settings are not automatic control paths. They may still be selected for measurement.

### One server, several dashboards

A server can be joined to up to 8 dashboards at once, for example a foreign server that tunnels to
two Iran servers which each run their own dashboard. Joining another dashboard (its join command,
or `sudo eztunnel agent join CODE`) adds it and keeps the ones the server already has. One agent
service keeps a separate link to each dashboard: a dashboard that goes offline or is slow does not
hold up the others, and no tunnel restarts when one is added, left, paused or resumed. Every
dashboard manages all of the server's tunnels, as with one; a dashboard's **Servers** page says when
the server is also joined to others. The server's figures are collected once and sent to each.

| Command (on that server) | What it does |
|---|---|
| `sudo eztunnel agent list` | The dashboards, each with its id, address and connection. |
| `sudo eztunnel agent status [--watch] [--id ID]` | How each dashboard (or one) is reached, and why a way did not work. |
| `sudo eztunnel agent leave --id ID` | Leaves one dashboard; the others stay. With only one, `--id` is not needed; `--all` leaves every one and stops the agent. |
| `sudo eztunnel agent pause --id ID` / `resume --id ID` | Stops connecting to one dashboard for now, and starts again. |

An id is the start of the dashboard's key fingerprint; its first few characters are enough. The
terminal manager has the same choices under **Tools → Web dashboard**. When a dashboard removes the
server on its **Servers** page, the agent is told and asks that dashboard again only every 30
minutes; `agent leave --id ID` forgets it. A server joined to several dashboards needs 0.16.0 or
later; the first dashboard stays where older versions keep it, so going back to an older version
keeps the server joined to that one.

## What it shows and does

| Page | What it is for |
|---|---|
| Overview | Every server and tunnel at a glance. At the top, the traffic of the busiest tunnels as moving streams: one colour for received, one for sent and red for lost packets, each in its real share (the **!** button explains them, the next one stops the movement). Below it: traffic, ping, loss, sessions, CPU, memory and disk, with 24 hours, 7 days and 30 days of history. With no tunnel yet, it shows the two steps to a first one: add the other server, then make the tunnel. |
| Monitor | One server's load, this one or any joined server, each figure with its history as bars. **Processor**: use, the busiest moment, the number of cores, the load average, time spent waiting for the disk and (on a virtual server) time taken by the host, and the use of each core. **Memory**: used and free, and swap. **Disk**: read and write speed and the space used. **Network**: received and sent. Below them, the processes using the most processor or memory. **Live** shows the last few minutes, one bar per update; **24 hours**, **7 days** and **30 days** show processor, memory, disk space and network from the stored history. A server on an older version shows only the basic figures. |
| Tunnels | Each tunnel's live figures and status, as cards or as a compact list (the choice is remembered). Search by name, port, transport or address, and show only the tunnels with problems, the stopped ones, the failover ones, those near their traffic limit or those in Game mode. Select several tunnels to start, stop, restart or delete them at once, also on their other ends (deleting asks for the number of tunnels to be typed). **Copy** fills in the new-tunnel form with a tunnel's settings, to make the same tunnel on another pair of servers. A card shows the tunnel's own stream. Open one for its own page: speed, traffic limit, history, the two ends of the pair, and its log. Create a tunnel on any two servers in four steps (a dice button picks a free random port): the transports include the ready-made **TCPMUX**, **WSSMUX** and **WSMUX** (for many users), **SRTP** and **DTLS** (UDP that looks like a call or a DTLS connection), **GAME** and **ICMP**, with the carrier's own options (the site name shown in TLS, Parallax mode, speed mode, TLS look and fragmentation, TCP congestion control, FEC pacer, port hopping for FEC-UDP and KCP, parallel connections); edit its settings (with a review of the changes and an undo; a change of forwarded ports alone disconnects nobody): the tunnel port and port hopping (changed on both ends together when the other end is on a managed server), MTU discovery, the speed limits of the whole tunnel and of each forwarded port (Iran end), the site name shown in TLS, the carrier's choices, and only the numeric settings its carrier, mode and side use, grouped as in the terminal manager; start, stop, restart or delete it. When the other end of the pair is on a managed server, stop, start, restart and delete offer to do the same there. |
| Servers | A card per server: version and system, processor, memory and disk with the real amounts, the network now and over the last two minutes, its addresses (click to copy) and its tunnels by name. Rename or remove a server from its **⋯** menu; add one with a join command or over SSH. |
| Health | A score for every server at once; open one for its checks (time sync, network tuning, UDP buffers, memory, disk, firewall, tunnel files and services) and fix what it can with one click. It also warns about three things that are easy to miss: a gateway of the default route that does not answer (the system keeps retrying it and loses about a second of traffic each time, which a game shows as a short freeze), a KCP or FEC tunnel whose UDP port listens on every address of a server that has several (answers leave from one address only; set the listening address to the one the other server connects to), and a Let's Encrypt certificate of the dashboard that has expired or could not be renewed, with the reason. |
| Connection test | The transport checker between two servers ([checker](checker.md)): it finds the transports that work, with a depth preset or **Custom** (transports, raw TUN packet types, measurements and ports chosen by hand), and shows how many tests that is and about how long it takes. Its results offer the next step, **Start tuning**: the best three transports (or the ones you tick) with every option they have, in rounds, with the same measurements; the options are listed best first. **Tune a transport I choose** goes straight there. A tunnel is created from any result with its tested option; the path finder (can the two servers reach each other, over IPv4 and, when both have one, IPv6; what the Iran server reaches abroad; which other server could relay); and the Mirage source test ([Mirage](mirage.md)), whose results can be filtered, sorted, copied and saved as CSV or JSON. |
| Logs | Any tunnel's log, live, with level filter, search, copy and download; and the dashboard's own activity log (sign-ins, every action). |
| Maintenance | The EZTunnel version on each server. **Update** brings a server to the newest official release: the dashboard knows each server's CPU and downloads and checks the right file itself. **Update all** does every server in turn and stops at the first one that fails. A program file can also be uploaded (only officially signed files are accepted) and installed on one server or on all of them in turn (the first one as a canary), or a server rolled back. Back up every server's tunnels now or on a schedule, and restore a kept backup, or a backup file, on any server. A restore starts the tunnels it adds; with **Replace**, tunnels that were running restart with the restored settings and stopped ones stay stopped. |
| Alerts | Problems found now (a tunnel down, high loss, steady UDP drops, a traffic limit reached, a server offline, low disk) and their history. |
| Settings | Theme and accent colour, password and signed-in sessions, Telegram alerts, a proxy for downloads and Telegram, and a metrics endpoint. |

Installing a new version uses each server's own updater: it accepts only officially signed
EZTunnel programs, keeps the old program, restarts that server's tunnels one by one and goes back by
itself if one does not stay up. The updater replaces only a program that is itself a signed release: a
server still on v0.9.14 or older moves to v0.10.0 once with the installer. Backups contain the tunnel keys; keep downloaded backup files
private.

**Ctrl K** (or the search field in the menu) finds a tunnel, a server, a page or an action from anywhere.

## Telegram alerts

Create a bot with @BotFather, add it to the chat or channel that should get the alerts, and enter
the bot's token and the chat in **Settings → Telegram alerts**. Choose **Problems only** or **Problems and warnings**, and whether a message also goes out when an
alert clears. **Send test message** checks it at once, with the values in the form whether they are
saved or not, and the panel shows how the last message went. If Telegram is not reachable directly from the server, set a proxy under
**Settings → Proxy** (`socks5h://` also resolves names through the proxy).

## Certificate

To open the dashboard without a browser warning, use a free Let's Encrypt certificate for the
server's IP address or for a domain that points to it: **Tools → Web dashboard → Use a Let's
Encrypt certificate**, or

```sh
sudo eztunnel dashboard certificate --lets-encrypt --address 203.0.113.10
```

Let's Encrypt checks the server over port 80 for about a minute, so port 80 must be free and open
while it runs. The dashboard renews the certificate by itself. `--self-signed` goes back to the
self-signed certificate.

If a web server holds port 80, it can stay: let it pass the check on to the dashboard, which then
answers on `127.0.0.1:8402`. With nginx, for example, in the port 80 `server` block that serves this
address:

```nginx
location /.well-known/acme-challenge/ { proxy_pass http://127.0.0.1:8402; }
```

That block must not redirect this path to HTTPS. If the web server gets certificates for its own
sites in the same way, use a `server` block with only the dashboard's address as its `server_name`.

## Managing the dashboard

**Tools → Web dashboard** shows whether the dashboard runs, its address and its certificate, and
offers what fits:

| Step | Command line |
|---|---|
| Start, stop or restart it | `sudo systemctl start eztunnel-dashboard` (or `stop`, `restart`) |
| Reset the password (every browser is signed out) | `sudo eztunnel dashboard reset-password` |
| Change the port | `sudo eztunnel dashboard port 41874` |
| Choose the address other servers use to reach it (join commands, new tunnels) | `sudo eztunnel dashboard address 203.0.113.10` (`auto` finds it again; without an address it shows the one in use and the server's addresses) |
| Let's Encrypt or self-signed certificate | `sudo eztunnel dashboard certificate --lets-encrypt` / `--self-signed` |
| Show its recent log | `sudo journalctl -u eztunnel-dashboard -n 40` |
| Remove it (tunnels keep running) | `sudo eztunnel dashboard remove` (add `--delete-data` to delete its settings, history and backups too) |

A server with several addresses may be reachable from abroad on one of them only. The dashboard
uses the address its own traffic leaves from unless another one is chosen: under **Settings →
Address of this server**, or with `eztunnel dashboard address`. Setup and the Servers page say so
when the server has several. The New tunnel form also lists every address of the server the other
end connects to, to pick the reachable one.

A removed dashboard that kept its data runs again with the same settings and password after
**Set up** (or `sudo eztunnel dashboard setup`).

Uninstalling EZTunnel (**Uninstall** in the main menu) also removes the dashboard's service and asks
whether to delete its data, and a joined server leaves its dashboard.

After an update, the dashboard and the agents keep running the program they started with until
they restart: **Restart the dashboard** and, on joined servers, **Restart the agent** on the same
screen.

## Security

- HTTPS only, with a random port and a random 20-character password. Five wrong passwords from one
  address within 15 minutes lock it out for 5 minutes, then longer each time (up to a day).
- Sessions end after 12 hours without use and after 7 days in any case; you can see and end other signed-in sessions in
  Settings. Changing the password ends every other session.
- The link between an agent and the dashboard is encrypted and both ends prove their keys; an agent
  answers only a fixed list of requests.
- Every sign-in and action is written to the activity log (`/var/lib/eztunnel-dashboard/audit.log`).
  Repeated refused sign-ins from one address are written once a minute with a count, and the log
  moves to `audit.log.1` when it passes 8 MiB, so it stays small whatever is sent to the dashboard.
- Every server reports its IPv4 address and, when it has one, its stable IPv6 address (shown on
  Servers). **IPv6** in the new-tunnel transport list runs the transport chosen under it between
  the servers' IPv6 addresses, for a route that blocks IPv4 (the transport check shows which
  family works); the listening server must have an IPv6 address.
- Tunnels cannot be named `dashboard` or `agent`: those are the names of the dashboard's and the
  agent's own services.
- The dashboard's settings, history and backups are in `/var/lib/eztunnel-dashboard/`, readable by
  root only.

## Try it without a server

```sh
eztunnel dashboard demo
```

serves the interface with sample data on `http://127.0.0.1:47832` only, and prints a password.
Nothing on the machine is read or changed.
