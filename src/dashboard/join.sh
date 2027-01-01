#!/usr/bin/env bash
# Joins this server to an EZTunnel dashboard with a one-time code. Served by the dashboard itself.
#
# If the installed EZTunnel can already run the agent, it only joins. Otherwise the latest release
# is first downloaded and tried in a private folder; the installed program is replaced only if that
# release can join a dashboard. The installer keeps a backup of the old program and never restarts
# a tunnel: running tunnels keep the program they started with. Tunnel settings are not touched.
set -euo pipefail
umask 077

installer=https://raw.githubusercontent.com/B3hnamR/EZTunnel/main/scripts/install-latest.sh
installed=/usr/local/bin/eztunnel

die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
# A server already joined to a dashboard needs a version that can join several (0.16.0 and later
# have `agent list`); one not joined yet only needs the agent.
if [[ -s /etc/eztunnel-agent/agent.json ]]; then
  can_join() { [[ -x $1 ]] && "$1" agent list --help >/dev/null 2>&1; }
  needs='join more than one dashboard'
else
  can_join() { [[ -x $1 ]] && "$1" agent --help >/dev/null 2>&1; }
  needs='join a dashboard'
fi

code=${1:-}
if [[ $code == *.r-* || $code == *.auto-* ]]; then
  # Older join scripts strip unknown settings. Never turn a reverse join into an outbound join.
  can_join() { [[ -x $1 ]] && "$1" agent status --help 2>&1 | grep -q -- '--watch'; }
  needs='join a dashboard with a reverse connection'
fi
[[ $code == ezj1-* ]] || die 'Run it with the join code the dashboard shows: bash join.sh CODE'
(( EUID == 0 )) || die 'Run it as root (sudo -i first, or sudo bash).'
command -v curl >/dev/null 2>&1 || die 'curl is needed. Install it with your package manager and run the command again.'

if can_join "$installed"; then
  # Older agents understand the original join code without the carrier suffix.
  if [[ $code == *.* && $("$installed" --version) =~ ^eztunnel\ 0\.([0-9]+)\.([0-9]+) ]]; then
    if (( BASH_REMATCH[1] < 18 || (BASH_REMATCH[1] == 18 && BASH_REMATCH[2] == 0) )); then
      code=${code%%.*}
    fi
  fi
  exec "$installed" agent join "$code"
fi

work=$(mktemp -d /root/.eztunnel-join.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
printf 'Checking the latest EZTunnel release (in %s; nothing is installed yet) ...\n' "$work"
curl -fsSL "$installer" -o "$work/install-latest.sh"
EZTUNNEL_NO_MENU=1 bash "$work/install-latest.sh" --prefix "$work/try" >/dev/null 2>&1
if ! can_join "$work/try/bin/eztunnel"; then
  die "The latest EZTunnel release cannot $needs yet. Nothing on this server was changed."
fi

if [[ -x $installed ]]; then
  printf '\nThis server has %s, which cannot %s.\n' "$("$installed" --version 2>/dev/null || echo 'an older EZTunnel')" "$needs"
  printf 'It will be updated to %s.\n' "$("$work/try/bin/eztunnel" --version)"
  printf 'Running tunnels are not restarted and keep the version they started with; the old program is kept as a backup.\n'
  if [[ -t 0 ]]; then
    read -r -p 'Update and join now? [Y/n] ' answer
    [[ -z $answer || $answer == [Yy]* ]] || die 'Stopped. Nothing on this server was changed.'
  fi
fi
EZTUNNEL_NO_MENU=1 bash "$work/install-latest.sh"
can_join "$installed" || die "The installed program cannot $needs."
"$installed" agent join "$code"
