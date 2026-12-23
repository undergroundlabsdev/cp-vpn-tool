# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Pull raw VPN data from a Check Point gateway over SSH, or locally on it.

One SSH session runs a small script on the gateway (expert/bash shell) that
prints each command's output after a marker line. On the gateway itself the
same script goes to a local ``bash -s`` instead. ``split_sections`` turns
that back into a dict keyed by section name.

``fetch_diag`` collects the same sections plus the IKE logs, and can switch
VPN debug on for a limited time first.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
import subprocess
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

MARKER = "@@CPVPN@@"

_SETUP = f"""
[ -f /etc/profile.d/CP.sh ] && . /etc/profile.d/CP.sh >/dev/null 2>&1
sec() {{ echo "{MARKER} $1"; }}
"""


def _status_sections(run: str = "") -> str:
    """Read-only commands only. ``run`` is put before each Check Point command.

    The script itself arrives on stdin, so a command that reads stdin would
    swallow the rest of it: hence </dev/null.
    """
    return f"""\
sec hostname;    hostname
sec clock;       date '+%s %Y %z'
sec version;     cat /etc/cp-release 2>/dev/null
# Read before the tunnel list and again after it: an SA that is in neither was not
# just added or deleted in between, but is really missing.
sec inbound_spi_before; {run}fw tab -t inbound_SPI -u 2>&1 </dev/null
sec tlist;       {run}vpn tu tlist 2>&1 </dev/null
sec ike;         {run}vpn tu list ike 2>&1 </dev/null
sec cpstat;      {run}cpstat vpn -f all 2>&1 </dev/null
sec routing;     {run}fw tab -t vpn_routing -u 2>&1 </dev/null
sec communities; cat "$FWDIR"/state/local/FW1/local.intranet_community \\
                     "$FWDIR"/state/local/FW1/local.star_community 2>/dev/null
sec inbound_spi; {run}fw tab -t inbound_SPI -u 2>&1 </dev/null
# Name and main address of every gateway object in the installed policy: peers
# that have no SAs are named nowhere else.
sec gateways;    awk '/^\\t: \\(/ {{ n = substr($0, 5); sub(/[ \\t]+$/, "", n); t = ip = "" }}
                      /^\\t\\t:type \\(/ {{ t = $2 }}
                      /^\\t\\t:ipaddr \\(/ {{ ip = $2; gsub(/[()]/, "", ip) }}
                      /^\\t\\)/ {{ if (n != "" && ip != "" && t ~ /^\\(gateway/) print ip, n; n = "" }}' \\
                     "$FWDIR"/database/netobj_objects.C 2>/dev/null
"""


# Runs on the gateway.
REMOTE_SCRIPT = _SETUP + _status_sections() + "sec end\n"

# The tui's refresh: the same, plus the gateway's own addresses, to tell which
# peer of one gateway is another gateway on screen.
TUI_SCRIPT = (_SETUP + _status_sections()
              + "sec addresses;   ip -4 -o addr show 2>/dev/null </dev/null\n"
              + "sec end\n")

# ---------------------------------------------------------------- diagnose

# Wording that marks a failure in iked*.elg and vpnd.elg, in lower case (a regular
# expression for both awk and Python). _LOG_FILTER keeps these lines and more.
# "_" stands for a space, an underscore or a hyphen: the logs use all of them.
IKED_FAILURE_PATTERN = "|".join([
    "no_proposal_chosen", "invalid_ke_payload", "invalid_syntax", "invalid_major_version",
    "authentication_failed", "invalid_id", "ts_unacceptable", "no_response", "timed_out",
    "timeout([^ :=]|$| +[^ :=0-9])",  # not "storeIkeSA: timeout: 86400", which is routine
    "unsupported_ike_version",
    "certificate.*(expired|revoked|invalid|not_trusted)",
    "exchange .*has failed",
    # "... Xmit: Sent 236 bytes using UDP (IPv4) to 10.0.0.1 (3/12)". The attempt
    # counter shows an unreachable peer; a normal first send is (1/12).
    "xmit: sent .*[(][0-9]+/[0-9]+[)]",
]).replace("_", "[ _-]")
MAX_TRACE_BYTES = 2_000_000  # per trace file, and for all log lines together
MAX_LOG_LINES = 2000
MAX_PEER_RECORDS = 200  # of the Check Point log, for each peer; a peer that keeps failing makes about 140
MAX_LOG_RECORDS = 4000   # and for all of them

DEFAULT_DEBUG_SECONDS = 30
MAX_DEBUG_SECONDS = 300
WATCHDOG_MARGIN = 60   # the watchdog acts this many seconds after the time limit
COMMAND_SECONDS = 15   # limit for one gateway command
SAMPLE_SECONDS = 5     # between two looks at the traffic counters of a tunnel
CONFIRM_SECONDS = 5    # how long to wait for the daemons to log a debug command
DIAG_TIMEOUT = 240     # seconds allowed on top of connecting and debug time

_DIAG_FUNCTIONS = r"""
# Run a command with a time limit and nothing to read.
cpvpn_run() {
  local rc
  if command -v timeout >/dev/null 2>&1; then
    timeout -k 5 "$cpvpn_command_seconds" "$@" </dev/null
  else
    "$@" </dev/null
  fi
  rc=$?
  case $rc in 124|137) echo; echo "cpvpn: timed out: $*" ;; esac
  return $rc
}

# Break up the section marker wherever it appears in a log: Python splits
# lines on more characters than \n, so matching only at line start is not enough.
cpvpn_clean() { LC_ALL=C sed "s/$cpvpn_marker/[cpvpn-marker]/g"; }

# Log files with one extension, newest last.
cpvpn_logs() { ls -tr -- "$FWDIR"/log/iked*."$1" "$FWDIR"/log/vpnd."$1" 2>/dev/null; }

# Values that look like keys or secrets. "AUTH: Pre-shared secret." is not one.
cpvpn_mask() {
  LC_ALL=C sed -E \
    -e 's/(password|passwd|passphrase|secret|psk)([" ]*[:=]).*/\1\2 <masked>/I' \
    -e 's/(key|sk_[a-z]+)([" ]*[:=] *)[^ ,;)]+/\1\2<masked>/Ig' \
    -e 's/(0x)?[0-9a-f]{32,}/<masked>/Ig' \
    -e 's/([0-9a-f]{2}[ :-]){8,}[0-9a-f]{0,2}/<masked>/Ig' \
    -e 's#[A-Za-z0-9+/]{48,}=*#<masked>#g'
}

cpvpn_trace() {
  cpvpn_logs "$1" | while IFS= read -r f; do
    tail -c "$cpvpn_max_bytes" -- "$f"
    echo  # the file may not end in a newline
  done | cpvpn_mask | cpvpn_clean
}

# What the gateway's own Check Point log says about IKE in the last 70 minutes, as
# "date time action src: ...". It is there without debug, unless the gateway logs to
# another server only; the number of all records tells. The oldest come first, so
# without the end there is nothing to go by. Then come the reasons why this may not
# be all: "dropped: PEER" (too many records), "switched" (an older file is gone).
cpvpn_fwlog() {
  local since f old
  since=$(LC_ALL=C date -d '70 minutes ago' '+%b %d, %Y %H:%M:%S' 2>/dev/null) || return 0
  # The log may have been switched to a new file since then, as it is at midnight.
  old=$(find "$FWDIR/log/" -maxdepth 1 -name '[0-9]*_[0-9]*.log' -mmin -71 2>/dev/null | sort)
  for f in $old ""; do
    cpvpn_run fw log -n -p -l -s "$since" $f 2>/dev/null || echo "cpvpn: failed"
  done | LC_ALL=C cpvpn_old="$old" awk -v max="$cpvpn_peer_records" -v most="$cpvpn_log_records" '
    # Only failures are missed: without older successes, nothing looks better than it is.
    function drop(i) {
      if (!(i in line)) return
      if (action[i] != "keyinst") lost[peer[i]] = 1
      delete line[i]
      left--
    }
    /^cpvpn: timed out/ { late = 1 }
    /^cpvpn: failed/ { failed = 1 }
    $1 !~ /^[0-9]+[A-Z][a-z][a-z][0-9][0-9][0-9][0-9]$/ { next }
    { count++ }
    match($0, /Log file has been switched to: [^; ]+/) {
      name = substr($0, RSTART + 31, RLENGTH - 31)
      sub(/.*\//, "", name)
      if (!index(ENVIRON["cpvpn_old"] "\n", "/" name "\n")) switched = 1
    }
    /; scheme:: IKE/ && match($0, / src: /) {
      text = substr($0, RSTART)
      a = ""
      for (i = 3; i < 10 && a == ""; i++) if ($i ~ /^[a-z]+$/) a = $i
      if (a == "encrypt" || a == "decrypt" || a == "accept") next  # traffic
      sub(/; (user|reject_category|fw_subproduct): .*/, "", text)
      p = match(text, /peer gateway: [0-9.]+/) ? substr(text, RSTART + 14, RLENGTH - 14) : "?"
      line[++n] = $1 " " $2 (a == "" ? "" : " " a) text
      left++
      action[n] = a; peer[n] = p
      at[p, ++seen[p]] = n
      if (seen[p] > max) drop(at[p, seen[p] - max])
    }
    END {
      if (late) { print "timed out"; exit }
      if (failed) { print "failed"; exit }
      for (i = 1; i <= n && left > most; i++) drop(i)
      for (i = 1; i <= n; i++) if (i in line) print line[i]
      for (p in lost) print "dropped: " p
      if (switched) print "switched"
      print "records: " count + 0
    }' | cpvpn_mask | cpvpn_clean
}

# $1 prints the part of a log file to search.
cpvpn_failures() {
  cpvpn_logs elg | while IFS= read -r f; do
    "$1" "$f"
    echo
  done | LC_ALL=C cpvpn_pattern="$cpvpn_pattern" awk -v max="$cpvpn_max_lines" "$cpvpn_filter" |
    cpvpn_mask | cpvpn_clean | tail -c "$cpvpn_max_bytes"
}
"""

# Picks the lines of the daemon logs that explain failures: whole lines, in
# their original order. Must work in gawk and mawk.
#
# The line that reports a failure does not name the peer. diagnose.py finds it by
# what the same thread logged just before, up to the last line that shows the
# thread turning to other work (a separator). So lines are kept or dropped by
# stretch: everything of interest between two separators of one thread, always
# with both separators. Stretches with nothing of interest are left out. If there
# is still too much, the oldest stretches go, those without a failure first.
_LOG_FILTER = r"""
function attach(u, n, text) {
  line[n] = text
  members[u] = members[u] " " n
  size[u]++
}
# Add a line to the current stretch of thread t.
function add(n, text, is_failure,    u) {
  if ((t in stretch) && size[stretch[t]] >= 500) {  # a thread without separators
    tier[stretch[t]] = 1; is_failure = 1
    delete stretch[t]; delete opener[t]
  }
  if (!(t in stretch)) {
    u = stretch[t] = ++stretches
    tier[u] = 2
    if (t in opener) attach(u, opener_n[t], opener[t])
  }
  u = stretch[t]
  attach(u, n, text)
  if (is_failure) tier[u] = 1
}

BEGIN { failure = ENVIRON["cpvpn_pattern"] }
/get_shared_secret/ { next }  # ends in a value derived from the pre-shared key
{ low = tolower($0) }

# Messages for the user's log span several lines; only the first has a prefix.
!/^\[/ {
  if (in_message)
    add(NR, $0, low ~ /fail|error|reject|refuse|notification from peer|invalid|mismatch|expired|unacceptable|no response|not /)
  else if (!is_copy && low ~ failure) {
    if (owner != "") add(owner_n, owner, 1)  # or it would seem to belong to an earlier line
    add(NR, $0, 1)
    owner = ""
  }
  next
}
{
  t = substr($0, 1, index($0, "]"))  # [daemon pid thread]
  in_message = 0
  owner = $0; owner_n = NR
  is_copy = /\]\[CPLOG/  # repeats the log message field by field
}
is_copy { next }
/VPN-1 daemon: / { markers[marker_count++ % 200] = NR; line[NR] = $0; next }

# Looks like a separator, but is all there is about such a packet. Names its peer.
/Received a packet of an unsupported ike version/ { add(NR, $0, 1); next }
/>>> PROCESS INCOMING MESSAGE|HandleIncomingUDPPacket: handled|IKEv2_Sched_Activate: Activating exchange|>>> EXCHANGE: |fwisakmpd_process_incoming_data: Received / {
  if (t in stretch) attach(stretch[t], NR, $0)
  delete stretch[t]
  if (!/>>> EXCHANGE: /) delete reported[t]
  opener[t] = $0; opener_n[t] = NR
  next
}
# A peer without SAs is only named here. Once per peer is enough.
/GetEntryIsakmpObjectsHashEx: received ipaddr .*found fwobj: [^ ]/ {
  name = $0
  sub(/.*received ipaddr /, "", name)
  if (!(name in names) && name_count < max / 4) {
    names[name] = NR; name_count++
    line[NR] = $0
  }
  next
}
/Exchange::setLog: / { in_message = 1; add(NR, $0, 0); has_message[stretch[t]] = 1; reported[t] = 1; next }
/getIKEPeerObj: entering/ { if ((t in stretch) && (stretch[t] in has_message)) add(NR, $0, 0); next }
/Xmit: Sent / {
  add(NR, $0, 0)
  ip = $0
  sub(/.* to /, "", ip); sub(/ .*/, "", ip)
  sent[stretch[t] SUBSEP ip] = 1
  if ($0 !~ /[(]1\/[0-9]+[)]/) resent[ip] = 1
  next
}
low ~ failure {
  add(NR, $0, 1)
  if (/exchangeCompleted: /) { delete stretch[t]; delete opener[t] }  # that ends the work
  next
}
/processNotification: / { add(NR, $0, 0) }
# Success, if the user's log was told about it: not for every keepalive.
/exchangeCompleted: Exchange .* completed successfully/ && (t in reported) { add(NR, $0, 0) }

END {
  # All sends to a peer that needed a resend, to show where each series starts.
  for (k in sent) { split(k, pair, SUBSEP); if (pair[2] in resent) tier[pair[1]] = 1 }

  for (k in names) show[names[k]] = 1
  for (k in markers) show[markers[k]] = 1
  total = name_count + (marker_count < 200 ? marker_count : 200)
  for (u = 1; u <= stretches; u++) total += size[u]
  for (level = 2; level >= 1; level--)
    for (u = 1; u <= stretches && total > max; u++)
      if (tier[u] == level) { total -= size[u]; tier[u] = 0 }
  for (u = 1; u <= stretches; u++)
    if (tier[u]) {
      count = split(members[u], list, " ")
      for (i = 1; i <= count; i++) show[list[i]] = 1
    }
  for (n = 1; n <= NR; n++) if (n in show) print line[n]
}
"""

# A first look at the tunnels, for their traffic counters; the tlist section is
# the second. With debug the time in between is when the user sends traffic.
_FIRST_SAMPLE = r"""
sec clock_before; date '+%s %Y %z'
sec tlist_before; cpvpn_first=$(cpvpn_run vpn tu tlist 2>&1 </dev/null)
printf '%s\n' "$cpvpn_first"
"""
_SAMPLE_WAIT = r"""
case $cpvpn_first in *Connected*) sleep "$cpvpn_sample_seconds" </dev/null ;; esac
"""

STOP_COMMANDS = "vpn debug ikeoff; vpn debug off"  # for people to run by hand

# Debug has to be switched off again however this ends:
# - normal end or error: cpvpn_debug_end is called directly, or by the EXIT trap
# - HUP, INT, TERM, PIPE: traps
# - client gone: the client keeps our stdin (fd 3) open, so end-of-file on it
#   means nobody is waiting any more
# - this shell hangs or is killed outright (no trap runs): a detached watchdog,
#   started before debug goes on
#
# The commands print nothing and exit with 0 even when they do nothing (seen on
# R82.20), so only what the daemons write to their own logs counts. No such line
# means "unknown", never "off": `off` logs nothing if debug was already off.
#
# Do not use `read -t` here: on R82.20 (bash 4.4.20) repeated timeouts corrupt
# the shell's memory, and it crashed while debug was on.
_DEBUG_FUNCTIONS = r"""
# ---- The only two places that change the gateway's debug state.

cpvpn_debug_start() {
  cpvpn_debug_stop  # whatever was on before, begin from a known state
  cpvpn_daemons=$(cpvpn_list_daemons)
  cpvpn_marks=$(cpvpn_log_positions)
  cpvpn_start_watchdog || return 1
  cpvpn_log_part=cpvpn_since_mark
  cpvpn_run vpn debug on >/dev/null 2>&1
  cpvpn_run vpn debug ikeon >/dev/null 2>&1
  return 0
}

# Always runs both commands, in the order that logs both: ikeoff is only logged
# while daemon debug is on. The watchdog uses this function too.
cpvpn_debug_stop() {
  cpvpn_run vpn debug ikeoff >/dev/null 2>&1
  cpvpn_run vpn debug off >/dev/null 2>&1
}

# ----

# Log names (vpnd, iked0, ...) of the daemons that are running.
cpvpn_list_daemons() {
  local names
  names=$(ps -eo args= | awk '
    $1 ~ /(^|\/)vpnd$/ { print "vpnd" }
    $1 ~ /(^|\/)iked$/ { print "iked" ($2 ~ /^[0-9]+$/ ? $2 : "") }' | sort -u)
  [ -n "$names" ] || names=$(cpvpn_logs elg | sed 's/.*\///; s/\.elg$//' | sort)
  echo $names
}

# What daemon $2 has logged about command $1 since the start: confirmed, refused
# or nothing. A stop only counts after our start.
cpvpn_state() {
  cpvpn_since_mark "$FWDIR/log/$2.elg" 2>/dev/null | LC_ALL=C grep -a "VPN-1 daemon: " |
    awk -v want="$1" '
      /starting debug/    { state["on"] = "confirmed"; state["off"] = "" }
      /stopping debug/    { state["off"] = state["on"] }
      /start IKE logging/ { state["ikeon"] = "confirmed"; state["ikeoff"] = "" }
      /stop IKE logging/  { state["ikeoff"] = state["on"] }
      /invalid command line command/ { if (state["ikeon"] == "") state["ikeon"] = "refused" }
      END { print state[want] }'
}

# Wait up to $1 seconds until every daemon has answered the commands $2...
cpvpn_await() {
  local end=$((SECONDS + $1)) c d missing
  shift
  [ -n "$cpvpn_daemons" ] || return 1
  while :; do
    missing=
    for c in "$@"; do
      for d in $cpvpn_daemons; do
        [ -n "$(cpvpn_state "$c" "$d")" ] || { missing=1; break 2; }
      done
    done
    [ -n "$missing" ] || return 0
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 0.5
  done
}

cpvpn_report() {
  local c d state
  for c in "$@"; do
    for d in $cpvpn_daemons; do
      state=$(cpvpn_state "$c" "$d")
      case $state in
        confirmed) ;;
        refused) state="not confirmed (refused)" ;;
        *) state="not confirmed" ;;
      esac
      echo "$c $d: $state"
    done
  done
}

cpvpn_debug_end() {
  [ -n "$cpvpn_active" ] || return 0
  trap '' HUP INT TERM PIPE
  cpvpn_active=
  [ -z "$cpvpn_waiter" ] || kill "$cpvpn_waiter" 2>/dev/null
  cpvpn_debug_stop
  # Unless it is confirmed, leave the watchdog running: it will try again.
  if cpvpn_await "$cpvpn_confirm_seconds" ikeoff off && [ -n "$cpvpn_wd" ]; then
    # setsid made the watchdog a group leader; this also ends its sleep.
    kill -- "-$cpvpn_wd" 2>/dev/null || kill "$cpvpn_wd" 2>/dev/null
  fi
  trap - HUP INT TERM PIPE
}

cpvpn_watchdog() {
  local detach=
  command -v setsid >/dev/null 2>&1 && detach=setsid
  export FWDIR cpvpn_marks cpvpn_daemons cpvpn_command_seconds cpvpn_confirm_seconds
  # Prints its process id once it is running, then lets go of the connection.
  # exec, because a shell left waiting for it would keep the connection open.
  exec $detach bash -c "$(declare -f cpvpn_run cpvpn_debug_stop cpvpn_await cpvpn_state cpvpn_since_mark)"'
    trap "" HUP
    echo $$
    exec </dev/null >/dev/null 2>&1 3<&-
    for ((i = 0; i < $1; i++)); do
      kill -0 "$2" || break  # the main script is gone: no need to wait
      sleep 1
    done
    for try in 1 2 3; do
      cpvpn_debug_stop
      cpvpn_await "$cpvpn_confirm_seconds" ikeoff off && exit
    done' cpvpn-watchdog "$cpvpn_watchdog_seconds" $$
}

cpvpn_start_watchdog() {
  cpvpn_wd=
  IFS= read -r cpvpn_wd < <(cpvpn_watchdog)
  case $cpvpn_wd in ''|*[!0-9]*) cpvpn_wd=; return 1 ;; esac
}

# "inode size path" of every log file
cpvpn_log_positions() {
  cpvpn_logs elg | while IFS= read -r f; do stat -c '%i %s %n' -- "$f"; done
}

# The part of a log file written since cpvpn_log_positions, across rotation.
cpvpn_since_mark() {
  local f=$1 inode= size=0 i s n now_inode now_size
  while read -r i s n; do
    [ "$n" != "$f" ] || { inode=$i size=$s; }
  done <<< "$cpvpn_marks"
  [ -n "$inode" ] || { cat -- "$f"; return; }  # did not exist then

  read -r now_inode now_size <<< "$(stat -c '%i %s' -- "$f")"
  if [ "$now_inode" = "$inode" ] && [ "$now_size" -ge "$size" ]; then
    tail -c "+$((size + 1))" -- "$f"
    return
  fi
  # Rotated. The file we knew is now .0, or .1 and so on if it happened more
  # than once. Same inode but shorter: it was copied to .0 and emptied.
  n=-1
  if [ "$now_inode" = "$inode" ]; then
    n=0
  else
    for ((i = 0; i < 100; i++)); do
      [ -f "$f.$i" ] || break
      [ "$(stat -c %i -- "$f.$i")" != "$inode" ] || { n=$i; break; }
    done
  fi
  if [ "$n" -ge 0 ]; then
    tail -c "+$((size + 1))" -- "$f.$n"
    for ((i = n - 1; i >= 0; i--)); do cat -- "$f.$i"; done
  fi
  cat -- "$f"
}

cpvpn_debug() {
  local rc time_is_up
  sec debug
  cpvpn_wd= cpvpn_waiter= cpvpn_active=1
  trap cpvpn_debug_end EXIT
  trap 'cpvpn_debug_end; exit 1' HUP INT TERM PIPE
  if ! cpvpn_debug_start; then
    cpvpn_active=  # nothing was switched on
    trap - HUP INT TERM PIPE
    echo "watchdog: failed"
    return
  fi
  cpvpn_await "$cpvpn_confirm_seconds" on ikeon
  cpvpn_report on ikeon
  echo "waiting: $cpvpn_seconds"
  if command -v timeout >/dev/null 2>&1; then
    time_is_up=124  # cat ends first, with 0, if the client goes away
    timeout "$cpvpn_seconds" cat <&3 >/dev/null 2>&1 &
  else
    time_is_up=0
    sleep "$cpvpn_seconds" </dev/null >/dev/null 2>&1 &
  fi
  cpvpn_waiter=$!
  wait "$cpvpn_waiter"  # unlike a foreground command, this lets traps run at once
  rc=$?
  cpvpn_waiter=
  cpvpn_debug_end
  [ "$rc" = "$time_is_up" ] || exit 1
  cpvpn_report ikeoff off
}
"""


def _check_debug_seconds(seconds: int) -> None:
    if type(seconds) is not int or not 0 <= seconds <= MAX_DEBUG_SECONDS:
        raise ValueError(f"debug seconds must be a whole number from 0 to {MAX_DEBUG_SECONDS}")


def _diag_parts(command_seconds: int) -> list[str]:
    return [
        f"cpvpn_marker={shlex.quote(MARKER)}",
        f"cpvpn_pattern={shlex.quote(IKED_FAILURE_PATTERN)}",
        f"cpvpn_max_bytes={MAX_TRACE_BYTES:d}",
        f"cpvpn_max_lines={MAX_LOG_LINES:d}",
        f"cpvpn_command_seconds={command_seconds:d}",
        f"cpvpn_peer_records={MAX_PEER_RECORDS:d}",
        f"cpvpn_log_records={MAX_LOG_RECORDS:d}",
        f"cpvpn_sample_seconds={SAMPLE_SECONDS:d}",
        "cpvpn_log_part=cat",  # debug mode narrows this to new lines
        f"cpvpn_filter={shlex.quote(_LOG_FILTER)}",
        _DIAG_FUNCTIONS,
    ]


def _diag_main(wait: str) -> list[str]:
    """The collection, with ``wait`` (shell code) between the two traffic samples."""
    # A function, so that bash has read the whole script before running any of
    # it. After that, stdin only tells us whether the client is still there.
    return [
        "cpvpn_main() {" + _SETUP + _FIRST_SAMPLE + wait,
        _status_sections("cpvpn_run ")
        + "sec addresses;   ip -4 -o addr show 2>/dev/null </dev/null\n"
          "sec ikev2trace;  cpvpn_trace ikev2trace\n"
          "sec ikev1trace;  cpvpn_trace ikev1trace\n"
          "sec ikedlog;     cpvpn_failures \"$cpvpn_log_part\"\n"
          "sec fwlog;       cpvpn_fwlog\n"
          "sec end\n"
          "}",
        # Do not redirect or close fd 3 for a function or for a command in one:
        # bash 4.4.20 (R82.20) then frees memory twice, and the command may get
        # garbage for arguments or not run. Commands just inherit fd 3.
        "{ exec 3<&0 </dev/null; cpvpn_main; exit; }",
    ]


def diag_script(debug_seconds: int = 0, margin: int = WATCHDOG_MARGIN,
                command_seconds: int = COMMAND_SECONDS) -> str:
    """The script fetch_diag runs. It contains `vpn debug` only in debug mode."""
    _check_debug_seconds(debug_seconds)
    parts = _diag_parts(command_seconds)
    if debug_seconds:
        parts += [f"cpvpn_seconds={debug_seconds:d}",
                  f"cpvpn_watchdog_seconds={debug_seconds + margin:d}",
                  f"cpvpn_confirm_seconds={CONFIRM_SECONDS:d}",
                  _DEBUG_FUNCTIONS]
    parts += _diag_main("cpvpn_debug" if debug_seconds else _SAMPLE_WAIT)
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------- debug session

MAX_SESSION_SECONDS = 600  # the tui's debug: at most this long in all

# The tui's debug: like --debug, but the client can move the end while it runs.
# The client's lines on stdin:
#   left N   debug ends N seconds from now (gateway clock), at most
#            MAX_SESSION_SECONDS after it went on
#   off      end it now
# End of file on stdin means the client is gone: debug off at once.
#
# The deadline is kept in a file, as epoch seconds. A reader process takes the
# client's lines and writes the file; the main shell looks at the file every
# second and ends the session when the time has come (bash 4.4 cannot `read -t`).
# The detached watchdog follows the same file, WATCHDOG_MARGIN late, within a
# hard limit, and removes the file when it is done.
_SESSION_READER = r"""
while IFS= read -r l; do
  case $l in
    off) exit 0 ;;
    "left "*)
      n=${l#left }
      case $n in ""|*[!0-9]*) continue ;; esac
      [ "${#n}" -le 6 ] || n=999999
      printf -v now '%(%s)T' -1
      d=$((now + 10#$n))
      [ "$d" -le "$cpvpn_limit" ] || d=$cpvpn_limit
      echo "$d" > "$cpvpn_deadline_file" ;;
  esac
done
exit 3
"""

_SESSION_FUNCTIONS = r"""
# Replaces the --debug watchdog: this one follows the deadline file.
cpvpn_watchdog() {
  local detach=
  command -v setsid >/dev/null 2>&1 && detach=setsid
  export FWDIR cpvpn_marks cpvpn_daemons cpvpn_command_seconds cpvpn_confirm_seconds cpvpn_deadline_file
  exec $detach bash -c "$(declare -f cpvpn_run cpvpn_debug_stop cpvpn_await cpvpn_state cpvpn_since_mark)"'
    trap "" HUP
    echo $$
    exec </dev/null >/dev/null 2>&1 3<&-
    end=$((SECONDS + $1))
    while kill -0 "$2" && [ "$SECONDS" -lt "$end" ]; do
      d=$(cat -- "$cpvpn_deadline_file")
      printf -v now "%(%s)T" -1
      case $d in ""|*[!0-9]*) ;; *) [ "$now" -lt "$((d + $3))" ] || break ;; esac
      sleep 1
    done
    for try in 1 2 3; do
      cpvpn_debug_stop
      cpvpn_await "$cpvpn_confirm_seconds" ikeoff off && break
    done
    rm -f -- "$cpvpn_deadline_file"' cpvpn-watchdog "$cpvpn_watchdog_seconds" $$ "$cpvpn_margin"
}

cpvpn_debug_session() {
  local rc d now
  sec debug
  cpvpn_wd= cpvpn_waiter= cpvpn_active=
  cpvpn_deadline_file=$(mktemp "${TMPDIR:-/tmp}/cpvpn-debug.XXXXXX") || {
    echo "watchdog: failed"; return; }
  cpvpn_active=1
  trap 'cpvpn_debug_end; rm -f -- "$cpvpn_deadline_file"' EXIT
  trap 'cpvpn_debug_end; rm -f -- "$cpvpn_deadline_file"; exit 1' HUP INT TERM PIPE
  if ! cpvpn_debug_start; then
    cpvpn_active=  # nothing was switched on
    trap - HUP INT TERM PIPE
    rm -f -- "$cpvpn_deadline_file"
    echo "watchdog: failed"
    return
  fi
  cpvpn_await "$cpvpn_confirm_seconds" on ikeon
  cpvpn_report on ikeon
  printf -v now '%(%s)T' -1
  export cpvpn_deadline_file cpvpn_limit=$((now + cpvpn_max_seconds))
  echo "$((now + cpvpn_seconds))" > "$cpvpn_deadline_file"
  echo "waiting: $cpvpn_seconds"
  bash -c "$cpvpn_reader" cpvpn-reader <&3 >/dev/null 2>&1 &
  cpvpn_waiter=$!
  while kill -0 "$cpvpn_waiter" 2>/dev/null; do
    d=$(cat -- "$cpvpn_deadline_file" 2>/dev/null)
    printf -v now '%(%s)T' -1
    case $d in ""|*[!0-9]*) ;; *) [ "$now" -lt "$d" ] || { kill "$cpvpn_waiter" 2>/dev/null; break; } ;; esac
    [ "$now" -lt "$cpvpn_limit" ] || { kill "$cpvpn_waiter" 2>/dev/null; break; }
    sleep 1
  done
  wait "$cpvpn_waiter"
  rc=$?
  cpvpn_waiter=
  cpvpn_debug_end
  rm -f -- "$cpvpn_deadline_file"
  [ "$rc" != 3 ] || exit 1  # the client is gone: nobody to tell
  if [ "$rc" = 0 ]; then echo "ended: off"; else echo "ended: time"; fi
  cpvpn_report ikeoff off
}
"""


def debug_session_script(seconds: int, margin: int = WATCHDOG_MARGIN,
                         max_seconds: int = MAX_SESSION_SECONDS,
                         command_seconds: int = COMMAND_SECONDS) -> str:
    """The script DebugSession runs: debug on for ``seconds``, then as the
    client says, then the same collection as fetch_diag."""
    for value in (seconds, max_seconds):
        if type(value) is not int or not 1 <= value <= MAX_SESSION_SECONDS:
            raise ValueError(f"debug seconds must be a whole number from 1 to {MAX_SESSION_SECONDS}")
    parts = _diag_parts(command_seconds) + [
        f"cpvpn_seconds={min(seconds, max_seconds):d}",
        f"cpvpn_max_seconds={max_seconds:d}",
        f"cpvpn_margin={margin:d}",
        # from before debug goes on: confirming it on takes up to CONFIRM_SECONDS
        f"cpvpn_watchdog_seconds={max_seconds + margin + 2 * CONFIRM_SECONDS:d}",
        f"cpvpn_confirm_seconds={CONFIRM_SECONDS:d}",
        f"cpvpn_reader={shlex.quote(_SESSION_READER)}",
        _DEBUG_FUNCTIONS,
        _SESSION_FUNCTIONS,
    ] + _diag_main("cpvpn_debug_session")
    return "\n".join(parts) + "\n"


class DebugSession:
    """VPN debug on a gateway until a deadline that can be moved.

    Runs debug_session_script with its stdin held open: ``extend`` and ``stop``
    write to it, ``close`` closes it, which the gateway takes as the client
    being gone (as it does when this process dies, however it dies). Locally the
    script runs in its own session, so Ctrl-C at the terminal does not reach it.

    ``on_started(session)`` is called once debug is on, ``on_finished(session)``
    when the script has ended; both from other threads. ``raw`` is then all it
    printed: the ``debug`` section and the fetch_diag sections.
    """

    def __init__(self, t: Target, seconds: int, on_started=None, on_finished=None,
                 margin: int = WATCHDOG_MARGIN, max_seconds: int = MAX_SESSION_SECONDS):
        self.target = t
        self.started = False
        self.finished = False
        self.returncode = None
        self._out: list[str] = []
        self._err: list[str] = []
        self._lock = threading.Lock()
        self._on_started = on_started
        self._on_finished = on_finished
        script = debug_session_script(seconds, margin, max_seconds)
        self._timeout = t.timeout + DIAG_TIMEOUT + max_seconds + margin
        try:
            self.proc = subprocess.Popen(command(t), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
                                         **_session(t))
        except FileNotFoundError as e:
            raise CollectError(_not_found(t)) from e
        self._readers = [threading.Thread(target=f, daemon=True)
                         for f in (self._read_out, self._read_err)]
        for r in self._readers:
            r.start()
        self.send(script, raw=True)
        threading.Thread(target=self._wait, daemon=True).start()

    @property
    def raw(self) -> str:
        return "".join(self._out)

    @property
    def stderr(self) -> str:
        return "".join(self._err)

    @property
    def confirmed_off(self) -> bool:
        debug = split_sections(self.raw).get("debug")
        return debug is not None and _confirmed_off(debug)

    def error(self) -> str:
        """Why the session did not run to its end, or ''."""
        if f"{MARKER} end" in self.raw:
            return ""
        err = self.stderr.strip().splitlines()
        return err[-1] if err else f"{_program(self.target)} exited with status {self.returncode}"

    def _read_out(self) -> None:
        with self.proc.stdout:
            for line in self.proc.stdout:
                self._out.append(line)
                if line.startswith("waiting: ") and not self.started:
                    self.started = True
                    if self._on_started:
                        self._on_started(self)

    def _read_err(self) -> None:
        with self.proc.stderr:
            self._err.extend(self.proc.stderr)

    def _wait(self) -> None:
        try:
            self.proc.wait(self._timeout)
        except subprocess.TimeoutExpired:
            self.close()
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        for r in self._readers:
            r.join(5)
        self.returncode = self.proc.returncode
        self.finished = True
        if self._on_finished:
            self._on_finished(self)

    def send(self, line: str, raw: bool = False) -> None:
        with self._lock:
            try:
                self.proc.stdin.write(line if raw else line + "\n")
                self.proc.stdin.flush()
            except (OSError, ValueError):
                pass  # it has ended, or the connection is gone

    def extend(self, left: int) -> None:
        """Debug ends ``left`` seconds from now."""
        self.send(f"left {max(0, int(left)):d}")

    def stop(self) -> None:
        self.send("off")

    def close(self) -> None:
        with self._lock:
            try:
                self.proc.stdin.close()
            except (OSError, ValueError):
                pass


class CollectError(RuntimeError):
    """``output`` is whatever the gateway had printed before things went wrong."""

    def __init__(self, message: str, output: str = ""):
        super().__init__(message)
        self.output = output


@dataclass
class Target:
    host: str
    user: str
    port: int = 22
    identity: str | None = None
    timeout: int = 15
    extra_ssh_opts: list[str] = field(default_factory=list)
    local: bool = False  # run on this machine, which is the gateway; host and user are ""
    batch: bool = False  # never prompt, even at a terminal (the tui's screen is up)
    persist: int = 120   # seconds the shared SSH connection stays open after its last use


# Sourced first, as in _SETUP: a non-login shell lacks the Check Point environment.
_ON_GATEWAY_SCRIPT = ("[ -f /etc/profile.d/CP.sh ] && . /etc/profile.d/CP.sh >/dev/null 2>&1; "
                      "cpprod_util FwIsFirewallModule")


def on_gateway(release: Path = Path("/etc/cp-release"), run=subprocess.run,
               timeout: float = 10) -> bool:
    """Whether this machine is a Check Point gateway (a firewall module).

    False, and never an exception, when it is not, when that cannot be told
    in time, or when the user may not ask (cpprod_util needs root).
    """
    try:
        if not release.exists():
            return False
        proc = run(["bash", "-c", _ON_GATEWAY_SCRIPT], stdin=subprocess.DEVNULL,
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                   universal_newlines=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    return (proc.stdout or "").strip() == "1"


def describe(t: Target) -> str:
    """The target, as error messages name it."""
    return "this gateway" if t.local else f"{t.user}@{t.host}"


def command(t: Target) -> list[str]:
    """What runs the collection script, which it reads from stdin."""
    return ["bash", "-s"] if t.local else ssh_command(t)


def _program(t: Target) -> str:
    return "bash" if t.local else "ssh"


def _control_path() -> str:
    cache = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "cp-vpn"
    cache.mkdir(parents=True, exist_ok=True)
    return str(cache / "cm-%r@%h:%p")


def ssh_command(t: Target) -> list[str]:
    cmd = [
        "ssh",
        "-p", str(t.port),
        "-o", f"ConnectTimeout={t.timeout}",
        # Reuse one connection across --watch refreshes.
        "-o", "ControlMaster=auto",
        "-o", f"ControlPath={_control_path()}",
        "-o", f"ControlPersist={t.persist:d}",
        "-o", "LogLevel=ERROR",
    ]
    # With no terminal there is nobody to type a password, so fail fast.
    if t.batch or not sys.stdin.isatty():
        cmd += ["-o", "BatchMode=yes"]
    if t.identity:
        cmd += ["-i", t.identity]
    cmd += t.extra_ssh_opts
    cmd += [f"{t.user}@{t.host}", "bash -s"]
    return cmd


def fetch_raw(t: Target, script: str = REMOTE_SCRIPT, seconds: int = 45) -> str:
    """Run the collector script on the gateway and return its stdout."""
    try:
        proc = subprocess.run(
            command(t),
            input=script,
            capture_output=True,
            text=True,
            timeout=t.timeout + seconds,
            **_session(t),
        )
    except FileNotFoundError as e:
        raise CollectError(_not_found(t)) from e
    except subprocess.TimeoutExpired as e:
        out = e.stdout or ""  # bytes, even with text=True
        raise CollectError(f"timed out talking to {_where(t)}",
                           out.decode(errors="replace") if isinstance(out, bytes) else out) from e

    return _complete(t, proc.stdout, proc.stderr, proc.returncode)


def _session(t: Target) -> dict:
    """A local script runs in its own session. Ctrl-C at a terminal then
    reaches only this tool, which closes the script's stdin: the script takes
    that as the client being gone and switches debug off, as over SSH. Nor
    does a closed terminal hang it up halfway."""
    return {"start_new_session": True} if t.local else {}


def _not_found(t: Target) -> str:
    return "bash not found in PATH" if t.local else "ssh client not found in PATH"


def _where(t: Target) -> str:
    return describe(t) if t.local else t.host


def _complete(t: Target, out: str, stderr: str, status: int) -> str:
    """Return the output if the script ran to its end, else raise."""
    if f"{MARKER} end" not in out:
        err = stderr.strip().splitlines()
        hint = err[-1] if err else f"{_program(t)} exited with status {status}"
        if not t.local and f"{MARKER} hostname" not in out and "bash" in stderr.lower():
            hint += " (is the account's shell bash/expert rather than clish?)"
        raise CollectError(f"could not collect from {describe(t)}: {hint}", out)
    return out


# ---------------------------------------------------------------- tui

RESET_SECONDS = 20  # limit for `vpn tu del`, which was measured to take well under a second


def checked_ipv4(ip) -> str:
    """ip, if it is an IPv4 address in its usual dotted form; else ValueError.

    Only such a value is ever put into a command that changes the gateway."""
    if not isinstance(ip, str) or not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", ip):
        raise ValueError(f"not an IPv4 address: {ip!r}")
    if str(ipaddress.IPv4Address(ip)) != ip:  # 010.1.1.1, 1.1.1.256
        raise ValueError(f"not an IPv4 address: {ip!r}")
    return ip


def reset_script(ip: str, ipsec_only: bool) -> str:
    """Delete the SAs of one peer: IKE and IPsec, or IPsec only.

    These two forms were checked on R81.20, R82 and R82.20 not to prompt. Any
    other form of `vpn tu`, and the bare menu above all, must never be used here."""
    command = f"vpn tu del {'ipsec ' if ipsec_only else ''}{checked_ipv4(ip)} 2>&1 </dev/null"
    return _SETUP + f"""\
sec reset
if command -v timeout >/dev/null 2>&1; then
  timeout -k 5 {RESET_SECONDS:d} {command}
else
  {command}
fi
echo "cpvpn-rc: $?"
sec end
"""


def reset_peer(t: Target, ip: str, ipsec_only: bool) -> str:
    """Run reset_script on the gateway; returns what the command printed."""
    script = reset_script(ip, ipsec_only)
    try:
        proc = subprocess.run(command(t), input=script, capture_output=True, text=True,
                              timeout=t.timeout + RESET_SECONDS + 15, **_session(t))
    except FileNotFoundError as e:
        raise CollectError(_not_found(t)) from e
    except subprocess.TimeoutExpired as e:
        raise CollectError(f"timed out talking to {_where(t)}") from e
    out = split_sections(_complete(t, proc.stdout, proc.stderr, proc.returncode)).get("reset", "")
    lines = out.splitlines()
    rc = lines.pop()[len("cpvpn-rc: "):] if lines and lines[-1].startswith("cpvpn-rc: ") else "?"
    text = "\n".join(line for line in lines if line.strip())
    if rc in ("124", "137"):
        raise CollectError(f"vpn tu del timed out on {_where(t)}", text)
    if rc != "0":
        raise CollectError(f"vpn tu del failed on {_where(t)} (exit status {rc})"
                           + (f": {text}" if text else ""), text)
    return text


# ---------------------------------------------------------------- packet size

MTU_SMALL, MTU_FULL = 100, 1500  # whole IP packets, in bytes
MTU_SECONDS = 60


def mtu_script(host: str, source: str) -> str:
    """Find the largest ping that gets to host and back unfragmented.

    At most 3 + 2 * 12 pings of one packet, each waiting up to 2 seconds. The
    search stops after MTU_SECONDS whatever happens."""
    host = checked_ipv4(host)
    source = checked_ipv4(source) if source else ""
    return _SETUP + f"""\
probe() {{  # size, tries
  local out= i
  for ((i = 0; i < $2; i++)); do
    out=$(ping -M do -c 1 -W 2 -s $(($1 - 28)) {f"-I {source} " if source else ""}{host} 2>&1 </dev/null)
    case $out in
      *", 0% packet loss"*) echo "size $1: ok"; return 0 ;;
      *"oo long"*|*"rag needed"*|*"ragmentation needed"*) echo "size $1: too big"; return 1 ;;
    esac
  done
  echo "size $1: no reply"
  return 1
}}
sec mtu
echo "host: {host}"
echo "source: {source}"
end=$((SECONDS + {MTU_SECONDS:d})) lo={MTU_SMALL:d} hi={MTU_FULL:d}
if ! command -v ping >/dev/null 2>&1; then
  echo "error: ping not found"
elif probe $lo 3 && ! probe $hi 2; then
  while [ $((hi - lo)) -gt 1 ]; do
    [ "$SECONDS" -lt "$end" ] || {{ echo "stopped: time"; break; }}
    mid=$(((lo + hi) / 2))
    if probe $mid 2; then lo=$mid; else hi=$mid; fi
  done
fi
sec end
"""


def fetch_mtu(t: Target, host: str, source: str) -> str:
    """Run mtu_script; returns its section."""
    raw = fetch_raw(t, mtu_script(host, source), MTU_SECONDS + 15)
    return split_sections(raw).get("mtu", "")


def add_section(raw: str, name: str, body: str) -> str:
    """The capture with one more section before its end."""
    head = raw[:raw.rindex(f"{MARKER} end")] if f"{MARKER} end" in raw else raw.rstrip("\n") + "\n"
    return f"{head}{MARKER} {name}\n{body.rstrip()}\n{MARKER} end\n"


_ADDRESS_RE = re.compile(r"^\d+:\s+(\S+)\s+inet\s+([0-9.]+)/\d+", re.M)


def own_addresses(text: str) -> list[str]:
    """The IPv4 addresses in `ip -4 -o addr show` output, but loopback."""
    return [ip for dev, ip in _ADDRESS_RE.findall(text) if dev != "lo" and not ip.startswith("127.")]


def local_addresses(run=subprocess.run) -> list[str]:
    """This machine's IPv4 addresses; [] if they cannot be listed."""
    try:
        proc = run(["ip", "-4", "-o", "addr", "show"], stdin=subprocess.DEVNULL,
                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                   universal_newlines=True, timeout=5)
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    return own_addresses(proc.stdout or "")


def fetch_diag(t: Target, peer: str, debug_seconds: int = 0,
               on_debug: Callable[[], None] | None = None, limit: int | None = None) -> str:
    """Collect the status sections plus ikev2trace, ikev1trace, ikedlog and fwlog, and
    an earlier sample of tlist (tlist_before, clock_before) to compare with.

    With ``debug_seconds``, the IKE trace and the VPN daemon debug are switched
    on for that long first. A ``debug`` section records how that went (see
    ``capture_problems``), and ikedlog holds only lines written since then.
    ``on_debug`` is called, from another thread, when the wait for traffic starts.

    ``peer`` is not sent to the gateway: the logs cover all peers, and picking
    one out is up to the caller. ``limit`` is in place of DIAG_TIMEOUT.
    """
    _check_debug_seconds(debug_seconds)
    out, err, status = _run_diag(t, diag_script(debug_seconds),
                                 t.timeout + (limit or DIAG_TIMEOUT) + debug_seconds, on_debug)
    return _complete(t, out, err, status)


def _run_diag(t: Target, script: str, timeout: float,
              on_debug: Callable[[], None] | None) -> tuple[str, str, int]:
    """Run a script over ssh, or in a local bash, keeping its stdin open until
    it has finished.

    The script takes end-of-file on stdin to mean the client is gone. The
    kernel closes the pipe however this process ends, even on SIGKILL.
    """
    try:
        proc = subprocess.Popen(command(t), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, encoding="utf-8", errors="replace",
                                **_session(t))
    except FileNotFoundError as e:
        raise CollectError(_not_found(t)) from e

    out: list[str] = []
    err: list[str] = []

    def read_out() -> None:
        with proc.stdout:
            for line in proc.stdout:
                out.append(line)
                if on_debug and line.startswith("waiting: "):
                    on_debug()

    def read_err() -> None:
        with proc.stderr:
            err.extend(proc.stderr)

    readers = [threading.Thread(target=f, daemon=True) for f in (read_out, read_err)]
    try:
        for r in readers:
            r.start()
        try:
            proc.stdin.write(script)
            proc.stdin.flush()
        except BrokenPipeError:
            pass  # ssh has already failed; stderr says why
        proc.wait(timeout)
    except subprocess.TimeoutExpired as e:
        raise CollectError(f"timed out talking to {_where(t)}", "".join(out)) from e
    finally:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
        if proc.poll() is None:
            proc.terminate()
            proc.wait()
        for r in readers:
            r.join(5)
    return "".join(out), "".join(err), proc.returncode


def capture_problems(raw: str) -> list[str]:
    """What went wrong on the gateway while making a fetch_diag capture."""
    sections = split_sections(raw)
    problems = [f"the gateway command '{line.split(': ', 2)[2]}' timed out; its data is incomplete"
                for name in ("tlist_before", "tlist", "ike", "cpstat", "routing", "inbound_spi")
                for line in sections.get(name, "").splitlines()
                if line.startswith("cpvpn: timed out: ")]
    if "debug" not in sections:
        return problems
    debug = sections["debug"]
    to_stop = f"To switch it off, run these on the gateway: {STOP_COMMANDS}"
    if "watchdog: failed" in debug.splitlines():
        return problems + [
            "VPN debug was not switched on, because the watchdog that would switch it off did "
            f"not start. If it was on before, it is not confirmed to be off now. {to_stop}"]
    missing = _unconfirmed(debug, "on")
    if missing:
        problems.append(f"could not confirm that VPN daemon debug was on ({', '.join(missing)}), "
                        "so evidence may be missing")
    if not re.search(r"^ikeon \S+: confirmed$", debug, re.M):
        problems.append("could not confirm that the IKE trace was on, so evidence may be missing")
    if not _confirmed_off(debug):
        missing = sorted(set(_unconfirmed(debug, "ikeoff") + _unconfirmed(debug, "off")))
        where = f" ({', '.join(missing)})" if missing else ""
        problems.append(f"could not confirm that VPN debug is off{where}. {to_stop}")
    return problems


def _unconfirmed(debug: str, command: str) -> list[str]:
    """Daemons that did not log one debug command, from a ``debug`` section."""
    return re.findall(rf"^{command} (\S+): not confirmed", debug, re.M)


def _confirmed_off(debug: str) -> bool:
    return all(re.search(rf"^{command} \S+: confirmed$", debug, re.M)
               and not _unconfirmed(debug, command) for command in ("ikeoff", "off"))


def debug_may_be_on(output: str) -> bool:
    """Whether an interrupted collection got as far as debug without confirming it off."""
    debug = split_sections(output).get("debug")
    return debug is not None and not _confirmed_off(debug)


def split_sections(raw: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    name = None
    buf: list[str] = []
    for line in raw.splitlines():
        if line.startswith(MARKER + " "):
            if name is not None:
                sections[name] = "\n".join(buf)
            name = line[len(MARKER) + 1:].strip()
            buf = []
        elif name is not None:
            buf.append(line)
    if name is not None and name != "end":
        sections[name] = "\n".join(buf)
    sections.pop("end", None)
    return sections
