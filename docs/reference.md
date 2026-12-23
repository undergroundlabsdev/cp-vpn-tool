# cp-vpn reference

The details behind the [README](../README.md): what the tool runs on a gateway,
what its debug mode does, every key of the live view, and the known limits.

- [What the status command reads](#what-the-status-command-reads)
- [A tunnel without an inbound SA](#a-tunnel-without-an-inbound-sa)
- [Subnet pairs](#subnet-pairs)
- [Choosing the gateway](#choosing-the-gateway)
- [All gateways](#all-gateways)
- [Changes since the last run](#changes-since-the-last-run)
- [Better alerts](#better-alerts)
- [Changes in SmartLog](#changes-in-smartlog)
- [What diagnose reads](#what-diagnose-reads)
- [Tunnel up, but no traffic](#tunnel-up-but-no-traffic)
- [Packet size test](#packet-size-test)
- [The message for the other side](#the-message-for-the-other-side)
- [What `--debug` does to the gateway](#what---debug-does-to-the-gateway)
- [Anonymized captures](#anonymized-captures)
- [Live view](#live-view)
- [Differences when run on the gateway](#differences-when-run-on-the-gateway)
- [Upgrade](#upgrade)
- [Limits](#limits)

## What the status command reads

One SSH session per refresh runs these read-only commands on the gateway:

| Data | Command |
|---|---|
| Live tunnels (selectors, ciphers, SPIs, created/expires) | `vpn tu tlist` |
| IKE SAs per peer | `vpn tu list ike` |
| **Configured** peers, their communities and encryption domains | `fw tab -t vpn_routing -u` |
| Community id → name | `$FWDIR/state/local/FW1/local.intranet_community` |
| Global counters and errors | `cpstat vpn -f all` |
| Inbound SAs in the kernel, before and after the tunnel list | `fw tab -t inbound_SPI -u` |

`vpn_routing` comes from the installed policy, so peers whose tunnel is down
still appear, as `DOWN`.

The gateway only reports a peer's name while it has SAs. The tool caches
names it has seen in `~/.cache/cp-vpn/peer_names.json`, so a down peer still
shows its name.

## A tunnel without an inbound SA

A gateway can list a tunnel as connected although it has no inbound SA for it, so that it
cannot decrypt anything from the peer. We saw this on R82 when `vpn tu del` ran in the moment
in which the tunnel came up: the outbound SA stayed, and further resets did not remove it.
It goes when the tunnel is negotiated again, which traffic from either side can cause, or when
it expires, after an hour by default.

The detail then has the line `note: no inbound SA: ...`. The note is also in `--json` (`note` of
the tunnel), under the table of `--all-gateways`, in `diagnose`, and in the live view after a
reset. It changes neither the status nor the exit status, and `--state` does not report it.

The tool compares the SPI in the tunnel list with the kernel table, read before and after the
list. An SA in either reading gives no note, so a rekey causes none. Only R82 shows the
inbound SPI in its tunnel list: on R81.20 and R82.20, such a tunnel cannot be told from a
working one.

## Subnet pairs

The policy pairs every subnet behind this gateway with every subnet behind the peer.
The tool checks which of these pairs a connected tunnel covers. If only some are, it
says, for example, `1 of 2 subnet pairs up`, and lists up to five without a tunnel.
`--json` has the count for each peer it can judge (`subnet_pairs`), also if all are up.

- This never changes the status or the exit status. A pair that no traffic has used
  has no tunnel, and that is not a fault.
- A tunnel with wider selectors, such as `0.0.0.0/0` with one tunnel per gateway
  pair, covers every pair inside it.
- Nothing is said if it cannot be judged: when a tunnel's selectors are narrower
  than the subnets in the policy (one tunnel per pair of hosts), are not from the
  policy or are cut off in the output, or when there are more than 1000 pairs.
- The gateways' own addresses and IPv6 tunnels are left out.

## Choosing the gateway

The status command takes the gateway as an argument or with `--host`; both together
must be the same. `diagnose` takes `--host`, and `tui` takes any number of arguments.
With none, `CP_VPN_HOST` is used.

Each can be an address, a host name or the name of a section in the
[gateways file](#live-view):

- A section name wins over a host of the same name, as in `~/.ssh/config`. To reach
  the host, give its full name or address. Upper and lower case do not matter, unless
  two sections differ only in that.
- An IP address is never looked up in the file, so it works even if the file is broken.
- The section gives the user, port and key file. `-u`, `-p` and `-i` win over it, and
  it wins over `CP_VPN_USER`.
- `--gateways FILE` picks another file.

## All gateways

`--all-gateways` reads every gateway in the [gateways file](#live-view), up to eight at a
time, and shows one table in the order of the file. The first column is the section name,
which also works as the gateway in other commands: `cp-vpn gw-hq` shows the tunnels.

- **Login:** always over SSH and without prompts, so each gateway needs a key that works
  without a password. As in the live view, `-u`, `-p`, `-i` and `CP_VPN_USER` are for what a
  section leaves out. `CP_VPN_HOST` is not used.
- **A gateway without data** (no answer, or no complete VPN policy or tunnel list) is listed
  under the table with the reason. Its peers are left out, not shown as `DOWN`.
- **Exit status:** `2` if any gateway gave no data, else `1` if any peer is not up, else `0`.
  With `--cplog`, a gateway without `send_cplog` counts only in the run that tells it.
- **`--peer` and `--ignore`** apply to all gateways. A `--peer` that no gateway has is an error.
- **`--json`** prints `{"gateways": [{"name", "host", "error", "status"}]}`. `status` is what
  `--json` prints for one gateway, or `null` if there is an `error`.
- Two sections with the same host and port count as one gateway, the first.
- `--watch` works. A gateway as argument, `--from-file` and `--save-raw` cannot be combined
  with it, as they are for one gateway. `--brief` changes nothing.

## Changes since the last run

`--state FILE` compares the peers with the last run and prints what is different:

| Change | Printed |
|---|---|
| the first run for this gateway | how many peers are up, and those that are not |
| status | `UP -> DOWN`, for any two of the four statuses |
| a peer added to or removed from the policy | `new peer` or `removed` |
| no data from the gateway | once, with the reason |
| the gateway answers again | with all that changed in the meantime |

New SAs, SPIs, expiry times, counters and subnet pairs are not changes. Subnet pairs
come and go with traffic, so they would only cause false alarms.

- **Exit status:** as without `--state`, on every run: `1` as long as a peer is not
  up, also if nothing is printed.
- **No data** also means an answer without the VPN policy or without a complete tunnel
  list. The peers are not reported as removed or down then; the last good state stays.
- **`--peer` and `--ignore`:** only changes of the selected peers are printed. You can
  change the selection between runs. What happened to a peer that was not selected is
  told by the first run that selects it. A `--peer` that is removed from the
  policy is reported once; after that it is an unknown peer, an error.
- **`--json`** prints one object, `{"host", "gateway", "changes"}`, or nothing if
  there is no change. A change has the `communities` of the peer if they are known.
- `--save-raw` works too. `--watch`, `--from-file` and `--brief` cannot be combined
  with `--state`.

**The file** is JSON, readable only by you, and holds the addresses, names and
statuses of the peers. One file can hold several gateways. They are told apart by the address
given (and the SSH port, if it is not 22), so the same gateway by host name and by IP address
counts as two. Overlapping runs wait for each other, with a lock on `FILE.lock`,
which stays there. A file that is damaged, empty or written by a newer version is an
error and is never overwritten; delete it to start again. The file is saved after the
changes are printed, so an interrupted run may tell something twice, but does not
lose it.

## Better alerts

These options work with `--state FILE` only, for one gateway or with `--all-gateways`.

**`--all-gateways`** keeps all gateways in the one state file, under the same names as runs
for a single gateway, so you can change from one to the other. The changes of all gateways are
printed together. A gateway that does not answer is reported once, and once when it is back;
what is known about its peers stays. The exit status is `2` on every run in between. Cron
does not look at it. `--json` prints `{"gateways": [{"name", "host", "gateway", "changes"}]}`,
with only the gateways that have changes, or nothing. Nothing is said about a gateway that
you take out of the gateways file.

**`--confirm N`** reports a change only when N checks in a row have seen it. With a job every
5 minutes and `--confirm 2`, you hear of a tunnel 5 to 10 minutes after it goes down.

- If the peer is back to its old status before that, nothing is reported and the count
  starts again.
- `DOWN`, `IKE-ONLY` and `PARTIAL` count together as not up, because a tunnel that keeps
  failing can go from one to the other. The last one seen is reported.
- It applies to every kind of change: also `UP`, new and removed peers, and a gateway that
  does not answer or answers again. A check without data does not count for the peers, and
  does not start their count again either.
- The exit status is always that of the present check, also if the change still waits.

**`--remind TIME`** reports a peer that stays not up again every `30m`, `4h` or `1d`:
`still DOWN, since 2026-11-07 01:45:02 or earlier`. This includes peers that were not up at
the first run. A change to another status starts the time again, and is the new `since`. There is
no reminder while a change waits for `--confirm`, nor before a gateway is reported to answer again. The time is checked when
the job runs, so a reminder comes with the first run after it.

**`--why`** runs [`diagnose`](#what-diagnose-reads) when a peer that was up, or is new, is
reported as not up, or goes from one such status to another. The result is one line under the
change (`why` in `--json`), and a sentence in the log of `--cplog`:

| It says | Meaning |
|---|---|
| `Likely cause: ...` | a failed negotiation was found |
| `No failure was found, so the tunnel is probably just idle` | the gateway's log of the last 70 minutes was read in full, and it has no failure for this peer |
| `No failure was found, but this gateway has no log records of its own to check`, or `... the gateway's own log has nothing about IKE` | the tunnel may be idle or may have failed: the gateway probably logs to another server. See `cp-vpn diagnose --debug` |
| `No recent failure was found; the last one was at ...` | the failure is more than an hour old, or from before the tunnel was last seen up, or something worked after it. It may or may not be the cause |
| `The cause is not known; the gateway logged at ...` | the log has a failure in words that the tool does not know; they are quoted |
| `The cause is not known, as ...` | something is missing: the log could not be read in time, was switched, or has too many records, the tunnel list did not come, or the last attempt has no recorded outcome |
| `No clear cause was found; ...` | something was seen, such as requests without a known outcome |
| `The tunnel was up again when cp-vpn looked for the cause` | a short outage; `--confirm 2` keeps quiet about those |

It only reads, and never uses `--debug` or `--mtu`. One diagnosis serves all peers of a
gateway. It ends after about two minutes at most, and the alert waits for it. Reminders and
first runs are not diagnosed. If it fails, the change is reported all the same.

**The state file and version 1.2.0.** Files written by 1.2.0 work. While a change waits for
`--confirm`, or `--remind` is in use, 1.2.0 refuses the file with `was written by a newer
version of cp-vpn`. To go back to 1.2.0, first run once without these two options, or
delete the file.

## Changes in SmartLog

`--cplog`, together with `--state FILE`, writes each change to the Check Point logs with
the gateway's `send_cplog` command. Writing logs is the only thing it does to the
gateway: `--state` alone, like the plain status, only reads.

| Change | Severity | Description starts with | Mitigation |
|---|---|---|---|
| to `DOWN`, or a new peer that is `DOWN` | High | `VPN tunnel to 198.51.100.20 (branch01) is DOWN, was UP.` | the `cp-vpn diagnose` command to run |
| to `PARTIAL` or `IKE-ONLY` | Medium | the same, with what the status means | the same |
| to `UP` | Low | `VPN tunnel to 198.51.100.20 (branch01) is UP, was DOWN.` | none needed |
| new peer | as its status | `VPN peer 198.51.100.20 (branch01) is new in the policy.` | as its status |
| removed peer | Medium | `VPN peer 198.51.100.20 (branch01) is no longer in the policy.` | check that it was intended |
| a reminder (`--remind`) | as its status | `VPN tunnel to 198.51.100.20 (branch01) is still DOWN, since ...` | as its status |
| the gateway answers again | Medium | `cp-vpn can read the VPN status again, after no data since ...` | check the connection |

- **Every log** also has the name and address of the gateway, and the time at which
  `cp-vpn` saw the change; the tunnel may have changed at any time since the run before.
  The peer's name and community are there if they are known. The channel is `cp-vpn`.
  With `--why`, the likely cause follows.
- **Several gateways:** with `--all-gateways`, each gateway writes its own logs, and an
  address given with `--cplog=ADDRESS` is used for all of them.
- **Address of the gateway:** its main address in the policy. If that is not known, the
  address you gave; a host name is not shown as an address.
- **A gateway that does not answer** cannot be made to log that. The log comes when it
  answers again, and says since when there was no data. The first run logs nothing.
- **Many changes at once:** at most 20 logs for a run: the changes, the worst first, then the
  reminders. The last one then sums up the rest, and counts the two separately. Long names are
  shortened, so that the addresses and the status stay.

**The management server.** `send_cplog` requires its address. `cp-vpn` takes the primary
management server in the installed policy, else the gateway itself if it is a management
server, else the first log server in `$FWDIR/conf/masters`. If none is found it guesses
nothing and asks for `--cplog=ADDRESS`. The `=` is required: in `--cplog 203.0.113.10`
the address is the gateway to check. This was tested only on gateways that are their own
management server; with a separate one, check that the first log arrives. In our test
`send_cplog` reported success, and the log arrived, even with a wrong address, so
success does not prove that the address is right.

**Logs that cannot be sent** wait in the state file, at most 100 for a gateway, and the
next run with `--cplog` tries again. The change itself is not printed again. The reason
is told once on stderr, and again only if it changes; the exit status is `2` as long as
it lasts. Exception: with `--all-gateways`, a gateway that has no `send_cplog` command gives `2` only
in the run that tells it, so that it does not hide other errors. If older logs had to be dropped, that is told too. If the connection breaks at
the wrong moment, or a run is killed, a log may come twice, but it is not lost. Each
`send_cplog` may take 10 seconds, and all of them about a minute. They are sent after
the state file is unlocked, so other runs need not wait.
Two state files for the same gateway, as with one job on it and one elsewhere, log each
change twice.

## What diagnose reads

Without `--debug` and `--mtu`, `diagnose` is read-only. Besides the status data it reads:

- the traffic counters a first time (`vpn tu tlist`)
- the IKE traces in `$FWDIR/log` (`iked*` and `vpnd`, `.ikev2trace` and
  `.ikev1trace`), the last 2 MB of each
- up to 2000 lines about negotiations, failures first, from `iked*.elg` and
  `vpnd.elg` in the same directory
- the IKE records of the last 70 minutes in the gateway's own Check Point log (`fw log`), at
  most the newest 200 for each peer and 4000 in all, also from files that the log was
  switched from in that time
- the gateway's interface addresses (`ip addr`), for `--mtu`

The traces only cover times when debug was on. The Check Point log has failures without
debug, but tells less: a refused proposal shows what this gateway offered, not what the
peer wants, and not always which part was wrong. For that, use `--debug`.

The Check Point log only helps if the gateway keeps one. A gateway that logs to another
server only has no records of its own, and reading a very large log can take longer than the
15 seconds allowed. The log is left out then, and the output says so. The same goes for
records that were left out or are gone: `probably just idle` is said only if nothing is missing.

If the tunnel list does not come, or not in full, the status is `UNKNOWN` and the exit
status `2`.

`diagnose --all` reads all this once, and shows cause and fix for every configured
peer that is not `UP`. With `--debug` it records once for all of them.

## Tunnel up, but no traffic

If the tunnel is up and nothing failed, the tool compares two samples of the
tunnel's own byte counters (`vpn tu tlist`), 5 seconds apart, or with `--debug`
from before and after the recording. Send traffic during that time.

- Packets go out and none come back: the cause says that traffic may not get
  through, and lists what can be behind it, such as blocked ESP or a peer that is
  gone. The status stays `UP` and the exit status `0`, because this is a sign and
  no proof: the other side may have nothing to send.
- This warning needs at least 250 bytes out, about three pings. With less, the
  tool says too little traffic was seen to tell. The counters get coarse once a
  tunnel has carried megabytes or more, so a busy tunnel needs more traffic.
- Packets come in and none go back: no warning. The byte counts are shown under
  `Evidence`.
- No traffic at all: the tool says so, and that it cannot tell.
- Packet size (MTU) problems are only checked with [`--mtu`](#packet-size-test).

## Packet size test

`diagnose PEER --mtu HOST` makes the gateway ping HOST, an IPv4 address behind the
peer, with the "don't fragment" bit set. It starts with 100 bytes, then tries 1500,
and then searches for the largest size that gets an answer. Sizes are whole IP
packets. It sends at most 27 pings, one at a time, and stops after about a minute. The
pings come from an address of the gateway inside its encryption domain, if it has one.

| Result | Meaning |
|---|---|
| 1500 bytes get through | no packet size problem on this path |
| larger packets are reported as too big | normal for a tunnel: senders are told, and adapt |
| larger packets get no reply and no error | likely the reason why large transfers hang; the fix names an MSS to set |
| cannot tell | HOST does not answer even small pings |

It tests only pings from the gateway to that host and back. Hosts behind the gateway
may use another path, and a firewall can treat large pings differently from other
traffic. If HOST is not in the subnets of the peer, or the gateway has no address in
its own encryption domain, the pings may not go through the tunnel at all. The result
never changes the exit status.

## The message for the other side

`diagnose PEER --message` prints the diagnosis from the point of view of the peer's
administrator: "we" is your gateway, "you" is theirs. It states only what was seen. If
the peer's offer was not recorded, it says so and asks for it; run with `--debug`
while the other side tries to connect to get it. The first line is a subject for the
mail. If the tunnel is up and there is nothing to report, nothing is printed but a note.

## What `--debug` does to the gateway

`--debug` switches on both the IKE trace and the VPN daemon debug, for all peers.
**Both are OFF afterwards, even if someone had them on before.**

1. Switch both off, to start from a known state: `vpn debug ikeoff`, `vpn debug off`.
2. Switch both on: `vpn debug on`, `vpn debug ikeon`.
3. Wait. Send traffic to the peer during this time, so that the gateway tries to
   bring the tunnel up.
4. Switch both off again: `vpn debug ikeoff`, `vpn debug off`.

Of the `.elg` files, only lines written since step 2 are then used. Debug adds to
the log files in `$FWDIR/log`, which are left there and rotate as usual.

The `vpn debug` commands report success even when they did nothing. So the tool
looks in the log of each running daemon for the line that says debug was started or
stopped, and warns if one is missing. A missing line means "unknown": debug may
still be on. Then run both commands of step 4 on the gateway.

On R82.20 the `iked0` daemon does not support the IKE trace. Peers it handles are
diagnosed from its log alone.

If you press Ctrl-C or the connection closes, the gateway does step 4 as soon as it
notices. A separate process on the gateway does it if the main script dies, or 60
seconds after the time limit if it hangs. Neither helps if the gateway restarts or
the commands themselves fail.

Saved captures can contain sensitive network details: addresses, peer names, IKE
identities, encryption domains and traces of all peers. Values that look like keys
or passwords are masked on the gateway, in the log lines and in the traces.
`--save-raw` creates the file readable only by you. Check it before sharing it, or use
`--anonymize`.

## Anonymized captures

`--save-raw FILE --anonymize` writes a capture that `--from-file` reads like any other,
with the same status and diagnosis. The output on screen is not changed. On stderr
the tool says which address and name each peer has in the file; keep that to yourself.
With `--from-file OLD` it anonymizes a capture you already have.

- **Addresses** are replaced everywhere, also in the hexadecimal tables. Addresses in
  the same subnet stay in the same subnet, and subnets keep their size. The mapping is
  random for each file and is not saved.
- **Names** of peers, communities and the gateway become `peer-1`, `community-1` and
  `gateway`.
- **Everything else** is kept only if the tool knows it. IKE identities, certificates,
  vendor IDs, interface addresses and unknown log lines are left out.

What remains, so that the file is still of use: dates and times, the Check Point
version, ciphers and groups, SPIs and IKE cookies, traffic counters, the number of
peers and communities, and the number, size and nesting of the subnets. Somebody who
knows your network, or has another capture from the same time, may recognise it by these.
`0.0.0.0`, `255.255.255.255` and multicast addresses are not replaced. The replacement addresses
look real and may belong to somebody else. Read the file before you publish it.

## Live view

The tab bar marks each gateway: `●` every configured peer up, `◐` some are not,
`✕` it cannot be reached (its last data stays on screen, marked stale), `…` not
refreshed yet. "other end" appears when the selected peer is another gateway on
screen: whether both ends hold the same IKE SA. Events from all gateways are
listed newest first: peers going up or down, new IKE SAs, tunnel counts,
gateways lost and back, and what you did.

| Key | Does |
|---|---|
| ← → | previous / next gateway |
| ↑ ↓, Home, End | select a peer (each tab remembers its own) |
| F5, Space | refresh all gateways now (not while a refresh is still running) |
| + / - | refresh interval up / down by 5 s; never under 10 s |
| r | reset the selected peer: asks `Reset peer-gw-01 (203.0.113.103) on gw-03? IKE and IPsec SAs. y/n`, then runs `vpn tu del <peer-ip>` |
| R | reset only its IPsec SAs: asks, then runs `vpn tu del ipsec <peer-ip>` |
| d | VPN debug on this gateway for 15 s; each further press adds 15 s, so `d` four times is a minute (10 minutes in all) |
| D | switch debug off now |
| Enter | diagnose the selected peer (read-only, as `cp-vpn diagnose`) |
| PgUp / PgDn | scroll the events |
| ? | help |
| q, Ctrl-C | quit; debug is switched off first |

Any key but `y` cancels a reset. A gateway refreshes again right after a reset,
and the event says what changed: the IKE SA or the IPsec SAs gone or replaced, or
"reset had no visible effect". If a
[dead tunnel](#a-tunnel-without-an-inbound-sa) is left, it says that too. A deleted tunnel comes back when traffic needs it.
Only these two `vpn tu` forms are used, with the peer's address taken from the
gateway's own data.

**Debug** is the same as `diagnose --debug`: the IKE trace and the VPN daemon
debug, for all peers of that gateway. The countdown shows in its tab
(`debug ● 0:47`). When it ends, or you press `D`, both are switched off, the tab
shows `debug …` until the gateway's own logs confirm it, and then the selected
peer is diagnosed from what was logged meanwhile. Debug is switched off on the
gateway also if you quit, if the tool is killed, or if the connection drops: the
gateway takes its closed input as the end. A detached process on the gateway does
it if the gateway-side script itself dies, and 60 seconds after the end if it
hangs. If debug cannot be confirmed off, an event and a message after quitting
say so, with the commands to run by hand (`vpn debug ikeoff; vpn debug off`).

**Which gateways.** The HOSTs or section names given (`-u`, `-p`, `-i`, `-o` apply to all), or
else the gateways file. Each gateway is logged in to before the screen starts,
in the normal terminal, so password prompts work (`connecting to gw-03
(203.0.113.131)...`); after that it never prompts, and a gateway that cannot be
reached keeps its tab and is tried again at every refresh. Run on a Check Point
gateway, that gateway is the first tab, read locally without SSH; a listed host
that is that gateway (by host name or address) is shown only there.

**The gateways file** is `~/.config/cp-vpn/gateways.ini` (`$XDG_CONFIG_HOME`
is honoured; `--gateways FILE` picks another). `--save` adds the HOSTs given,
named after each gateway's host name (or the address if it could not be reached),
and keeps everything already in the file, comments included; a host already
there is not added again. Edit it as you like:

```ini
# cp-vpn gateways: one section per gateway, used by "cp-vpn tui"
# and "cp-vpn --all-gateways".
# Give the section name in place of a host to use one: cp-vpn NAME
# Edit freely. Keys: host (required), user, port, identity (SSH key file).
# The section name is the tab label; the order here is the order of the tabs.
# Passwords are never stored here.

[gw-01]
host = 203.0.113.103
user = admin

[gw-03]
host = 203.0.113.131
user = admin
port = 2222
identity = ~/.ssh/cp_key
```

A section without `user` uses `-u` or `CP_VPN_USER`. `-o` options are not saved.
A file that cannot be read stops the tool, naming the line or section. The status
command and `diagnose` read this file only to [look up a name](#choosing-the-gateway).

The screen needs at least 80x20 characters. If the locale is not UTF-8
(`LANG=C`, as on Gaia over SSH by default) it draws with ASCII (`+-|`, `*`, `~`,
`o`, `x`); `--ascii` forces that.

## Differences when run on the gateway

- No gateway and no user: with none given, the tool checks that it runs on a
  Check Point gateway (a firewall module, `cpprod_util FwIsFirewallModule`) and
  collects there. If a gateway is given, with an argument, `--host` or
  `CP_VPN_HOST`, it uses SSH as usual, even on a gateway.
- `-u`, `-p`, `-i` and `-o` are ignored, with a note.
- The status header says `(local)` after the gateway name, and `--json` has
  `"source": "local"` (`"ssh"` over SSH).
- It needs expert (root) rights; a clish shell cannot run it.
- `--debug` keeps its promise: debug is off afterwards, also after Ctrl-C, a
  closed terminal or a killed tool. So does `tui`'s debug.
- `tui` shows this gateway as its first tab, and the other gateways (given, or
  from its gateways file) over SSH from here.
- The peer name cache is kept in `~/.cache/cp-vpn` of the user on the gateway.

It is meant for R81.20 and later (R81.20's `python3` is 3.7, R82 and R82.20 have
3.11). On the gateway itself it was tested on R82.20. Management-only servers,
VSX virtual systems and versions before R81.20 are not supported; a cluster
member shows only itself.

## Upgrade

`cp-vpn upgrade` replaces the file it runs from. `cp-vpn upgrade --check` only looks.
These are the only commands that contact the internet.

| Exit status | `upgrade` | `upgrade --check` |
|---|---|---|
| `0` | upgraded, or already up to date | up to date |
| `1` | - | there is a newer version |
| `2` | error, or nothing is published; the installed version stays | the same |

**What is contacted:** the releases of `github.com/undergroundlabsdev/cp-vpn-tool`, over HTTPS.
GitHub redirects the downloads to `release-assets.githubusercontent.com`, so a gateway
needs access to both. Redirects are followed only to `github.com` and to the hosts that
GitHub lists for release files: that one, `objects.githubusercontent.com`,
`objects-origin.githubusercontent.com` and `github-releases.githubusercontent.com`.
The request says `User-Agent: cp-vpn/1.3.0` and nothing else about you, but like every web
server, GitHub sees your IP address. A proxy in `https_proxy` is used.

**What is checked,** before anything is replaced:

- The certificate of each server, always.
- `latest.json`, which names the newest version. Only a higher version is installed.
- The size and SHA-256 of the download, that it is a `cp-vpn` file, that this Python is
  new enough, and that the new file runs here and reports the expected version.

**What that does not protect against:** the SHA-256 is in the same release as the file. It
finds a damaged download, but whoever takes over the GitHub account can publish a bad file
with a matching SHA-256. There is no signature. If that is not enough for a firewall,
build the file from source you have read, and copy it.

**How the file is replaced:** in one step, so there is always a whole file under its name,
even if the upgrade is killed. Mode and owner stay. If you run it through a symbolic link,
the file behind the link is replaced and the link stays. The previous version is kept as
`NAME.old`; to go back, `mv NAME.old NAME`. A killed upgrade may leave a file
`.cp-vpn-upgrade-*`, which you can delete. Restart a `cp-vpn tui` that was running.

**On a gateway:** the `python3` of R81.20, R82 and R82.20 comes without a list of trusted
CAs, so `cp-vpn` uses Check Point's own, `/opt/CPshrd-*/conf/ca-bundle.crt`.

Without internet access, upgrade on a workstation and copy the file. Copy it under
another name and then rename it, so that a broken connection cannot leave half a file:

```
scp "$HOME/bin/cp-vpn" admin@203.0.113.10:/var/tmp/cp-vpn.new
ssh admin@203.0.113.10 'mv /var/tmp/cp-vpn.new /var/tmp/cp-vpn.pyz'
```

**Making a release:** `python3 make_release.py vVERSION DIR` writes `cp-vpn.pyz`,
`SHA256SUMS` and `latest.json`, and checks them with the code of the upgrade command. The
tag must be the version in the source. The same source gives the same `cp-vpn.pyz`, byte
for byte, on any computer. Create a **draft** release with that tag, attach the three
files, and only then publish it, as the latest release and not as a pre-release. `latest.json`
becomes visible at that moment, so everything it names must be there. It looks like this:

```
{
  "format": 1,
  "version": "1.3.0",
  "sha256": "64 lower-case hex digits",
  "size": 340000,
  "min_python": "3.7"
}
```

A `cp-vpn` that knows only format 1 tells its user to install by hand if it finds a
higher one. Unknown fields are ignored.

## Limits

- Site-to-site only; remote-access users are just counted (from `cpstat`).
- IPv4 encryption domains only (that is all `vpn_routing` holds).
- Peer gateways, not individual tunnels, are matched against the policy:
  a peer with one tunnel up and a second subnet pair never negotiated shows
  as `UP`, with a [note](#subnet-pairs).
- The diagnosis rules were checked against real failures, all of them on R82.20: wrong
  key, IKE and ESP proposal, Diffie-Hellman group, PFS group, IKE version, subnet
  mismatch, unanswered negotiation (peer down, UDP 500 or 4500 blocked), ESP
  blocked and a peer that died.
- Tested on real gateways, by version:

  | | R81.20 | R82 | R82.20 |
  |---|---|---|---|
  | status, `--all-gateways`, `--state`, live view | yes | yes | yes |
  | failures with `--debug` | no | no | all of the above |
  | failures without debug, from the Check Point log | Diffie-Hellman mismatch, wrong key | Diffie-Hellman mismatch, wrong key | read from the records of earlier faults |
  | `--cplog` | no `send_cplog` there | no `send_cplog` there | yes |
  | tunnel without an inbound SA | cannot be told | yes | cannot be told |

  Other causes may be worded differently on R81.20 and R82. Not tested on any version: a gateway
  that logs to another server only, a log that really takes too long to read, and clusters.
- After a reset, a dead tunnel can stay listed as connected. Only
  [R82 shows it](#a-tunnel-without-an-inbound-sa); on R81.20 and R82.20 the status is just `UP`.
- Without debug, a Diffie-Hellman mismatch can show as `proposal rejected`: some gateways
  refuse the whole proposal and do not say which part was wrong.
- Never seen in a real capture, so the wording the tool looks for is a guess:
  certificate failures (untrusted CA, expired certificate, wrong ID), a failed
  rekey of the IKE SA itself, the `INVALID_MAJOR_VERSION` notify, an unanswered
  keepalive (DPD) sent by this gateway, and IKEv1 negotiations. The rules for the
  rekey and `INVALID_MAJOR_VERSION` cases are marked `not seen yet` in
  `cp_vpn/diagnose.py`.
- A wrong peer ID with a pre-shared key does not fail on R82.20: the gateway
  accepts it, so the tool reports the tunnel as up.
- A traffic drop by a firewall rule on the gateway has not been tested; it may
  look like blocked ESP.
- MTU problems are only detected with `--mtu`, by ping.
- A subnet mismatch that was fixed can still be reported for up to an hour if
  only the peer ever tried to connect, because nothing newer replaces it.
- Peers handled by `iked0` were not tested live: on R82.20 it writes no IKE trace,
  so they are diagnosed from its log alone.
