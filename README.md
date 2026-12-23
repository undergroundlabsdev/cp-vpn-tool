# cp-vpn

See which site-to-site VPN tunnels on a Check Point gateway are up, and find out
**why** one is down.

- `cp-vpn` lists every VPN peer and its status.
- `cp-vpn diagnose 198.51.100.20` explains why the tunnel to that peer fails, and
  how to fix it.
- `cp-vpn --state FILE`, run by cron, tells you when a tunnel goes down or comes back.
- `cp-vpn tui` is a live, full-screen view of several gateways.

It is a single file that runs on your workstation, over SSH, or on the gateway
itself.

## Install

You need `python3` 3.7 or later, and nothing else. From this repository, build the
file and copy it to `$HOME/bin`:

```
python3 make_pyz.py                       # writes dist/cp-vpn.pyz
mkdir -p "$HOME/bin"
cp dist/cp-vpn.pyz "$HOME/bin/cp-vpn"
```

With `$HOME/bin` in your `PATH`, you can run `cp-vpn` from any directory. Check it:

```
cp-vpn --version
```

If the shell says `command not found`, `$HOME/bin` is not in your `PATH` yet. Debian
and Ubuntu add it at login if the directory exists, so logging out and in may be
enough. Otherwise add it yourself (for zsh, use `~/.zshrc`):

```
echo 'export PATH="$HOME/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

If it says `Permission denied`, run `chmod +x "$HOME/bin/cp-vpn"`.

## Upgrade

```
cp-vpn upgrade --check    # is there a newer version?
cp-vpn upgrade            # install it
```

This downloads the newest release from GitHub, checks it, and replaces the file you run.
The old one stays next to it, as `cp-vpn.old`. No other command contacts the internet,
and nothing is checked in the background.

- Version 1.1.1 and older have no `upgrade`. Install 1.2.0 by hand, as above.
- If you may not write to the file's directory, nothing is changed, and it says which
  command to run.
- On a gateway it needs HTTPS access to GitHub. Without that, upgrade on your workstation
  and copy the file with `scp`.

[What is checked, what that does not protect against, and upgrading a gateway without
internet access](docs/reference.md#upgrade).

## Quick start

The examples use these addresses. Replace them with your own:

| Address | What it is |
|---|---|
| `203.0.113.10` | **your** Check Point gateway, which `cp-vpn` logs in to |
| `198.51.100.20` | the **remote** VPN gateway (the peer), at the other end of the tunnel |

**1. Set up SSH access.** The account on your gateway must have **bash (expert)** as
its login shell, not clish. A key saves typing the password every time:

```
ssh-copy-id admin@203.0.113.10
```

**2. Tell `cp-vpn` which gateway to use.** Add this line to `~/.bashrc` to keep it:

```
export CP_VPN_HOST=203.0.113.10 CP_VPN_USER=admin
```

**3. See your tunnels:**

```
$ cp-vpn --brief
Gateway gw-hq (R82)   2026-11-07 01:40:31 UTC-05:00
Peers up: 1/1   Local encryption domain: 203.0.113.10/32, 192.168.10.0/24

STATUS  NAME      PEER           COMMUNITY   IKE    TUNNELS  SA EXPIRES
------  --------  -------------  ----------  -----  -------  ----------
UP      branch01  198.51.100.20  Branch-VPN  IKEv2  1        34m
```

**4. If one is down, ask why,** with the address from the `PEER` column:

```
cp-vpn diagnose 198.51.100.20
```

The rest of this page assumes step 2. Without it, name the gateway in each command.
Note that `diagnose` takes it with `--host`:

```
cp-vpn 203.0.113.10 -u admin
cp-vpn diagnose 198.51.100.20 --host 203.0.113.10 -u admin
```

## Tunnel status

| Status | Meaning |
|---|---|
| `UP` | every IPsec tunnel to the peer is connected |
| `PARTIAL` | some tunnels are up, some are not |
| `IKE-ONLY` | phase 1 (IKE) is up, but there is no IPsec tunnel (phase 2) |
| `DOWN` | nothing is up |

`DOWN` is not always a fault. Unless permanent tunnels are enabled, Check Point
brings a tunnel up only when traffic needs it, so send some traffic and look again.

```
cp-vpn                         # all peers, with the details of each tunnel
cp-vpn --brief                 # the table only
cp-vpn --watch 5               # refresh every 5 seconds, until Ctrl-C
cp-vpn --json                  # for scripts
cp-vpn --peer 198.51.100.20    # this peer only; may be repeated
cp-vpn --ignore branch07       # all peers but this one; may be repeated
```

`--peer` and `--ignore` take a name or an IP address. The exit status then counts
only the peers shown.

A peer can be `UP` while one of its subnets has no tunnel. The details then say so,
for example `1 of 2 subnet pairs up`. That is no fault if nothing has used the other
pair yet. [When this is shown](docs/reference.md#subnet-pairs).

### All your gateways in one table

List your gateways once, in the [gateways file](docs/reference.md#live-view). This
command makes it. It opens the live view; press `q` to leave:

```
cp-vpn tui 203.0.113.10 203.0.113.20 -u admin --save
```

From then on:

```
$ cp-vpn --all-gateways
Gateways: 2   Peers up: 2/3   2026-11-07 01:40:31

GATEWAY  STATUS  NAME      PEER           COMMUNITY   IKE    TUNNELS  SA EXPIRES
-------  ------  --------  -------------  ----------  -----  -------  ----------
gw-hq    UP      branch01  198.51.100.20  Branch-VPN  IKEv2  1        34m
gw-east  DOWN    branch02  198.51.100.30  Branch-VPN  -      0        -
gw-east  UP      branch01  198.51.100.20  Branch-VPN  IKEv2  1        51m
```

- It needs SSH keys, because it cannot ask for passwords.
- A gateway that does not answer is listed under the table, and the others are still shown.
- `--json`, `--watch`, `--peer` and `--ignore` work too.
  [More about it](docs/reference.md#all-gateways).

## Find out why a tunnel is down

Give `diagnose` the IP address of the remote VPN gateway:

```
$ cp-vpn diagnose 198.51.100.20
branch01 (198.51.100.20)  DOWN   failed at: IKE_SA_INIT
Cause:    IKE (phase 1) Diffie-Hellman group mismatch
Evidence: "Invalid Key Exchange payload" from this gateway, 07:06:53
          we offered AES-256, HMAC-SHA2-256, Group 19 (phase 1)
          the peer offered AES-256, HMAC-SHA2-256, Group 14 (phase 1)
          differs: Diffie-Hellman group (Group 19 here, Group 14 on the peer)
Fix:      set the same phase 1 Diffie-Hellman group on both sides; wait about a minute ...
```

"We" and "here" are your gateway. If the evidence fits more than one cause, they
are all listed under `Possible`.

The peer's name works too, but the IP address is safer: a gateway does not report
the name of a peer that is down, so `cp-vpn` only knows names it has seen before.

```
cp-vpn diagnose 198.51.100.20                     # by IP address
cp-vpn diagnose branch01                          # by name
cp-vpn diagnose 198.51.100.20 --debug             # record a new attempt, 30 seconds
cp-vpn diagnose 198.51.100.20 --debug 90          # the same, 90 seconds (at most 300)
cp-vpn diagnose 198.51.100.20 --json              # for scripts
cp-vpn diagnose --all                             # every peer that is not up, in short
```

### Tell the other side what to change

```
cp-vpn diagnose 198.51.100.20 --message
```

This prints a message for the administrator of the remote gateway: what your gateway
offers, what theirs offers, and what to change on their side. It contains addresses
and settings of the tunnel, but no keys. Read it before you send it.

### If the cause is unclear, use `--debug`

Plain `diagnose` only reads what the gateway has already logged. That often shows what
failed, but not what the other side wanted. `--debug` records a new connection attempt:

1. Run `cp-vpn diagnose 198.51.100.20 --debug 90`.
2. When it says debug is on, send traffic through the tunnel, for example ping a
   host behind the remote gateway.
3. Wait for the diagnosis.

Use 90 seconds if the tunnel has just failed, because the gateway waits about a
minute before it tries again. The result is best if both sides have tried to
connect, as the tool can then compare their settings.

> **Note:** `--debug` switches on VPN debugging for *all* peers of the gateway, and
> switches it off at the end, **even if someone had it on before**. If the tool warns
> that it could not confirm this, run `vpn debug ikeoff; vpn debug off` on the
> gateway. See [what `--debug` does](docs/reference.md#what---debug-does-to-the-gateway).

### If the tunnel is up, but traffic does not get through

Send traffic, such as a continuous ping to a host behind the remote gateway, and run
`cp-vpn diagnose 198.51.100.20` meanwhile. It measures the tunnel for 5 seconds and
tells you if packets go out but none come back.
[More about this check](docs/reference.md#tunnel-up-but-no-traffic).

If small pings work but large transfers hang, test the packet size. Give the IP
address of a host behind the remote gateway that answers ping:

```
cp-vpn diagnose 198.51.100.20 --mtu 172.16.20.5
```

Your gateway then sends up to about 25 pings to that host, for at most about a minute.
[What the result proves](docs/reference.md#packet-size-test).

## Get a message when a tunnel changes (cron)

With `--state FILE`, `cp-vpn` remembers the status of the peers. The first run says
what it saved. Later runs print only what has changed, and nothing if nothing has:

```
$ cp-vpn --state "$HOME/.cp-vpn-state.json"
gw-hq (203.0.113.10), 2026-11-07 01:45:02
  branch01 (198.51.100.20): UP -> DOWN
```

Cron sends you what a job prints, so this is all an alert needs. Run `crontab -e`
and add, with your own mail address and gateway:

```
MAILTO=you@example.com
*/5 * * * * $HOME/bin/cp-vpn 203.0.113.10 -u admin -i $HOME/.ssh/cp_key --state $HOME/.cp-vpn-state.json
```

- Cron cannot type a password. Use an SSH key **without a passphrase**, and run the
  same command once by hand first, so that SSH knows the gateway's host key.
- Cron does not read `~/.bashrc`, so give the full path, the gateway and the user.
- The computer needs a working mail system. To run a program of your own instead,
  add `--json` and pipe the output to it.
- A gateway that does not answer is reported once, and again when it is back.
- A tunnel that nothing uses goes `DOWN` by itself. Leave such peers out with
  `--ignore`, or enable permanent tunnels for them.

[What counts as a change](docs/reference.md#changes-since-the-last-run).

### Better alerts

| Add | To |
|---|---|
| `--confirm 2` | report a change only when 2 checks in a row have seen it, so that a short outage sends no mail |
| `--remind 4h` | be told again every 4 hours while a peer stays not up; also `30m` or `1d` |
| `--why` | get the likely cause with the alert |
| `--all-gateways` | check every gateway in the [gateways file](docs/reference.md#live-view) with one job, instead of naming one |

All of them together:

```
*/5 * * * * $HOME/bin/cp-vpn --all-gateways -i $HOME/.ssh/cp_key --state $HOME/.cp-vpn-state.json --confirm 2 --remind 4h --why
```

The alert then looks like this:

```
gw-hq (203.0.113.10), 2026-11-07 01:45:02
  branch01 (198.51.100.20): UP -> DOWN
    Likely cause: IKE (phase 1) Diffie-Hellman group mismatch (offered here: AES-256, HMAC-SHA2-256, Group 19)
```

If nothing has failed, it says that the tunnel is probably just idle. If it cannot be sure, it
says what is missing. `--why` only reads
what the gateway has logged. If the gateway keeps no log of its own, because it logs to
another server only, the cause is often not found. [The details](docs/reference.md#better-alerts).

### Show the changes in SmartLog

Add `--cplog`, and each change is also written to the Check Point logs:

```
cp-vpn 203.0.113.10 -u admin --state $HOME/.cp-vpn-state.json --cplog
```

Search for `"Seen at"`, with the quotes, in SmartLog to find them. The description looks like
this, with the community if it is known:

```
VPN tunnel to 198.51.100.20 (branch01) is DOWN, was UP. Community: Branch-VPN. Gateway: gw-hq (203.0.113.10). Seen at 2026-11-07 01:45:02 -0500.
```

- The gateway needs the command `send_cplog`. We found it on R82.20 with build
  991592035 of the alerts package, but not on our R82 and R81.20 gateways. Without it,
  `cp-vpn` says so once and exits with `2` on every run; with `--all-gateways`, only on the first.
- The first run logs nothing: it only saves the status.
- If `cp-vpn` cannot tell the address of your management server, it asks for it:
  `--cplog=192.0.2.50`, with the `=`.

[More about these logs](docs/reference.md#changes-in-smartlog).

## Watch several gateways live

```
cp-vpn tui 203.0.113.10 203.0.113.20 -u admin --save    # --save remembers them
cp-vpn tui                                              # from then on
```

```
┌ cp-vpn 1.3.0 ───────────────────────────────────────────────────────────── refresh 10s  23:07:09 ┐
│  gw-01 ◐ 2/3   [gw-03 ● 2/2 debug ● 0:51]   gw-east ◐ 2/4                                        │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│ gw-03 (ssh) R81.20 203.0.113.131  Peers 2/2  Domain 192.168.9.0/24  at 23:07:02                  │
│   STATUS   NAME                         PEER            COMMUNITY                IKE   TUN SA EXP│
│▶● UP       peer-gw-01                   203.0.113.103   Main-Mesh                IKEv2   1    59m│
│ ● UP       peer-gw-east                 203.0.113.144   Main-Mesh-03-East        IKEv1   1    59m│
├ peer-gw-01 (203.0.113.103) ──────────────────────────────────────────────────────────────────────┤
│  ● UP  203.0.113.103   other end (gw-01): ● same SA                                              │
│  remote domain: 192.168.8.0/24                                                                   │
│  IKEv2 SA <c2d7f8d1e08c7d8f,f4068a0c3847225e>                                                    │
│  tunnel 203.0.113.131 ↔ 203.0.113.103                                                            │
│    ESP Tunnel PFS AES-256 SHA256.., IPsec, Connected, up 0m, SPI out a189098f                    │
├ Events / diagnosis ──────────────────────────────────────────────────────────────────────────────┤
│ 23:07:02 gw-03   peer-gw-01 is UP                                                                │
│ 23:07:02 gw-01   peer-gw-03: new IKE SA (renegotiated)                                           │
│ 23:07:00 gw-03   debug is ON for 1:00: send traffic now                                          │
└ ←→ tab ↑↓ peer F5 refresh r reset IKE+IPsec R IPsec d debug D off Enter diagnose ? help q quit ──┘
```

The keys you need most (`?` shows them all):

| Key | Does |
|---|---|
| ← → | choose a gateway |
| ↑ ↓ | choose a peer |
| Enter | diagnose the selected peer |
| r | reset the peer's IKE and IPsec SAs (asks first); the tunnel comes back when traffic needs it |
| d | switch debug on for 15 seconds; press again to add 15 more |
| q | quit |

The terminal must be at least 80x20 characters. The
[reference](docs/reference.md#live-view) has the other keys, the symbols and the
gateways file.

## Run it on the gateway itself

This is handy when you are already logged in there, or no workstation can reach it.
Copy the file over:

```
scp dist/cp-vpn.pyz admin@203.0.113.10:/var/tmp/
```

Then, on the gateway, in expert mode. No gateway address or user is needed:

```
cd /var/tmp
./cp-vpn.pyz
./cp-vpn.pyz diagnose 198.51.100.20
./cp-vpn.pyz diagnose 198.51.100.20 --debug
```

[What differs from a run over SSH](docs/reference.md#differences-when-run-on-the-gateway).

## More options

**Names for your gateways.** `cp-vpn tui ... --save` writes them to
`~/.config/cp-vpn/gateways.ini`. A section name from that file works wherever a
gateway is given, with the user, port and key of that section:

```
cp-vpn gw-01
cp-vpn diagnose 198.51.100.20 --host gw-01
```

**Connection.** These work with every command: `-u USER`, `-p PORT` (SSH port),
`-i KEYFILE`, and `-o OPTION` for any other `ssh -o` option.

```
cp-vpn 203.0.113.10 -u admin -p 2222 -i ~/.ssh/cp_key
```

**Save the raw gateway output** and look at it later, without a connection:

```
cp-vpn diagnose 198.51.100.20 --save-raw cap.txt
cp-vpn diagnose 198.51.100.20 --from-file cap.txt
```

This works for the status command too. A capture contains addresses, peer names and
other network details. To share one, add `--anonymize`:

```
cp-vpn diagnose 198.51.100.20 --save-raw cap.txt --anonymize
```

It replaces the addresses and names in the file and leaves out what it cannot replace.
The diagnosis of the file stays the same. Some details remain, so look at
[what is left in it](docs/reference.md#anonymized-captures) first.

**Exit status,** for scripts and monitoring:

| Code | `cp-vpn` | `cp-vpn diagnose PEER` | `cp-vpn diagnose --all` |
|---|---|---|---|
| `0` | every configured peer is up | the peer is up | every configured peer is up |
| `1` | at least one is not | it has a problem, or the cause is unclear | at least one is not up |
| `2` | error, incomplete data (with `--all-gateways`: from any gateway), unknown `--peer`, or `--cplog` failed | error, or unknown peer | error |

All options: `cp-vpn --help`, `cp-vpn diagnose --help`, `cp-vpn tui --help`.

## Supported versions

- Tested on Gaia R81.20, R82 and R82.20, and meant for R81.20 and later. The diagnosis
  rules were checked against real failures, most of them on R82.20 only:
  [what was tested where](docs/reference.md#limits).
- Site-to-site VPNs with IPv4 only; remote-access users are just counted.
- Not supported: management-only servers and VSX virtual systems.

See the [full list of limits](docs/reference.md#limits).

## Development

`python3 -m cp_vpn ...` runs the tool from the source, without building the file.
To run the tests:

```
python3 -m unittest discover -s tests -t .
```

`tests/fixtures/` holds real captures from lab gateways, with names and addresses
changed; the tunnels in `tests/fixtures/diag/` were broken on purpose. Cases the lab did not produce use made-up
samples, marked as such in the tests.

## License

Copyright (C) 2026 alienbaby. `cp-vpn` is free software under the GNU General Public
License, version 3 only (`GPL-3.0-only`). It comes without any warranty. The full
text is in [LICENSE](LICENSE), and inside `cp-vpn.pyz`.
