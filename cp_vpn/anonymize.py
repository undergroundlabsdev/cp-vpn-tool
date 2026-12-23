# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""--anonymize: a capture without the addresses and names in it.

Every section is written again from what the parsers understand; anything else is
left out. So text of a kind not known here, such as an IKE ID, cannot slip through.

Addresses are replaced by a keyed, prefix-preserving mapping: two addresses share as
many leading bits after it as before. So subnets stay subnets, and an address stays
inside its subnet. The key is random and is not kept."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import secrets

from . import parse
from .collect import MARKER, split_sections
from .diagnose import (_DONE_RE, _LOG_PEER_RE, _LOG_RE, _NAME_RE, _NEW_WORK, _REPORT_RE, _VERSION_RE, _XMIT_RE,
                       report_lines)
from .trace import Exchange, Message, Node, Payload, parse_trace

_IP = r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w]|\.\d)"
_IP_RE = re.compile(_IP)
_RANGE_RE = re.compile(rf"({_IP})\s*-\s*({_IP})")
_CIDR_RE = re.compile(rf"({_IP})/(\d+)")
GONE = "[removed]"


def _bits(n: int) -> str:
    return f"{n:032b}"


class _Addresses:
    def __init__(self) -> None:
        self.key = secrets.token_bytes(32)
        self.fixed: set[str] = set()  # prefixes after which the bit is kept
        self.keep(0, 2 ** 32 - 1)                    # "any" stays "any"
        self.keep(0x7F000000, 0x7FFFFFFF, whole=True)  # and no address turns into loopback
        self.keep(0xE0000000, 0xEFFFFFFF, whole=True)  # nor into multicast

    def keep(self, first: int, last: int, whole: bool = False) -> None:
        """Make the range a range again after the mapping, with the same shape: the
        bits of both ends stay from where the two begin to differ."""
        a, b = _bits(first), _bits(last)
        same = next((i for i in range(32) if a[i] != b[i]), 32)
        for i in range(0 if whole else same, 32):
            self.fixed.add(a[:i])
            self.fixed.add(b[:i])

    def number(self, n: int) -> int:
        out, bits = 0, _bits(n)
        for i, bit in enumerate(bits):
            prefix = bits[:i]
            flip = 0 if prefix in self.fixed else \
                hashlib.blake2b(prefix.encode(), key=self.key, digest_size=1).digest()[0] & 1
            out = out << 1 | int(bit) ^ flip
        return out

    def ip(self, text: str) -> str:
        try:
            n = int(ipaddress.IPv4Address(text))
        except ValueError:
            return GONE
        if n >> 28 == 0xE or n == 2 ** 32 - 1:  # multicast says nothing about anybody
            return text
        return str(ipaddress.IPv4Address(self.number(n)))

    def hex(self, text: str) -> str:
        return f"{self.number(int(text, 16)):08x}"

    def learn(self, text: str) -> None:
        """Take note of every subnet and range in a text."""
        for m in _RANGE_RE.finditer(text):
            self._learn(*m.groups())
        for ip, size in _CIDR_RE.findall(text):
            try:
                net = ipaddress.IPv4Network(f"{ip}/{size}", strict=False)
            except ValueError:
                continue
            self.keep(int(net[0]), int(net[-1]))

    def _learn(self, first: str, last: str) -> None:
        try:
            self.keep(int(ipaddress.IPv4Address(first)), int(ipaddress.IPv4Address(last)))
        except ValueError:
            pass


class _Names:
    def __init__(self, what: str):
        self.what, self.known = what, {}  # type: ignore[var-annotated]

    def __call__(self, name: str) -> str:
        name = name.strip().lower()
        if not name:
            return ""
        return self.known.setdefault(name, f"{self.what}-{len(self.known) + 1}")


# Words that Check Point prints, as opposed to what an administrator typed.
_WORDS = re.compile(r"[][A-Za-z0-9 _.,:;()/+'-]{0,80}\Z")
_CIPHER = re.compile(r"(?:(?:AES|3DES|DES|CAST|NULL|CAMELLIA|CHACHA20|PRF|HMAC|SHA|MD5|GMAC|XCBC|CMAC|GCM|CCM|CBC|CTR"
                     r"|ML|KEM|MLKEM|FRODO|BIKE|HQC|Group|ESN|No|bit|random|ECP|MODP|EC2N|group|POLY1305|None|ESP|AH|"
                     r"Tunnel|Transport|PFS|IPComp|grp|TS_IPV4_ADDR_RANGE|TS_IPV6_ADDR_RANGE|"
                     r"brainpool|Brainpool|curve|Curve|x|r1|with|prime|order|subgroup|Unknown|NONE|"
                     r"P|Q|SHA1|SHA2|SHA256|SHA384|SHA512|TRUNC|KDF|v|ICV|IV|tag|octet|byte|key|length|KE)?"
                     r"[\d\s().,:/_-]*)*\Z")


def _cipher(text: str) -> str:
    return text if len(text) <= 120 and _CIPHER.match(text) else GONE


# Notify and status names, by the words they are made of.
_NAME_WORDS = set("""
no proposal chosen invalid key exchange payload authentication failed traffic selectors selector unacceptable
unsupported ike version ikev1 ikev2 major syntax unknown type nat detection source destination ip redirect
supported intermediate childless initial contact multiple authentications rfc message id sync is eap only
quick crash detection token esp tfc flow confidentiality padding not non first fragments also rekey sa
additional single pair required internal address failure failed cp temporary child found cookie mobike use
transport mode ipcomp set window size fragmentation signature hash algorithms ppk identity ticket request opaque
lifetime notification payloads spi connected dpd are you there ack responder unity notify information protocol
error final success semi doomed timeout reached timed out waiting for arriving received sent create message exchange
status state shared secret pre-shared preshared rsa ecdsa dsa digital signatures certificate certificates certs cert auth
method with on the p-256 p-384 p-521 curve sha-256 sha-384 sha-512 encryption attributes unequal length
peer authenticated phase completed successfully creation in negotiation deleting delete from to
exchange: failed: responder initiator inbound outbound informational authentication follow up
create child [ipsec] i r main aggressive transaction config info new group none mismatch rejected refused expired revoked trusted
extended 5685 7296 6311 4739 5723 5996 1 2
""".split())


def _known_words(text: str) -> str:
    words = re.findall(r"[^\s_().,'\"]+", text.lower())
    return text if _WORDS.match(text) and all(w in _NAME_WORDS for w in words) else GONE


def anonymize(raw: str) -> str:
    return _Writer(raw).text()


class _Writer:
    def __init__(self, raw: str):
        self.sec = split_sections(raw)
        self.a = _Addresses()
        self.peer, self.community = _Names("peer"), _Names("community")
        self.raw = raw
        for r in parse.parse_routing(self.sec.get("routing", "")):
            self.a.learn(f"{r.first} - {r.last}")
        for line in raw.splitlines():
            if "/" in line or "-" in line:
                self.a.learn(line)

    def text(self) -> str:
        out = []
        for name, body in self.sec.items():
            write = getattr(self, "_" + name, None)
            if write:
                lines = write(body)
                out.append(f"{MARKER} {name}\n" + "".join(f"{x}\n" for x in lines))
        end = f"{MARKER} end\n" if f"{MARKER} end" in self.raw else ""
        return "".join(out) + end

    def _ips(self, text: str) -> str:
        return _IP_RE.sub(lambda m: self.a.ip(m.group()), text)

    # ------------------------------------------------ status sections

    def _hostname(self, body: str) -> list[str]:
        return ["gateway"]

    def _clock(self, body: str) -> list[str]:
        return [x for x in body.splitlines() if re.match(r"\d+ \d{4} [+-]\d{4}\Z", x)]

    _clock_before = _clock

    def _version(self, body: str) -> list[str]:
        return [x for x in body.splitlines() if re.match(r"(Check Point|This is Check Point)[\w .()/'-]*\Z", x)
                and re.search(r"\bR\d\d", x)][:1]

    @staticmethod
    def _timed_out(line: str) -> bool:
        return bool(re.match(r"cpvpn: timed out: (vpn tu tlist|vpn tu list ike|cpstat vpn -f all"
                             r"|fw tab -t (vpn_routing|inbound_SPI) -u)\Z", line))

    # What may stand in a cell of tlist, besides the peer and the selectors.
    _CELL = re.compile(r"(?:MSPI: .*[\d:(), ipd]+|Tunnel created: *(?:\w{3} +\d+ [\d:]+)?"
                       r"|Tunnel expiration: *(?:\w{3} +\d+ [\d:]+)?|(?:IPsec|NAT-T)(?:, IKEv[12])?"
                       r"|(?:In|Out) Stat: [\d.\sKMGTPBbps,]+|(?:Out SPI: [0-9a-f.]+)?(?:, )?(?:In SPI: [0-9a-f.]+)?"
                       r"|No (?:out|in)bound SPI|Connected|Disconnected|Negotiating|i: *\d+ +ref: *[\d /-]*)\Z")

    def _tlist(self, body: str) -> list[str]:
        out = []
        for line in body.splitlines():
            s = line.strip()
            if re.match(r"\+[-+]+\+\Z", s) or not s or self._timed_out(s) or re.match(
                    r"\(\d+\) (Site-to-Site tunnels are up|Number of Active Clients):\Z"
                    r"|(IPsec|NAT-T|Visitor Mode|SSL|L2TP|strongSwan|Android|iOS) +\d+\Z", s):
                out.append(line)
            elif s.startswith("|"):
                cells = [self._cell(c) for c in s.strip("|").split("|")]
                out.append("|" + "|".join(cells) + "|")
        return out

    _tlist_before = _tlist

    def _cell(self, cell: str) -> str:
        c = cell.strip()
        m = re.match(r"Peer:\s*(\S+)(?:\s+-\s+(.*))?", c)
        if m:
            name = self.peer(m.group(2) or "")
            new = f"Peer: {self._address(m.group(1))}" + (f" - {name}" if name else "")
        elif c.startswith("Methods:"):
            new = "Methods: " + _cipher(c.split(":", 1)[1].strip())
        elif c.startswith(parse.LOCAL_TS + parse.REMOTE_TS):
            label, rest = c.split(":", 1)
            new = f"{label}: {self._selectors(rest)}"
        elif re.match(r"[\d./\s-]+\Z", c) and "." in c:  # more selectors
            new = self._selectors(c)
        else:
            new = c if self._CELL.match(c) else ""
        return f" {new}".ljust(len(cell))

    def _address(self, text: str) -> str:
        return self.a.ip(text) if _IP_RE.match(text) else GONE

    def _selectors(self, text: str) -> str:
        """Addresses, subnets and ranges; what is not one is cut to '..'."""
        words = text.replace("-", " - ").split()
        return " ".join(self._ips(w) if re.match(_IP + r"(/\d+)?\Z", w) else w if w == "-" else ".."
                        for w in words).replace(" - ", "-")

    def _ike(self, body: str) -> list[str]:
        out = []
        for line in body.splitlines():
            m = parse._IKE_PEER_RE.match(line)
            if m:
                out.append(f"Peer {self._address(m.group(1))} , {self.peer(m.group(2))} SAs:")
            elif re.match(r"\s*IKE(v[12])? SA <[0-9a-f]+,[0-9a-f]+>\s*\Z", line) or self._timed_out(line):
                out.append(line)
        return out

    def _cpstat(self, body: str) -> list[str]:
        return [x for x in body.splitlines()
                if re.match(r"[A-Za-z][\w .'()+/-]*(?::[\w .'-]*)?:\s*(?:[\d-]+|IPSec VPN|None|On|Off)?\s*\Z", x) or self._timed_out(x)]

    def _routing(self, body: str) -> list[str]:
        out = []
        for line in body.splitlines():
            m = re.match(r"<([0-9a-f]{8}), ([0-9a-f]{8}); ([0-9a-f]{8}), [0-9a-f]+, [0-9a-f]+, ([0-9a-f]{8}),", line)
            if m:
                a, b, gw = (self.a.hex(x) for x in m.groups()[:3])
                out.append(f"<{a}, {b}; {gw}, 00000000, 00000000, {m.group(4)}, 00000001, {a}, {b}>")
            elif self._timed_out(line):
                out.append(line)
        return out

    def _communities(self, body: str) -> list[str]:
        out = []
        for number, name in parse.parse_communities(body).items():
            out += [f"\t: ({self.community(name)}", f"\t:id ({number})", "\t)"]
        return out

    def _inbound_spi(self, body: str) -> list[str]:
        out = []
        for m in re.finditer(r"(?m)^<([0-9a-f]{8}); *([0-9a-f]+), *([0-9a-f]+), *([0-9a-f]{8}), *([0-9a-f]{8});", body):
            spi, x, y, here, there = m.groups()
            out.append(f"<{spi}; {x}, {y}, {self.a.hex(here)}, {self.a.hex(there)}; 0/0>")
        return out + [x for x in body.splitlines() if self._timed_out(x)]

    _inbound_spi_before = _inbound_spi

    def _gateways(self, body: str) -> list[str]:
        return [f"{self.a.ip(ip)} {self.peer(name)}" for ip, name in parse.parse_gateways(body).items()
                if ":" not in ip]

    def _addresses(self, body: str) -> list[str]:
        return []

    def _debug(self, body: str) -> list[str]:
        return [x for x in body.splitlines()
                if re.match(r"(on|off|ikeon|ikeoff) (vpnd|iked\d*): (not )?confirmed( \(refused\))?\Z"
                            r"|waiting: \d+\Z|watchdog: failed\Z|ended: (off|time)\Z", x)]

    def _mtu(self, body: str) -> list[str]:
        return [self._ips(x) for x in body.splitlines()
                if re.match(rf"(host|source): ({_IP})?\Z|size \d+: (ok|too big|no reply)\Z|stopped: time\Z"
                            r"|error: ping not found\Z", x)]

    # ------------------------------------------------ IKE traces

    def _ikev2trace(self, body: str) -> list[str]:
        return [x for e in parse_trace(body) for x in self._exchange(e)]

    _ikev1trace = _ikev2trace

    def _exchange(self, e: Exchange) -> list[str]:
        serial = e.attrs.get("serial", "")
        name = self.peer(e.peer_name)
        out = [f'<Exchange serial="{serial if serial.isdigit() else ""}" Peer="{name}" '
               f'Dir="{_known_words(e.direction)}" Type="{_known_words(e.type)}">',
               f" <peerIP>{self._address(e.peer_ip) if e.peer_ip else ''}</peerIP>"]
        for m in e.messages:
            out += self._message(m)
        return out + [f" <final_state>{_known_words(e.final_state)}</final_state>",
                      f" <peerdesc>{name}</peerdesc>",
                      f" <final_status>{_known_words(e.final_status)}</final_status>", "</Exchange>"]

    def _message(self, m: Message) -> list[str]:
        yes = {True: "Yes", False: "No"}
        out = [f' <Message Valid="{yes[m.valid]}" Initiator="{yes[m.initiator]}" Response="{yes[m.response]}">']
        if m.time:
            out.append(f"  <arrivalTime>{m.time:%Y-%m-%dT%H:%M:%S}</arrivalTime>")
        out += [f"  <Type>{_known_words(m.type)}</Type>", "  <Payloads>"]
        for p in m.payloads:
            out += self._payload(p)
        return out + ["  </Payloads>", " </Message>"]

    def _payload(self, p: Payload) -> list[str]:
        kind = p.type if re.match(r"[A-Za-z]{1,30}\Z", p.type) else ""
        out = [f'   <Payload Type="{kind}">']
        if kind.lower().startswith("notif"):
            out += [f"    <Type>{_known_words(n.text)}</Type>" for n in p.find("Type")]
        elif kind == "Auth":
            out += [f"    <Method>{_known_words(n.text)}</Method>" for n in p.find("Method")]
        elif kind == "SecurityAssociation":
            for prop in p.find("prop"):
                out += ["    <prop>"] + [f"     <{c.name}>{_cipher(c.text)}</{c.name}>" for c in prop.children
                                         if re.match(r"(encr|prf|integ|esn|Key-Exchange( Additional \d)?)\Z", c.name)]
                out.append("    </prop>")
        elif kind in ("TSi", "TSr"):
            for ts in p.find("TrafficSelector"):
                out += ["    <TrafficSelector>"] + self._range(ts) + ["    </TrafficSelector>"]
        return out + ["   </Payload>"]  # of an ID, a certificate or a vendor ID, only that it was there

    def _range(self, ts: Node) -> list[str]:
        return [f"     <range>{self._ips(n.text)}</range>" for n in ts.find("range")
                if re.match(rf"{_IP}(\s*-\s*{_IP})?\Z", n.text)]

    # ------------------------------------------------ daemon log

    def _ikedlog(self, body: str) -> list[str]:
        out, in_message = [], False
        for line in body.split("\n"):
            m = _LOG_RE.match(line)
            if m:
                thread, day, month, clock, text = m.groups()
                in_message = "::setLog: Setting log message" in text
                # A line that says nothing we know still shows that time went by.
                out.append(f"[{thread}]@gateway[{day} {month} {clock}] {self._logged(line, text)}")
            elif in_message:
                out.append(self._said(line.strip()))
        return out

    def _fwlog(self, body: str) -> list[str]:
        out = []
        for line in body.split("\n"):
            m = _REPORT_RE.match(line)
            if not m:
                out += [line] if re.match(r"(records: \d+|timed out|failed|switched|dropped: \?)\Z", line) else []
                lost = re.match(r"dropped: ([0-9.]+)\Z", line)
                out += [f"dropped: {self._address(lost.group(1))}"] if lost else []
                continue
            day, clock, action, src, dst, rest = m.groups()
            peer = re.search(r"peer gateway: ([0-9.]+)", rest)
            version = re.search(r"encryption failure:: (Ike version: ikev[12] not supported for peer): ", rest)
            told = re.search(r"IKE:: (Initial|Auth|Child SA|Informational) exchange: (.*?)(?:; CookieI: .*)?$", rest)
            when = " ".join(filter(None, (day, clock, action)))
            text = f"{when} src: {self._address(src)}; dst: {self._address(dst)};"
            ip = self._address(peer.group(1)) if peer else ""
            if version:
                text += f" encryption failure:: {version.group(1)}: {ip}.;"
            text += f" peer gateway: {ip}; scheme:: IKE"
            if told:
                said = "(+)".join(self._said(x) for x in report_lines(told.group(2)))
                text += f"; IKE:: {told.group(1)} exchange: {said}"
            out.append(text)
        return out

    def _logged(self, line: str, text: str) -> str:
        name, peer, done = _NAME_RE.search(text), _LOG_PEER_RE.search(text), _DONE_RE.search(text)
        version, sent = _VERSION_RE.search(text), _XMIT_RE.search(line)
        if name:
            return (f"GetEntryIsakmpObjectsHashEx: received ipaddr {self._address(name.group(1))}  as key, "
                    f"found fwobj: {self.peer(name.group(2))}")
        if peer:
            return f"ikev2Mediator::getIKEPeerObj: entering: ipaddr {self._address(peer.group(1))}"
        if version:
            ip, packet, ours = version.groups()
            return (f"Received a packet of an unsupported ike version for peer {self._address(ip)} (packet version: "
                    f"{_known_words(packet)}, configured version: {_known_words(ours)})")
        if sent:
            _d, _m, _t, size, proto, ip, n, of = sent.groups()
            proto = proto if proto in ("UDP", "NAT-T", "TCP") else GONE
            return (f"rexmission_opaque::Xmit: Sent {size} bytes using {proto} (IPv4) to {self._address(ip)} ({n}/{of})")
        if done:
            kind, role, letter, number, status, state = done.groups()
            title = _known_words(kind) + (f" for {role}" if role else f" ({letter})" if letter else "")
            result = ("completed successfully" if status is None else
                      f"has failed. status={_known_words(status)}, state={_known_words(state.strip())}")
            return f"ikeExchangeFlowHandler::exchangeCompleted: Exchange '{title}' (id: {number}) {result}"
        if "::processNotification: " in text:
            return "Exchange::processNotification: " + _known_words(text.split("::processNotification: ", 1)[1].strip())
        if "::setLog: Setting log message" in text:
            return "Exchange::setLog: Setting log message:"
        at = re.search(r">>> EXCHANGE: (\d+\Z|'([^']*)' \((\d+)\))", text)
        if at:
            return f">>> EXCHANGE: {at.group(1)}" if not at.group(3) else \
                f">>> EXCHANGE: '{_known_words(at.group(2))}' ({at.group(3)})"
        return next((w for w in _NEW_WORK if w in text), GONE)

    def _said(self, x: str) -> str:
        """A line of a message for the user's log."""
        m = re.match(r"((?:Received|Sending) notification (?:from|to) peer: )(.+?)(\.*)\Z", x)
        if m:
            return m.group(1) + _known_words(m.group(2)) + m.group(3)
        m = re.match(r"(ENC|INTEG|KE|ESN|COMP|PRF)(: )(.+?)(\.?)\Z", x)
        if m:
            return m.group(1) + m.group(2) + _cipher(m.group(3)) + m.group(4)
        m = re.match(r"(AUTH|MyAuthMethod)(: )(.+?)(\.*)\Z", x)
        if m:
            return m.group(1) + m.group(2) + _known_words(m.group(3)) + m.group(4)
        if re.match(rf"(?:(?:MyTS|Peer TS)[ir]:|<{_IP}( - {_IP})?>|\s|\.)+\Z", x):
            return self._ips(x)
        if re.match(r"My [A-Za-z ]*Proposal[A-Za-z ]*: \(Phase \d\)\Z|Proposal Methods:\Z|[-.\s]*\Z", x):
            return x
        m = re.match(r"(Received delete (?:IKE|IPsec) SA request for: )", x)
        if m:
            return m.group(1) + GONE + ".."
        return _known_words(x)
