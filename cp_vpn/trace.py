# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 alienbaby
"""Decoder for Check Point IKE traces ($FWDIR/log/*.ikev2trace, *.ikev1trace).

The files look like XML but are not: there is no root element, tag names may
contain spaces (<Key-Exchange Additional 1>), and values come unescaped from
network peers. So this is a small line-aware scanner rather than an XML parser.
It never raises on bad text, and it leaves entities and DTDs as plain text."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Node:
    """One element below a payload, message or exchange, exactly as printed."""
    name: str
    text: str = ""
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[Node] = field(default_factory=list)

    def find(self, name: str) -> list[Node]:
        """Direct children called `name`."""
        return [c for c in self.children if c.name == name]

    def get(self, name: str, default: str = "") -> str:
        """Text of the first direct child called `name`."""
        return next((c.text for c in self.children if c.name == name), default)


@dataclass
class Payload(Node):
    type: str = ""  # e.g. SecurityAssociation, Notify, IDi, TSr


@dataclass
class Message:
    initiator: bool = False
    response: bool = False
    valid: bool = False
    type: str = ""
    msg_id: str = ""
    time: datetime | None = None
    init_spi: str = ""
    resp_spi: str = ""
    version: str = ""
    payloads: list[Payload] = field(default_factory=list)
    attrs: dict[str, str] = field(default_factory=dict)
    fields: list[Node] = field(default_factory=list)  # everything but payloads
    text: str = ""  # loose text between the elements


@dataclass
class Exchange:
    peer_ip: str = ""
    peer_name: str = ""
    direction: str = ""
    type: str = ""
    time: datetime | None = None  # first message; gateway local time, no zone
    messages: list[Message] = field(default_factory=list)
    final_state: str = ""
    final_status: str = ""
    attrs: dict[str, str] = field(default_factory=dict)
    fields: list[Node] = field(default_factory=list)  # everything but messages
    text: str = ""  # loose text between the elements

    @property
    def notifies(self) -> list[str]:
        """Notify type names in message order."""
        names = (p.get("Type") for m in self.messages for p in m.payloads
                 if p.type.lower().startswith("notif"))
        return [n for n in names if n]


# ---------------------------------------------------------------- scanner

_TAG_RE = re.compile(r"<([^<>]*)>")
_ATTR_RE = re.compile(r'(?<![\w:.-])([\w:.-]+)="([^"]*)"')
_CONTAINERS = {"Exchange", "Message", "Payloads", "Payload"}
_MAX_DEPTH = 32  # real traces nest 6 deep


def _open_tag(body: str) -> Node:
    """'prop ID="1"' -> Node. Without attributes the whole body is the name."""
    attrs = list(_ATTR_RE.finditer(body))
    name = body[:attrs[0].start()] if attrs else body
    return Node(name.strip(), attrs={m.group(1): m.group(2) for m in attrs})


def _leaf(s: str, depth: int = 0) -> Node | None:
    """A whole '<tag>value</tag>'. The value runs to the last closing tag, so
    markup a peer puts inside a value cannot change the structure around it."""
    m = _TAG_RE.match(s)
    if not m:
        return None
    node = _open_tag(m.group(1))
    end = f"</{node.name}>"
    if (not node.name or node.name in _CONTAINERS or not s.endswith(end)
            or len(s) < m.end() + len(end)):
        return None
    node.text = s[m.end():-len(end)]
    if depth < 4:  # <CA><hash>..</hash></CA> is printed on one line
        child = _leaf(node.text, depth + 1)
        if child:
            node.children.append(child)
    return node


def _add_text(node: Node, text: str) -> None:
    text = text.strip(" \t")
    if text:
        node.text += ("\n" if node.text else "") + text


def _exchange_nodes(text: str) -> Iterator[Node]:
    """Yield each complete <Exchange>; cut-off ones are dropped."""
    stack: list[Node] = []  # empty while outside an exchange
    # not splitlines(): it also splits on control characters inside values
    for line in text.split("\n"):
        s = line.strip(" \t\r")
        leaf = _leaf(s) if stack else None
        if leaf:
            stack[-1].children.append(leaf)
            continue
        pos = 0
        for m in _TAG_RE.finditer(s):
            if stack:
                _add_text(stack[-1], s[pos:m.start()])
            pos = m.end()
            body = m.group(1)
            if body.startswith("/"):
                name = body[1:].strip()
                at = next((i for i in range(len(stack) - 1, -1, -1)
                           if stack[i].name == name), None)
                if at is None:
                    continue
                if at == 0:
                    yield stack[0]
                del stack[at:]
                continue
            node = _open_tag(body)
            if node.name == "Exchange":
                stack = [node]  # an unfinished one before it was cut off
            elif stack and len(stack) < _MAX_DEPTH:
                stack[-1].children.append(node)
                stack.append(node)
        if stack:
            _add_text(stack[-1], s[pos:])


# ---------------------------------------------------------------- decoding

def _time(text: str) -> datetime | None:
    try:
        return datetime.strptime(text.strip(), "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None


def _message(node: Node) -> Message:
    payloads: list[Node] = []
    fields: list[Node] = []
    for c in node.children:
        if c.name == "Payload":
            payloads.append(c)
        elif c.name == "Payloads":
            payloads += c.find("Payload")
            rest = [n for n in c.children if n.name != "Payload"]
            if rest or c.text:
                fields.append(Node(c.name, c.text, c.attrs, rest))
        else:
            fields.append(c)
    return Message(
        initiator=node.attrs.get("Initiator") == "Yes",
        response=node.attrs.get("Response") == "Yes",
        valid=node.attrs.get("Valid") == "Yes",
        type=node.get("Type"),
        msg_id=node.get("MsgID"),
        time=_time(node.get("arrivalTime")),
        init_spi=node.get("initSPI"),
        resp_spi=node.get("respSPI"),
        version=node.get("Version"),
        payloads=[Payload(p.name, p.text, p.attrs, p.children, p.attrs.get("Type", ""))
                  for p in payloads],
        attrs=node.attrs,
        fields=fields,
        text=node.text,
    )


def parse_trace(text: str) -> list[Exchange]:
    """Decode every complete exchange, in file order. An exchange cut off at
    either end of the text is left out, since its outcome is unknown."""
    out: list[Exchange] = []
    for node in _exchange_nodes(text):
        messages = [_message(m) for m in node.find("Message")]
        out.append(Exchange(
            peer_ip=node.get("peerIP"),
            peer_name=node.attrs.get("Peer") or node.get("peerdesc"),
            direction=node.attrs.get("Dir", ""),
            type=node.attrs.get("Type", ""),
            time=next((m.time for m in messages if m.time), None),
            messages=messages,
            final_state=node.get("final_state"),
            final_status=node.get("final_status"),
            attrs=node.attrs,
            fields=[c for c in node.children if c.name != "Message"],
            text=node.text,
        ))
    return out
