"""conntrack_lifecycle — fuzz the v0.4 connection state machine.

Every other strategy sends one packet through one program. Conntrack is
the only construct in FWL whose answer depends on what came *before*,
and nothing generated multi-packet cases: the state machine was covered
by hand-written corpus cases and by nothing that varies.

What varies here is the part the emitted BPF and the interpreter model
independently, and can therefore drift on:

  direction   forward hit vs. reverse hit — the emitter probes the
              forward 5-tuple then the reversed one, two separate map
              lookups the interpreter reproduces in its own table
  creation    which packets insert an entry (an explicit `allow` of a
              NEW packet does; an implicit fall-through does not)
  invalid     a TCP miss without SYN is INVALID, a UDP miss is NEW —
              a distinction with no equivalent anywhere else in the
              language
  tuple space ports and addresses across the 5-tuple, including the
              symmetric case where forward and reverse coincide

Each candidate is a `sequence` .pkt: the packets run through one loaded
program, so map state carries between steps exactly as it would on the
wire. A generator that emitted independent packets could not test any
of the above.
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

_CLIENTS = ["1.1.1.1", "10.0.0.7", "192.168.4.20", "172.16.9.1",
            "10.44.0.3", "192.168.100.200"]
_SERVERS = ["2.2.2.2", "8.8.8.8", "93.184.216.34", "1.0.0.1",
            "203.0.113.77", "198.51.100.4"]
_EPHEMERAL = [1024, 40001, 51000, 65535, 1, 33333]
_SERVICES = [80, 53, 443, 8080, 22, 5353]


def _sequence(name, fw, steps, tags) -> Candidate:
  """Build a multi-packet .pkt from (label, builder, action) steps."""
  body = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
    "sequence:\n",
  ]
  for label, builder, action in steps:
    # Quoted: an unquoted YAML scalar ends at the first ": ", so a
    # descriptive label silently produced a file that would not load.
    body.append(f'  - name: "{label}"\n')
    body.append(f"    builder: {builder}\n")
    body.append(f"    expected: {{ bpf_action: {action} }}\n")
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(body),
    # A sequence has one verdict per step, not one for the case; the
    # runner's single expected_action does not apply. None keeps it
    # out of comparisons that would otherwise invent an expectation.
    expected_action=None,
    rationale=name, tags=tags,
  )


_ESTABLISHED_FW = """\
@xdp(eth0)
allow if conntrack(pkt).state == established
allow if pkt.proto == {proto} and {opener} pkt.dst_port == {service}
default drop
"""

_INVALID_FW = """\
@xdp(eth0)
drop if conntrack(pkt).state == invalid
allow if conntrack(pkt).state == established
allow if pkt.proto == tcp and pkt.tcp.syn and pkt.dst_port == {service}
default drop
"""


def _tcp_handshake() -> Iterator[Candidate]:
  """SYN out, reply back, data forward — every packet after the first
  must read ESTABLISHED, one via the reverse tuple and one via the
  forward tuple."""
  for i, client in enumerate(_CLIENTS):
    for j, server in enumerate(_SERVERS):
      sport = _EPHEMERAL[(i + j) % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2 * j) % len(_SERVICES)]
      fw = _ESTABLISHED_FW.format(
        proto="tcp", opener="pkt.tcp.syn and", service=service
      )
      base = (f'src_ip="{client}", dst_ip="{server}", '
              f'src_port={sport}, dst_port={service}')
      reply = (f'src_ip="{server}", dst_ip="{client}", '
               f'src_port={service}, dst_port={sport}')
      yield _sequence(
        f"ct tcp handshake {client} {sport} to {server} {service}",
        fw,
        [
          ("syn out (new, allowed, creates entry)",
           f"tcp({base}, syn=true)", "allow"),
          ("reply (established via the reverse tuple)",
           f"tcp({reply}, ack=true)", "allow"),
          ("data out (established via the forward tuple)",
           f"tcp({base}, ack=true, psh=true)", "allow"),
        ],
        ["conntrack", "established", "tcp"],
      )


def _udp_query_reply() -> Iterator[Candidate]:
  """A UDP miss is NEW, not INVALID — the reply then matches the entry
  the query created. The asymmetry with TCP is the interesting part."""
  for i, client in enumerate(_CLIENTS):
    for j, server in enumerate(_SERVERS):
      sport = _EPHEMERAL[(i + 3 * j) % len(_EPHEMERAL)]
      service = _SERVICES[(i + j) % len(_SERVICES)]
      fw = _ESTABLISHED_FW.format(
        proto="udp", opener="", service=service
      )
      base = (f'src_ip="{client}", dst_ip="{server}", '
              f'src_port={sport}, dst_port={service}')
      reply = (f'src_ip="{server}", dst_ip="{client}", '
               f'src_port={service}, dst_port={sport}')
      yield _sequence(
        f"ct udp query reply {client} {sport} to {server} {service}",
        fw,
        [
          ("query out (new, allowed, creates entry)",
           f"udp({base})", "allow"),
          ("reply (established via the reverse tuple)",
           f"udp({reply})", "allow"),
        ],
        ["conntrack", "established", "udp"],
      )


def _bare_ack_is_invalid() -> Iterator[Candidate]:
  """A SYN-less TCP packet with no entry is INVALID; the same tuple
  after a real handshake is ESTABLISHED. One sequence asserts both, so
  a model that collapses the two states fails on the second step."""
  for i, client in enumerate(_CLIENTS):
    for j, server in enumerate(_SERVERS):
      sport = _EPHEMERAL[(2 * i + j) % len(_EPHEMERAL)]
      service = _SERVICES[(i + j) % len(_SERVICES)]
      fw = _INVALID_FW.format(service=service)
      base = (f'src_ip="{client}", dst_ip="{server}", '
              f'src_port={sport}, dst_port={service}')
      yield _sequence(
        f"ct bare ack invalid then established {client} {sport} "
        f"{server} {service}",
        fw,
        [
          ("bare ack, no entry (invalid -> drop)",
           f"tcp({base}, ack=true)", "drop"),
          ("syn (new, allowed, creates entry)",
           f"tcp({base}, syn=true)", "allow"),
          ("same bare ack again (now established)",
           f"tcp({base}, ack=true)", "allow"),
        ],
        ["conntrack", "invalid", "tcp"],
      )


def _dropped_packet_creates_nothing() -> Iterator[Candidate]:
  """A packet the program DROPS must not create an entry.

  If it did, a rejected connection attempt would whitelist itself: the
  follow-up would read ESTABLISHED and be allowed by the first rule.
  This is the one lifecycle property with a security consequence, and
  it is a single `if` in each of two independent implementations.
  """
  for i, client in enumerate(_CLIENTS):
    for j, server in enumerate(_SERVERS):
      sport = _EPHEMERAL[(i + 4 * j) % len(_EPHEMERAL)]
      allowed = _SERVICES[(i + j) % len(_SERVICES)]
      blocked = _SERVICES[(i + j + 1) % len(_SERVICES)]
      if allowed == blocked:
        continue
      fw = _ESTABLISHED_FW.format(
        proto="tcp", opener="pkt.tcp.syn and", service=allowed
      )
      base = (f'src_ip="{client}", dst_ip="{server}", '
              f'src_port={sport}, dst_port={blocked}')
      reply = (f'src_ip="{server}", dst_ip="{client}", '
               f'src_port={blocked}, dst_port={sport}')
      yield _sequence(
        f"ct dropped syn creates no entry {client} {sport} {server} "
        f"{blocked}",
        fw,
        [
          ("syn to a blocked port (dropped)",
           f"tcp({base}, syn=true)", "drop"),
          ("its reply must NOT be established",
           f"tcp({reply}, ack=true)", "drop"),
        ],
        ["conntrack", "creation", "security"],
      )


def _symmetric_tuple() -> Iterator[Candidate]:
  """Forward and reverse 5-tuples that coincide.

  When src == dst and sport == dport the two map probes the emitter
  issues are the same lookup. A model that distinguishes them by
  construction rather than by value diverges here.
  """
  for i, host in enumerate(_CLIENTS):
    for service in _SERVICES:
      fw = _ESTABLISHED_FW.format(
        proto="tcp", opener="pkt.tcp.syn and", service=service
      )
      base = (f'src_ip="{host}", dst_ip="{host}", '
              f'src_port={service}, dst_port={service}')
      yield _sequence(
        f"ct symmetric tuple {host} {service}",
        fw,
        [
          ("syn to self (new, allowed, creates entry)",
           f"tcp({base}, syn=true)", "allow"),
          ("ack to self (forward and reverse are one key)",
           f"tcp({base}, ack=true)", "allow"),
        ],
        ["conntrack", "edge", "tcp"],
      )


_EXPLICIT_DROP_FW = """\
@xdp(eth0)
allow if conntrack(pkt).state == established
drop if pkt.proto == tcp and pkt.dst_port == {blocked}
allow if pkt.proto == tcp and pkt.tcp.syn
default drop
"""


def _explicit_drop_creates_nothing() -> Iterator[Candidate]:
  """A packet dropped by an explicit `drop if` rule creates no entry.

  Distinct from `_dropped_packet_creates_nothing`, which drops via
  `default drop`. The emitter gates conntrack creation in two separate
  places — once per rule and once on the default action — so a defect
  in the rule-level gate is invisible to any case whose drop comes
  from the default. That is not hypothetical: a planted defect that
  created an entry on every rule action survived 25 lifecycle cases
  for exactly this reason, because all of them dropped via `default`.

  If the rejected SYN wrongly opens a flow, its reply matches the
  entry on the reverse tuple, reads ESTABLISHED, and is allowed by the
  first rule — a connection the policy refused has whitelisted itself.
  """
  for i, client in enumerate(_CLIENTS):
    for j, server in enumerate(_SERVERS):
      sport = _EPHEMERAL[(3 * i + j) % len(_EPHEMERAL)]
      blocked = _SERVICES[(i + j) % len(_SERVICES)]
      fw = _EXPLICIT_DROP_FW.format(blocked=blocked)
      out = (f'src_ip="{client}", dst_ip="{server}", '
             f'src_port={sport}, dst_port={blocked}')
      back = (f'src_ip="{server}", dst_ip="{client}", '
              f'src_port={blocked}, dst_port={sport}')
      yield _sequence(
        f"ct explicit drop creates nothing {client} {sport} {server} "
        f"{blocked}",
        fw,
        [
          ("syn to a blocked port — dropped by an explicit rule",
           f"tcp({out}, syn=true)", "drop"),
          ("its reply must NOT read established",
           f"tcp({back}, ack=true)", "drop"),
        ],
        ["conntrack", "creation", "security", "explicit-drop"],
      )


# A flow admitted by `default allow` — no rule matches it at all — and
# a later packet of the SAME 5-tuple whose only distinguishing feature
# is a TCP flag, which is not part of the conntrack key. That is what
# makes the second packet observe the entry created by the first
# without changing the tuple that looks it up.
_DEFAULT_ALLOW_FW = """\
@xdp(eth0)
allow if conntrack(pkt).state == established
drop if pkt.proto == tcp and pkt.tcp.rst
default allow
"""


def _default_allow_creates_entry() -> Iterator[Candidate]:
  """`default allow` opens a conntrack entry, and a later packet sees it.

  The THIRD gate on `_emit_ct_create`'s output, and the one no case
  reached: 142 corpus cases exercise conntrack and every one of them is
  admitted by an explicit `allow` rule, so a defect confined to the
  default-action gate survived all of them (`hone selftest` mutation
  `conntrack_default_allow_creates_nothing`).

  The shape is forced by the conntrack key. Packet 2 has to look up the
  same 5-tuple packet 1 created, so it cannot differ in address or
  port; and packet 1 has to reach the default, so no rule may match it.
  The only field left is a TCP flag — RST here — which the key ignores
  and a rule can test. Under the defect packet 2 finds no entry, reads
  INVALID (a TCP miss without SYN), falls to the `rst` rule and is
  dropped.
  """
  for i, client in enumerate(_CLIENTS):
    for j, server in enumerate(_SERVERS):
      sport = _EPHEMERAL[(2 * i + j) % len(_EPHEMERAL)]
      dport = _SERVICES[(i + 2 * j) % len(_SERVICES)]
      out = (f'src_ip="{client}", dst_ip="{server}", '
             f'src_port={sport}, dst_port={dport}')
      yield _sequence(
        f"ct default allow creates entry {client} {sport} {server} "
        f"{dport}",
        _DEFAULT_ALLOW_FW,
        [
          ("syn matches no rule and is admitted by `default allow`",
           f"tcp({out}, syn=true)", "allow"),
          ("rst on the same 5-tuple: established, so the first rule "
           "allows it before the rst rule can drop it",
           f"tcp({out}, rst=true)", "allow"),
        ],
        ["conntrack", "creation", "default-action"],
      )


FAMILIES = (
  _tcp_handshake, _udp_query_reply, _bare_ack_is_invalid,
  _dropped_packet_creates_nothing, _symmetric_tuple,
  _explicit_drop_creates_nothing, _default_allow_creates_entry,
)


def generate(target=None) -> Iterable[Candidate]:
  """Yield candidates round-robin across every lifecycle family."""
  streams = [family() for family in FAMILIES]
  while streams:
    for stream in list(streams):
      try:
        yield next(stream)
      except StopIteration:
        streams.remove(stream)
