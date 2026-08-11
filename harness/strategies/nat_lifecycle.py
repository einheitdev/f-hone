"""nat_lifecycle — fuzz the NAT mapping INSTALL path, not just lookup.

Every NAT case in both corpora pre-seeds `state.nat.mappings` and then
checks that a reply is de-NATed correctly. That tests the lookup half
of NAT thoroughly and the install half not at all: deleting the
`bpf_map_update_elem(&fwl_nat, ...)` call from `fwl_snat_egress` — so
SNAT rewrites the packet but records nothing — was undetected by all
903 corpus cases, including the 96 that exercise NAT
(finding/2026-08-11-snat-reply-mapping-install-untested).

The mapping is only observable across two packets in one loaded
program: an outbound packet that translates and installs, then the
reply whose translation depends on that mapping existing. Nothing
generated that shape, so this does.

Each case is a `sequence:` with NO `state.nat` block — the mapping the
second packet needs can only come from the first packet having created
it. Both steps assert `output_packet`, which is the only way to see a
NAT rewrite in a sequence: rule evaluation reads pre-rewrite values, so
the XDP action is identical whether or not the translation happened.

The four families cover both install directions and both the
program-literal and map-supplied address sources:

  snat_reply        egress SNAT to a literal, TCP
  snat_reply_udp    the same for UDP, which has its own checksum path
  masquerade_reply  egress translation with the address from map state
  dnat_reply        ingress DNAT, address AND port, reply rewrites the
                    source back to the public endpoint
"""
from __future__ import annotations
from typing import Iterable, Iterator

from .common import Candidate, slug

_INSIDE = ["10.0.0.5", "10.1.2.3", "10.255.0.1", "10.44.7.9",
           "10.0.0.255", "10.13.13.13"]
_NAT_IP = ["198.51.100.9", "203.0.113.1", "198.51.100.255",
           "203.0.113.250", "200.100.50.25", "11.22.33.44"]
_REMOTE = ["93.184.216.34", "8.8.8.8", "1.1.1.1", "140.82.112.3",
           "151.101.0.1", "208.67.222.222"]
_EPHEMERAL = [40001, 51000, 1024, 65535, 33333, 12345]
_SERVICES = [443, 80, 53, 8080, 22, 5353]


def _sequence(name, fw, steps, tags, state="") -> Candidate:
  """Build a multi-packet .pkt from (label, builder, expected) steps."""
  body = [
    f'name: "{name}"\n',
    "source_fw: |\n",
    *(f"  {ln}\n" for ln in fw.splitlines()),
    state,
    "sequence:\n",
  ]
  for label, builder, output in steps:
    body.append(f"  - name: {label}\n")
    body.append(f"    builder: {builder}\n")
    body.append("    expected:\n      bpf_action: allow\n")
    body.append("      output_packet:\n")
    for key, value in output.items():
      body.append(f"        {key}: {value}\n")
  return Candidate(
    name=slug(name), fw_source=fw, pkt_yaml="".join(body),
    # Per-step expectations; there is no single case-level action.
    expected_action=None,
    rationale=name, tags=tags,
  )


def _egress_reply(proto: str) -> Iterator[Candidate]:
  """Outbound SNAT to a literal address, then its reply.

  The SNAT rule is scoped to RFC1918 sources on purpose: an unscoped
  `if pkt.proto == tcp` also matches the reply and translates it a
  second time, which is correct behaviour for that program but tests
  nothing about the mapping.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[i % len(_REMOTE)]
      sport = _EPHEMERAL[i % len(_EPHEMERAL)]
      service = _SERVICES[(i + 2) % len(_SERVICES)]
      i += 1
      fw = (
        f"@xdp(wan)\nsnat to {nip} if pkt.proto == {proto} "
        f"and pkt.src_ip in [10.0.0.0/8]\nallow\n"
      )
      syn = ", syn=true" if proto == "tcp" else ""
      ack = ", ack=true" if proto == "tcp" else ""
      out = (f'{proto}(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={service}{syn})')
      back = (f'{proto}(src_ip="{remote}", dst_ip="{nip}", '
              f'src_port={service}, dst_port={sport}{ack})')
      yield _sequence(
        f"nat install {proto} {inside} via {nip} to {remote} {service}",
        fw,
        [
          ("outbound — translate and install the reply mapping", out,
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("reply — de-NAT via the mapping step 1 installed", back,
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": sport}),
        ],
        ["nat", "lifecycle", "install", proto],
      )


def _masquerade_reply() -> Iterator[Candidate]:
  """Same install path, address supplied by map state not the program.

  `masquerade` reads the translated address from `fwl_nat_cfg` rather
  than from the rule, so it reaches the install through a different
  path than a literal `snat to`.
  """
  i = 0
  for inside in _INSIDE:
    for nip in _NAT_IP:
      remote = _REMOTE[(i + 1) % len(_REMOTE)]
      sport = _EPHEMERAL[(i + 3) % len(_EPHEMERAL)]
      service = _SERVICES[i % len(_SERVICES)]
      i += 1
      fw = (
        "@xdp(wan)\nmasquerade if pkt.proto == tcp "
        "and pkt.src_ip in [10.0.0.0/8]\nallow\n"
      )
      out = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
             f'src_port={sport}, dst_port={service}, syn=true)')
      back = (f'tcp(src_ip="{remote}", dst_ip="{nip}", '
              f'src_port={service}, dst_port={sport}, ack=true)')
      yield _sequence(
        f"nat install masq {inside} via {nip} to {remote} {service}",
        fw,
        [
          ("outbound — masquerade and install the reply mapping", out,
           {"src_ip": f'"{nip}"', "dst_ip": f'"{remote}"',
            "src_port": sport}),
          ("reply — de-NAT via the mapping step 1 installed", back,
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": sport}),
        ],
        ["nat", "lifecycle", "install", "masquerade"],
        state=f'state:\n  nat:\n    masq_ip: "{nip}"\n',
      )


def _ingress_reply() -> Iterator[Candidate]:
  """Inbound DNAT, then the internal host's reply.

  The reverse direction: DNAT rewrites destination address AND port on
  the way in, so its reply mapping has to rewrite the SOURCE back to
  the public endpoint the client believes it is talking to — a
  different key layout and a different rewrite kind from the egress
  case.
  """
  i = 0
  for inside in _INSIDE:
    for public in _NAT_IP:
      remote = _REMOTE[(i + 2) % len(_REMOTE)]
      sport = _EPHEMERAL[(i + 4) % len(_EPHEMERAL)]
      backend = _SERVICES[(i + 1) % len(_SERVICES)]
      i += 1
      if backend == 80:
        continue  # the rule matches dst_port 80; keep them distinct
      fw = (
        f"@xdp(wan)\ndnat to {inside}:{backend} if pkt.proto == tcp "
        "and pkt.dst_port == 80\nallow\n"
      )
      inbound = (f'tcp(src_ip="{remote}", dst_ip="{public}", '
                 f'src_port={sport}, dst_port=80, syn=true)')
      back = (f'tcp(src_ip="{inside}", dst_ip="{remote}", '
              f'src_port={backend}, dst_port={sport}, ack=true)')
      yield _sequence(
        f"nat install dnat {public} 80 to {inside} {backend} sp{sport}",
        fw,
        [
          ("inbound — DNAT and install the reply mapping", inbound,
           {"src_ip": f'"{remote}"', "dst_ip": f'"{inside}"',
            "dst_port": backend}),
          ("reply — source rewritten back to the public endpoint", back,
           {"src_ip": f'"{public}"', "dst_ip": f'"{remote}"',
            "src_port": 80}),
        ],
        ["nat", "lifecycle", "install", "dnat"],
      )


FAMILIES = (
  lambda: _egress_reply("tcp"),
  lambda: _egress_reply("udp"),
  _masquerade_reply,
  _ingress_reply,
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
