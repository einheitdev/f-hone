# Soak Runbook — `dogfood_v02.fw` ≥ 48h

One-page operator checklist for the Phase 2 soak. The implementing
agent has staged everything in this directory; the operator claims
a VM, copies the tree, installs units, and watches the first hour.

## Pre-flight

```sh
takt target list
takt target claim dev-01 f-phase2          # or dev-02 / dev-03
ssh worker@10.101.0.10                     # IP for dev-01
```

Verify kernel + libbpf:

```sh
uname -r                                   # ≥ 6.6
ldconfig -p | grep libbpf                  # libbpf.so.1 present
mount | grep -q '^bpf on /sys/fs/bpf '     # bpffs mounted
```

## 1. Stage the artefacts on the VM

From the operator's host:

```sh
rsync -av f-hone/deploy/staging/ worker@<vm>:/tmp/soak-staging/
```

On the VM:

```sh
sudo install -d -m 0755 /etc/f /usr/share/f/compiled /var/log/f /var/log/f-hone/soak

sudo install -m 0644 /tmp/soak-staging/fd.yaml /etc/f/fd.yaml
sudo install -m 0644 /tmp/soak-staging/dogfood_v02.fw /etc/f/rules.fw

sudo install -m 0644 /tmp/soak-staging/fd.service /etc/systemd/system/
sudo install -m 0644 /tmp/soak-staging/hone-soak.service /etc/systemd/system/
sudo install -m 0644 /tmp/soak-staging/hone-soak.timer /etc/systemd/system/

# NOTE: hone-soak.sh and hone-soak-summary.sh no longer exist. The
# cycle is `hone soak` (Python) and the digest is `hone
# soak-report`; the shell versions were deleted, deliberately,
# because their control flow lived in trap handlers and awk.
```

## 2. Compile the initial bundle

```sh
cd /opt/f
sudo -u fd /opt/f-hone/.venv/bin/fwl compile --bundle \
    /usr/share/f/compiled/v-init /etc/f/rules.fw
sudo ln -sfT /usr/share/f/compiled/v-init /usr/share/f/compiled/current
```

Verify the symlink resolves and the BPF object is readable:

```sh
sudo -u fd test -r /usr/share/f/compiled/current/main.bpf.o && echo OK
```

## 3. Bring up the daemon

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now fd.service
sudo systemctl status fd.service
```

The first journal line should read:

```
[INFO] Loaded BPF object from /usr/share/f/compiled/current/main.bpf.o
```

If it instead reads `/usr/lib/f/fw.bpf.o` or any of the v0.1
fall-back paths, the symlink is broken — `chown -R fd:fd
/usr/share/f/compiled` and restart `fd`.

## 4. Arm the soak loop

```sh
sudo systemctl enable --now hone-soak.timer
systemctl list-timers hone-soak.timer
```

The first tick fires 5 minutes after the timer is enabled, then
every 90 minutes thereafter. One cycle takes 75-90 minutes on a
4-vCPU host, so expect roughly one cycle per tick and no idle gap.
Tail the first run:

```sh
sudo journalctl -u hone-soak.service -f
```

## 4b. Confirm the run is measuring something

Four lines of the first tick's output decide whether the rest of
the weekend means anything. Read them before walking away:

- `preflight  ok` — if it says `failed` the service exits 78 and
  NOTHING ran. The cause is always the same: BPF_PROG_RUN needs
  root here, so `User=` must be root. A soak running as `worker`
  compares one oracle against itself.

  The same line now also carries the HUNT's capability. If it says
  `HUNT CANNOT RUN — ...`, the cycle still runs and still measures,
  but its most productive step is dead: half of cycles draw
  `--focus daemon-wiring`, and one $3.16 run of that focus produced
  three confirmed findings against zero compiler bugs from ~3,400
  fuzz candidates. The line names the fix; apply it and the next
  tick picks it up.
- `selftest   ok   detection N/M over K cases` — this is the
  cycle's licence to report green. If planted defects survived,
  every other green step this weekend is unproven.
- `bundle     ok   S/S scenario(s) passing, detection N/M
  representable, catalogue C, U unrepresentable` — read the
  denominator, not the rate. `unrepresentable` means the compiler
  now REFUSES to build that planted defect, so it can no longer be
  a positive control. That is a product improvement and it is
  counted apart from both detected and undetected. What matters is
  that `M` is not zero: a bundle catalogue in which nothing can
  still be planted has no positive control at all, its scenarios
  would print the same green against a broken compiler, and the
  step goes red saying `NO LIVE POSITIVE CONTROL`.

And one that decides whether the weekend produced PROGRESS rather
than only absence of failure:

- `coverage   ok   N branch outcome(s) never taken; ...; delta D`
  — D is the only number in the cycle that can move. A weekend of
  `delta 0` means the generators have saturated and more hours buy
  more of the same; that is a result, and it is the one worth
  acting on.

  **Expect `delta 0` from cycle two onward, and do not read it as a
  malfunction.** Everything reachable at `if`-statement resolution
  is already covered; the ten outcomes that remain are unreachable
  by construction. The instrument has saturated, and that is the
  signal that operand-level (`&&` / `||`) coverage is the next
  increment.

Two things that are near-certain green and are NOT news when they
are: every `fuzz:*` step (~5,100 deterministic candidates over 12
strategies, regenerating the same space each cycle — ~3,400 of them
over months have produced zero compiler bugs) and `regress`. A
finding from `hunt`, especially under `daemon-wiring`, IS news.

## 5. The first-hour watch

For the first 60 minutes after enabling `fd`:

- `journalctl -u fd.service -f` — no `WARN`/`ERROR` lines, no
  verifier rejections.
- `dmesg -wH` — no BPF prog warnings.
- `bpftool prog show` — `fwl_prog` attached on eth0.
- `bpftool map dump pinned /sys/fs/bpf/f/__rate_limit_overflow`
  — counter stays at 0 (or matches expected key-space exhaustion
  if the soak intentionally drives traffic past the bucket cap).
- `f-api` (or curl): `GET /api/v1/counters` returns the rule
  counters and the reserved `__rate_limit_overflow` slot.

If any of those checks fail, capture the journal + dmesg:

```sh
sudo journalctl -u fd.service --since '-1h' > /tmp/soak-fd-$(date -u +%Y%m%dT%H%M%SZ).log
sudo dmesg -T --since '-1h' > /tmp/soak-dmesg-$(date -u +%Y%m%dT%H%M%SZ).log
```

…and revert with `sudo systemctl stop fd.service` before
investigating. A failed soak is not "let it run anyway".

## 6. Walking away

Once the first hour is clean, the soak is autonomous. **One command
tells you how it is going**, and it reads the structured records
rather than grepping prose:

```sh
sudo /opt/f-hone/.venv/bin/hone soak-report \
    --state-dir /var/log/f-hone/soak \
    --kb /opt/f-knowlege-base \
    --day $(date -u +%F)
```

`--day` defaults to YESTERDAY, which is what the 00:05 mailer wants
and not what you want mid-run — pass today's date to see the cycles
that have completed so far. It prints cycles run, cycles aborted,
findings written, new kb findings, hunt spend, and every failed step
by name.

Two rules for reading it. **Aborted is the one that voids the
weekend**: it means the oracle preflight refused, so nothing was
tested while it was true. And **a failed `hunt` step with a
credential message is not a transient** — it will repeat every tick
until the credential is provided, and it silently removes the
soak's highest-yield instrument while every other step stays green.

To watch a tick as it happens:

```sh
sudo journalctl -u hone-soak.service -f
systemctl list-timers hone-soak.timer      # when the next tick fires
```

Raw state, if you want it:

```sh
ls -lt /var/log/f-hone/soak/$(date -u +%F)/     # tick logs
cat /var/log/f-hone/soak/$(date -u +%F)/cycles.jsonl   # one line/cycle
cat /var/log/f-hone/soak/$(date -u +%F)/spend.json     # spend so far
cat /var/log/f-hone/soak/branch_coverage.json          # coverage
```

`/etc/default/hone-soak` is read by the unit (`EnvironmentFile=-`).
Put `ANTHROPIC_API_KEY=...` there so the hunt step can run, and
`OPERATOR_EMAIL=...` so the summary mailer pings you each morning at
00:05 UTC. Both take effect at the next tick; no reinstall needed.

## 7. Closing the soak

After ≥ 48 hours of clean operation:

```sh
sudo systemctl stop hone-soak.timer
sudo journalctl -u fd.service --since '-48h' > /tmp/soak-final-fd.log
sudo journalctl -u hone-soak.service --since '-48h' > /tmp/soak-final-hone.log
ls -R /var/log/f-hone/soak/                 # full log tree
```

Append the result to `f/docs/RELEASE_v0.2.md`'s Verification
section, run `hone abstract` once more (post-soak findings get
clustered), and release the VM:

```sh
takt target release dev-01
```
