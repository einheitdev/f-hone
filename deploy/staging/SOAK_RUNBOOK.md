# Soak Runbook — split topology

One-page operator checklist. **Read the topology section first — the soak no longer runs entirely on the VM, and the steps below are in a different order than they used to be.**

## 0. The topology, and why it is split

A cycle needs two things that are not on the same machine:

| needs | lives on | steps |
|---|---|---|
| root + a working `BPF_PROG_RUN` | the VM (deb-02) | regress, selftest, bundle, coverage, fuzz |
| a credential the `claude` CLI accepts | the operator's workstation | hunt |

The old arrangement put a systemd timer **inside** the VM and ran every step there. That is exactly why it wanted an `ANTHROPIC_API_KEY` on the VM — and there is none to give: the hunt uses the operator's subscription. Copying `~/.claude/.credentials.json` to the VM is not a substitute. It is an OAuth token on a refresh cycle, so it goes stale mid-weekend and the hunts resume failing with a *less* obvious error than the current one.

So the soak matches what `takt` already does (`takt/lib/agent_runner.py` runs agents as local subprocesses and reaches VMs by `ssh`): **the driver runs on the workstation, the privileged steps run on the VM over ssh, and the hunt runs where the credential already is. The Claude process never runs on a VM.**

What this costs, stated plainly: **the driver now depends on the workstation staying up.** If it sleeps, reboots, or loses the network mid-run, that tick produces nothing at all — no journal entry, no cycle record, nothing to grep. That is why `hone soak-report` counts the cycles the cadence implies and prints `NO CYCLE STARTED during ...` windows. A short weekend is reported, not left to be noticed. See §6.

## 1. The oracle host (VM): stage repos, install nothing

The VM needs the three repos and a venv. **It gets no timer and no service any more** — `deploy/staging/hone-soak.service` and `.timer` were deleted with the old topology, and installing them would put the hunt back on a machine that cannot authenticate.

```sh
takt target claim deb-02 hone
```

Verify kernel + libbpf on the VM:

```sh
uname -r                                   # ≥ 6.6
ldconfig -p | grep libbpf                  # libbpf.so.1 present
mount | grep -q '^bpf on /sys/fs/bpf '     # bpffs mounted
sudo -n id -u                              # must print 0
```

Stage the trees (from the workstation):

```sh
for repo in f-hone f f-knowlege-base; do
  rsync -a --delete --exclude .git --exclude .venv \
      ~/dev/workspaces/hone/$repo/ worker@10.101.0.100:/tmp/stage-$repo/
  ssh worker@10.101.0.100 "sudo rsync -a /tmp/stage-$repo/ /opt/$repo/"
done
```

Venv on the VM (once; recreate after a Python upgrade):

```sh
ssh worker@10.101.0.100
sudo python3 -m venv /opt/f-hone/.venv
sudo /opt/f-hone/.venv/bin/pip install -e '/opt/f-hone[dev,fuzz]'
sudo /opt/f-hone/.venv/bin/pip install -e /opt/f/fwl
sudo install -d -m 0755 /var/log/f-hone/soak
```

Prove the far end answers, exactly as the driver will call it:

```sh
ssh worker@10.101.0.100 \
  'sudo -n env TMPDIR=/var/tmp /opt/f-hone/.venv/bin/hone soak-step preflight \
     --kb /opt/f-knowlege-base --fwl-repo /opt/f \
     --state-dir /var/log/f-hone/soak' | tail -1
```

One `HONE_STEP_JSON {...}` line with `"status": "ok"` is the whole contract. **A step that ran and FAILED also prints its JSON and exits 0** — that is a measurement with a bad result. Only a step that could not run at all prints nothing, and the driver treats silence as "the far side never answered" and aborts the cycle. Do not "fix" that by making failures exit non-zero: it would make a real red result indistinguishable from an unreachable host.

## 2. The daemon on the VM (unchanged)

```sh
sudo install -d -m 0755 /etc/f /usr/share/f/compiled /var/log/f
sudo install -m 0644 /tmp/soak-staging/fd.yaml /etc/f/fd.yaml
sudo install -m 0644 /tmp/soak-staging/dogfood_v02.fw /etc/f/rules.fw
sudo install -m 0644 /tmp/soak-staging/fd.service /etc/systemd/system/

cd /opt/f
sudo -u fd /opt/f-hone/.venv/bin/fwl compile --bundle \
    /usr/share/f/compiled/v-init /etc/f/rules.fw
sudo ln -sfT /usr/share/f/compiled/v-init /usr/share/f/compiled/current
sudo -u fd test -r /usr/share/f/compiled/current/main.bpf.o && echo OK

sudo systemctl daemon-reload
sudo systemctl enable --now fd.service
```

The first journal line should read `[INFO] Loaded BPF object from /usr/share/f/compiled/current/main.bpf.o`. If it names `/usr/lib/f/fw.bpf.o` or a v0.1 fall-back the symlink is broken — `chown -R fd:fd /usr/share/f/compiled` and restart.

## 3. The driver (workstation)

**Confirm WHICH subscription the hunt will use, then confirm it works.**

There is no `claude1` binary. The operator keeps one subscription per isolated `HOME` and selects between them with a shell alias (`~/.zshrc:92`):

```sh
alias claude1='HOME=$HOME/claude-work claude'
alias claude2='HOME=$HOME/claude-private claude'
```

A systemd user unit is not an interactive zsh, so **that alias does not exist there**. Whatever `HOME` systemd hands the unit — `%h`, the plain account home — is the store the CLI reads, and on this workstation that is a third account whose token expired in June. The unit therefore names the home explicitly:

```
Environment=HONE_CLAUDE_HOME=%h/claude-work
```

**This cannot be checked by looking.** All three homes contain a `.credentials.json`; two of them are months out of date. A file-existence check passes against every one of them and tells you nothing — that is this round's own defect with a second account attached. Only a live request distinguishes them:

```sh
HOME=$HOME/claude-work claude -p 'reply with exactly: OK'
```

Anything other than `OK` means every hunt fails all weekend while every other step prints green. The preflight now runs exactly this once per cycle and reports the answer in its first line, naming the HOME it used — so a wrong account shows up as a wrong path, not as a mysterious 401.

Do not copy a credential file anywhere to fix this. The hunt runs on the host, which is the whole point of the topology; only the environment needs to be right.

Install the user units:

```sh
install -d ~/.config/systemd/user
install -m 0644 ~/dev/workspaces/hone/f-hone/deploy/host/hone-soak.service \
    ~/.config/systemd/user/
install -m 0644 ~/dev/workspaces/hone/f-hone/deploy/host/hone-soak.timer \
    ~/.config/systemd/user/
systemctl --user daemon-reload
```

**Enable lingering, or the soak dies at logout — silently:**

```sh
loginctl enable-linger "$USER"
loginctl show-user "$USER" -p Linger        # Linger=yes
```

Overrides go in `~/.config/hone-soak.env` (the unit reads it, `EnvironmentFile=-`). The defaults are in the unit; the ones worth knowing are `HONE_ROOT`, `HONE_REMOTE`, `HONE_STATE_DIR` and `HONE_BUDGET_USD`.

The driver reaches the VM with the operator's own ssh agent/keys — `BatchMode=yes`, so a host that would prompt is reported as unreachable in seconds rather than hanging the tick. Check it first:

```sh
ssh -o BatchMode=yes worker@10.101.0.100 true && echo reachable
```

## 4. Arm it

**Cut over at a cycle boundary.** If the old VM timer is still armed, stop it *between* ticks, never mid-cycle:

```sh
ssh worker@10.101.0.100 'systemctl list-timers hone-soak.timer'   # when
ssh worker@10.101.0.100 'systemctl is-active hone-soak.service'   # busy?
# once idle:
ssh worker@10.101.0.100 'sudo systemctl disable --now hone-soak.timer'
```

Then:

```sh
systemctl --user enable --now hone-soak.timer
systemctl --user list-timers hone-soak.timer
journalctl --user -u hone-soak.service -f
```

## 4b. Confirm the run is measuring something

Five lines of the first tick decide whether the rest of the weekend means anything. Read them before walking away.

- `preflight ok remote worker@…:/opt/f-hone reachable, sudo uid=0; bpf oracle OK (uid=0); hunt OK (…)` — three claims in one line, and each has failed at least once:
  - **remote unreachable** aborts the cycle. Nothing was measured. It is reported as an abort, never as a pass.
  - **bpf oracle unavailable** aborts too. BPF_PROG_RUN needs root there, and a skipped oracle does not fail a case — a soak without it compares one oracle against itself and prints a wall of green.
  - **`HUNT CANNOT RUN — …`** does *not* abort. The other steps are real measurements without it. But half of cycles draw `--focus daemon-wiring`, and one $3.16 run of that focus produced three confirmed findings against zero compiler bugs from ~3,400 fuzz candidates. This is now a fact about **this machine**, not the VM, and it is a PROBED fact: the preflight runs one `claude -p` rather than checking that a credentials file exists. A line reading `hunt OK (…, HOME=… (from HONE_CLAUDE_HOME), …/.credentials.json answered)` means the CLI replied this cycle **and names which account answered** — read the HOME, not just the OK, because every one of the operator's homes holds a credentials file and only one of them is current.

  One thing this line does NOT claim: the hunt runs on the workstation, where `kernel.unprivileged_bpf_disabled` blocks `BPF_PROG_RUN`, so the agent is told up front that it cannot observe interpreter-vs-bpf divergence in that session and must not read a single-oracle pass as clean. That is a real narrowing versus a hunt with root — and it is measured against a hunt that could not start at all, which is what the previous topology had.
- `selftest ok detection N/M over K cases` — the cycle's licence to report green. If planted defects survived, every other green step this weekend is unproven.
- `bundle ok S/S scenario(s) passing, detection N/M representable, catalogue C, U unrepresentable` — read the denominator, not the rate. `unrepresentable` means the compiler now REFUSES to build that planted defect: a product improvement that obsoleted a positive control, counted apart from both detected and undetected. What matters is that `M` is not zero. A catalogue in which nothing can still be planted has no positive control at all, its scenarios would print the same green against a broken compiler, and the step goes red saying `NO LIVE POSITIVE CONTROL`.
- `regress ok N/M passed; K red by declaration` — the knowledge-base corpus is an evidence store, not a passing suite; reproducers for open findings are declared in its `KNOWN_RED` and excluded from the verdict. A declared case that **starts passing** fails this step as stale, because a cured bug whose entry stays behind excuses the next real failure.
- `hunt … — reproducers N: …` — the reproducer gate, which runs at the END of the hunt because the hunt is the last measured step of a cycle: everything it writes into the corpus is read first by the NEXT cycle's `regress` and `selftest`, and one undeclared red case makes that selftest refuse its baseline and report nothing. Twice that has happened. What each verdict means:

  - `red_declared` / `green` — nothing to do.
  - `red_undeclared` — the hunt wrote a failing case and did not declare it. The gate declared it and **the step is RED anyway**: the entry buys the next cycle its measurement, it does not settle what the case is. If the entry says `UNATTRIBUTED`, nothing in the knowledge base names that case — file the finding it reproduces or delete the case. Do not just clear the line.
  - `green_declared` — a case was declared red and PASSES. The declaration is **withdrawn** (commented out, with the reason, never deleted) and the step is red. This is the staleness rule at the moment the declaration is written rather than a cycle later.
  - `unverified` — the case passed with the BPF oracle skipped. **That is not a pass.** It means the gate had one oracle and declined to draw a verdict; nothing was declared or withdrawn.
  - `(gate DEGRADED — …)` — the whole run had no second oracle. Only possible when the soak has no `--remote`; with one, the cases are shipped to the VM and the verdict comes from there. A hand-run `hone hunt` on the workstation is degraded unless you pass `--verify-on worker@10.101.0.100`.
- `selftest failed … UNDECLARED: <files>` — the case names are in the line now. Declare each in **its own corpus root's** `KNOWN_RED` (the compiler's corpus and the knowledge base's each have one, and the compiler's does not exist yet), or delete a case whose expectation was simply wrong. A stale declaration fails this step too, in either root.
- `coverage ok N branch outcome(s) never taken; …; delta D` — the only number in a cycle that can move.

  **Expect `delta 0` from cycle two onward, and do not read it as a malfunction.** Everything reachable at `if`-statement resolution is covered; the outcomes that remain are unreachable by construction. That is the signal that operand-level (`&&`/`||`) coverage is the next increment.

Near-certain green, and NOT news when they are: every `fuzz:*` step (~5,100 deterministic candidates over 12 strategies, regenerating the same space each cycle; ~3,400 of them over months produced zero compiler bugs). A finding from `hunt`, especially under `daemon-wiring`, IS news.

## 5. The first-hour watch (VM)

- `journalctl -u fd.service -f` — no `WARN`/`ERROR`, no verifier rejections.
- `dmesg -wH` — no BPF prog warnings.
- `bpftool prog show` — `fwl_prog` attached on eth0.
- `bpftool map dump pinned /sys/fs/bpf/f/__rate_limit_overflow` — 0 unless the soak is intentionally driving the bucket cap.

If any fail, capture and stop `fd` before investigating. A failed soak is not "let it run anyway".

```sh
sudo journalctl -u fd.service --since '-1h' > /tmp/soak-fd-$(date -u +%Y%m%dT%H%M%SZ).log
sudo dmesg -T --since '-1h' > /tmp/soak-dmesg-$(date -u +%Y%m%dT%H%M%SZ).log
```

## 6. Walking away, and the one new failure mode

```sh
~/dev/workspaces/hone/f-hone/.venv/bin/hone soak-report \
    --state-dir ~/.local/state/hone-soak \
    --kb ~/dev/workspaces/hone/f-knowlege-base \
    --day $(date -u +%F)
```

`--day` defaults to YESTERDAY, which is what the mailer wants and not what a mid-run operator wants.

Three things to read, in order of severity:

1. **`NO CYCLE STARTED during …`** — the new one, and the cost of moving the driver off the VM. The workstation writes nothing when it is asleep, rebooting, or off the network, so a weekend that ran six hours would otherwise look exactly like a weekend that ran quietly for forty-eight. The digest compares the cycles it has against the cadence recorded with them and names the windows with none. `Persistent=false` on the timer means missed ticks are NOT caught up — deliberately, so a wake-up does not spend the day's hunt budget in ten minutes — so a gap is permanent and the report is the only record of it. Check `systemctl --user list-timers hone-soak` and `loginctl show-user $USER -p Linger`.
2. **`ABORTED`** — the cycle measured nothing. Either the VM was unreachable or its oracle preflight refused. The failed-steps list says which.
3. **A failed `hunt` step with a credential message is not a transient.** It repeats every tick until fixed, and it removes the highest-yield instrument while everything else stays green. Since the split, the fix is on THIS machine — and **check the HOME in the message before re-authenticating anything**. The most likely cause is not an expired login but the wrong account: `HONE_CLAUDE_HOME` pointing somewhere other than the subscription the operator means, in which case a perfectly valid 401 is being reported for a store the soak should never have read.

Raw state:

```sh
ls -lt  ~/.local/state/hone-soak/$(date -u +%F)/
cat     ~/.local/state/hone-soak/$(date -u +%F)/cycles.jsonl   # one line/cycle
cat     ~/.local/state/hone-soak/$(date -u +%F)/spend.json
cat     ~/.local/state/hone-soak/branch_coverage.json
```

All four live on the **workstation** now. Cycle-spanning state has to: it must survive the VM being reinstalled, and it must be the same history whichever box the steps ran on. A remote step measures and returns a number; it never owns the history that number is compared against.

Findings a remote fuzz step writes are carried back into the workstation's knowledge base in the step's payload, and a step that could not carry one back goes **red** — losing the one artifact a soak exists to produce is not a footnote.

## 7. Closing the soak

```sh
systemctl --user stop hone-soak.timer
journalctl --user -u hone-soak.service --since '-48h' > /tmp/soak-final-hone.log
ssh worker@10.101.0.100 'sudo journalctl -u fd.service --since "-48h"' \
    > /tmp/soak-final-fd.log
ls -R ~/.local/state/hone-soak/
```

Append the result to `f/docs/RELEASE_v0.2.md`'s Verification section, run `hone abstract` once more, and release the VM:

```sh
takt target release deb-02
```
