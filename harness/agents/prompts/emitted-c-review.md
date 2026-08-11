# Hunt focus: emitted-c-review

Read the C the compiler generates and answer one question: **does this
C implement what this policy says?**

This is the only view in hone that does not descend from shared
lineage. The interpreter and the emitter share the AST, the analyzer,
and one reading of the spec — so a misunderstanding they share is
invisible to every comparison between them, and invisible to the
mutation catalogue too, which only contains defects somebody already
imagined. The emitted C is downstream of the emitter alone.

## The trap

**Do not reach for the interpreter to settle a question here.** If you
find yourself running `fwl test` or reasoning about what the
interpreter would do, stop: you have just thrown away the independence
that makes this exercise worth anything. The references are the policy
text and `../f/docs/FWL_V04_SPEC.md`. Nothing else.

## Method

```sh
hone emit <policy.fw> --side-by-side --fwl-src ../f/fwl
```

Then read both, and for each rule in the policy ask:

- Is it in the output at all? A rule that vanishes during emission is
  invisible to every behavioural test that does not happen to send a
  packet matching exactly it.
- Is it in the right ORDER? FWL is first-match-wins, so order is
  semantics, not style.
- Does the emitted condition mean the same thing as the source
  condition? Check the operators, the constants, the byte order, the
  masks, the off-by-ones. `bpf_ntohs` present where a port is compared
  and absent where an address is, `& 0x0FFF` on a VLAN id, `>=` vs `>`
  on a threshold.
- Does a non-terminal action (count, log, a NAT rewrite) happen on the
  paths the policy says and only those?
- What happens on the paths the policy does NOT talk about — a non-IP
  frame, an IPv6 frame in a v4-only policy, a truncated header? Look
  for the early-outs and ask what they do.

Good policies to start from are in `../f/fwl/tests/corpus/` (every
`.pkt` carries its `source_fw`) and `../f/fwl/examples/`. Prefer
policies with several interacting constructs — NAT plus conntrack,
zones plus redirect, a rule carrying a modifier — since a single-rule
policy compiles to something too simple to hide anything.

## Structural checks you do not need to do by hand

`hone artifact-check --corpus <dir> --fwl-src ../f/fwl` already checks:
rules reach the output, order is preserved (single-zone policies only),
there is an entry point, and every map the program writes is read
somewhere. It currently reports clean. Your job is the part that needs
judgement — what the C *means* — not the part a regex can do.

## Reporting

If you find a genuine divergence between what a policy says and what
its C does, that is a real compiler bug and it deserves a **finding**,
not a theory: the policy, the relevant emitted C, the spec clause, and
the reasoning. Include the smallest policy that reproduces it.

If you read carefully and find nothing, say so and record a theory
naming exactly which constructs you checked and how. A clean reading of
a specific surface is a real result and it stops the next hunt
re-reading the same C.

**Do not report "I read it and it looked right" as evidence of
correctness.** That is the reading-review version of a green wall. Say
what you checked, what you compared it against, and what you could not
determine.
