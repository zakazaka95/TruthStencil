# TruthStencil

Compile a technical permission policy into an immutable finite truth table and a
compressed monotone certificate. GenLayer interprets the complete policy across
every combination of one to four named Boolean flags. Deterministic code checks
every adjacent edge under the declared positive/negative directions, records a
canonical counterexample when monotonicity fails, or derives the minimal-ALLOW
antichain. After owner activation, `decide` uses this certificate without another
model call and checks that it reproduces the agreed full table.

Example: permit a release only when required tests passed and no blocker exists.
`tests` is POSITIVE; `blocker` is NEGATIVE. Only raw mask `1` is allowed. This is
supplied policy compilation, not authentication that tests actually ran.

## Interface and state

`open_policy(purpose, policy, flags_json)` locks owner, ID and complete inputs.
Read `get_policy(id).policy_hash`; call `assess(id, exact_hash)` as owner. An
independent validator repeats the full interpretation and complete canonical
receipt reconstruction. A schema check alone cannot certify a table.

`CERTIFIED` can become `ACTIVE` once using `activate(id, exact_receipt_hash)`.
Call `decide(id, exact_certificate_hash, flags_mask)` to evaluate supplied bits.
`NON_MONOTONE` retains the full agreed table and its first violating edge.
Unclear or malformed interpretation produces no certified table. These declines
are normalized and are **not** presented as an agreed semantic table. At most two
accepted unresolved receipts are retained before `UNRESOLVED_FINAL`; a network
disagreement writes no attempt. Owner cancellation blocks activation.

Prompts are checked in full against 40,000 UTF-8 bytes, never sliced. The receipt
binds locked inputs, full prompt hash/byte count and complete certified table and
derived analysis. A closed-world guard rejects policies needing extra context.
The guarantee applies only to the declared flags and policy interpretation, not
arbitrary real-world facts, wider policies, general model accuracy or external
system enforcement. No funds or external calls are involved.

## Local preparation

Run `python test_contract.py`: eight focused standard-library tests with controlled
model/runtime outputs. They do not execute native GenVM or benchmark model quality.
The exact source passed native schema validation and the recorded basic Studio path.
The runtime is pinned in the source.

See [STUDIO-TEST.md](STUDIO-TEST.md) for the reproducible basic release path.

## Recorded Studio release — December 10, 2026

[Live contract](https://explorer-studio-dev.genlayer.com/address/0xe08188a924A307D145B93783e996f054bF6d322D) on Studio, chain 61997. The complete deployed source matches this repository file.

- deployment: https://explorer-studio-dev.genlayer.com/tx/0x061786fbc6f5b83a8214a108437e0d826a0902c781a27dd69460a36bdc0d21e4
- open: https://explorer-studio-dev.genlayer.com/tx/0xed11572f9d9f6c5295f4d8187997ed1d75fd82600b6057181dbb4baecc828135
- assess: https://explorer-studio-dev.genlayer.com/tx/0x4b5f1279ed2c82a4c6a1fd0a0d3373ff7c0dc8496641787103d9fecc178e0976
- activate: https://explorer-studio-dev.genlayer.com/tx/0xdddb8d2af84f0538d77da5caa4393282b99df5349a2f75138811ce8fc4b98a24

One positive open/assess/activate path completed with accepted consensus and finalization. Full synthetic inputs, receipts and observations are in [basic-demo.json](evidence/basic-demo.json).

Source SHA-256: `9610fcbbefcdfde058644430ed7479c4d13bedcd9707fd69fdae4885d9142643`. Run `python test_contract.py` for the eight focused controlled-output local tests. These are separate from the live basic demonstration.
