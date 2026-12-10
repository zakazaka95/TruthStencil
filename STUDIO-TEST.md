# Basic Studio release path

To reproduce, deploy the exact tracked `TruthStencil.py` with no constructor
arguments and zero transaction value. Use Studio test fees, an isolated test owner,
and the currently supported runtime/network. No extended edge-case sweep required.

1. Call `open_policy` with purpose `Synthetic release gate`, policy
   `Allow only when tests are true and blocker is false.`, and this JSON string:

```json
[{"name":"tests","meaning":"All required technical tests passed","direction":"POSITIVE"},{"name":"blocker","meaning":"An unresolved release blocker exists","direction":"NEGATIVE"}]
```

2. Read `get_policy(0)` and use its exact `policy_hash` in `assess(0, hash)`.
   Expected table in raw-mask order is `["DENY","ALLOW","DENY","DENY"]`.
   Inspect the complete stored receipt: `CERTIFIED`, negative mask `2`, minimal
   ALLOW antichain `[3]`, full prompt hash/bytes and `truncated=false`.
3. Use the exact `receipt_hash` in `activate(0, receipt_hash)`. Read ACTIVE and its
   `certificate_hash`. `decide(0, certificate_hash, 1)` returns allowed=true;
   raw mask `3` returns false. These are read-only certificate queries.
4. Record matching deployed source, public source commit and finalized assessment
   and activation transactions. Verify consensus outcome as well as execution;
   a finalized but undetermined transaction is not a successful assessment.

Preserve actual failures or unresolved results without claiming semantic success.
This is a synthetic policy demonstration, not a statement about real CI events.
