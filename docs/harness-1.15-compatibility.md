# Choosing a Harness adapter

Choose the pair before installing an extra. The base approval core does not
require Harness. Installing an extra adds an exact dependency, not a range.

| Authority | Base installation | `[harness]` | `[agent-framework]` | Status |
| --- | --- | --- | --- | --- |
| 0.4.0 | No Harness required | Harness 1.14.2 | Harness 1.14.2 + Agent Framework Core 1.23.0 | Published pair |
| 0.5.0 | No Harness required | Harness 1.15.0 | Harness 1.15.0 + Agent Framework Core 1.23.0 | Source compatibility target; check exact publication receipt |

Version 0.5.0 changes the adapter dependency, not the operator approval
protocol. Do not mix the rows, override dependency resolution, modify a published
wheel, or deploy an unverified artifact in a production environment.

For a migration rehearsal, use a fresh environment for each row and each extra.
Install with hash verification, run `pip check`, verify the installed wheel and
run the matching installed test suite from outside the checkout. Check refusal
before approval, refusal on changed content, a single successful write, and
refusal of a second execution. Use synthetic data, not a live approval store.
Keep the working environment intact until the replacement passes.

The platform locks identify the same [published Harness 1.15.0 wheel](https://pypi.org/project/agentic-security-harness/1.15.0/).
The [GitHub release](https://github.com/krivonosoff161/agentic-security-harness/releases/tag/v1.15.0)
is bound to source `b9cbaebbfc41515b8595c7124ee598c965d76f7e` and wheel SHA-256
`9b38ef0d57b8166bae554a080fd5e71cadf394460bcb28df2b8c8d8f25d25ed2`. Verify the download and its attestation;
the exact source and wheel digest are recorded in `tools/harness-1.15.0-release.json`.
Before tagging Authority, repeat installation and adapter checks on Windows and
Linux. Release preflight refuses a missing or inconsistent pin. The published
Harness receipt does not establish that Authority 0.5.0 is itself released or
accepted.
