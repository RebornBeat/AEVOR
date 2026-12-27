# AEVOR Guides

**Testing the developer preview? Start at [`testing/`](testing/README.md).**

The finalized documentation set, produced in the build phase alongside the code and e2e tests it describes.

**Organization** mirrors the master index (`docs/mainnet/00_MAINNET_DOCUMENTATION_INDEX.md`):

| Directory | Index Part | Audience |
|---|---|---|
| `part01-getting-started/` | Part 1 (~14) | End users |
| `part02-concepts/` | Part 2 (~18) | Everyone |
| `part03-developers/` | Part 3 (~30) | dApp developers |
| `part04-rpc-api/` | Part 4 (~28) | Integrators |
| `part05-node/` | Part 5 (~26) | Node operators / validators |
| `part06-tee/` | Part 6 (~22) | Validators / security |
| `part07-subnets/` | Part 7 (~18) | Deployers / enterprise |
| `part08-economics/` | Part 8 (~16) | Token holders / validators |
| `part09-security/` | Part 9 (~14) | Security / operations |
| `part10-protocol/` | Part 10 (~24) | Spec-level |
| `part11-ecosystem/` | Part 11 (~26) | App developers |

**Co-creation rule.** Each guide ships together with its functionality and its e2e tests (capability **and** security/negative), per `00b_INDEX_1x1_E2E_COVERAGE.md`. A guide is only written when the capability it documents is real — no doc describes something that does not exist and is not tested.

**Words.** Every term, what it is called elsewhere, and which words not to use: `docs/review/29_CANONICAL_DESIGN_RECORD.md` §1.0m.

**Status is tracked in** `docs/review/CHECKLIST.md` and the index; an item's code, e2e, and doc flip together.
