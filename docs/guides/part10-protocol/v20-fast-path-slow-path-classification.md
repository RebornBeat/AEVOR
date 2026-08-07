# Fast-Path / Slow-Path Classification (§6.4v20, refined)

*Index: v20 refinement (§17.116) · Priority P2 · Ships as part of WU-08's scope, buildable ahead of it*

A prior milestone proved by exact cost model that splitting **conflict detection** into separate plain-vs-contract structures never wins — it either costs the same (if kept sound) or becomes unsound (if made cheaper). The genuinely different cost sits one step earlier: **building** the read/write set a transaction hands to that single, unified conflict pass.

## The two costs

- **Fast** — a transaction with no cross-contract call. Its read/write set *is* its flat declaration. Free.
- **Slow** — a transaction that calls into other contracts. Its *true* read/write set requires walking the call graph to find everything the call chain touches. Real work, and only these transactions should pay for it.

## The classifier

`aevor_vm::path_classifier::PathClassifier::classify` is a cheap, static check: does the bytecode contain a `Call` instruction, anywhere? That's it. It does not compute the transitive closure itself — that requires resolving what a call actually touches against deployed contract state, which needs the object/contract-registry wiring that is not yet built (`CHECKLIST.md` §17.109 B3–B6). This module answers a narrower, immediately answerable question: **does this transaction need that work at all?**

## Fails toward the expensive path, never the cheap one

Bytecode the classifier cannot fully account for — malformed, truncated, or containing an instruction it doesn't recognise — is classified **Slow**, never Fast. Misclassifying toward Fast would mean treating an incomplete read/write set as complete, which is the exact soundness gap this project has flagged twice now (§17.114's Z6/Z7). Misclassifying toward Slow only costs performance.

## What this does *not* do yet

It does not compute a transitive closure. It does not touch storage. It has no dependency on the object registry — deliberately, so it's buildable and testable today, ahead of the wiring it will eventually feed. When the transitive-closure work is built, it consumes this classifier's output: `Fast` transactions skip it entirely; `Slow` transactions are routed through it before their read/write set is handed to the conflict pass.

## Status

Classification is implemented and tested — 10 tests, including that a single call anywhere in a thousand-instruction program still forces the slow path, and that undecodable bytecode never classifies as Fast. The transitive-closure computation itself remains open work, blocked on the object/contract-registry wiring (§17.109).
