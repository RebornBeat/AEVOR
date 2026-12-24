# Sui and AEVOR: dated comparison of designs

Kept at the owner's request, as evidence only. **Nothing from Sui is used in AEVOR's design.** First version 2026-12-23. Every new Sui release that touches privacy, TEE or object design gets a row.

**Finding so far: no evidence that Sui took anything from AEVOR.** Two of the three closest releases came out *before* AEVOR's first commit. The third came later, but works differently and builds on research Sui's authors published before AEVOR existed.

## Dates

| Date | What | Source |
|---|---|---|
| 2020 | Secret Network: contracts with private state inside a TEE | [survey](https://par.nsf.gov/servlets/purl/10473710) |
| 2024-12-03 | Paper by Mysten Labs and universities: privacy levels for transactions, from hidden amounts to hidden sender and receiver | [ePrint 2024/1959](https://eprint.iacr.org/2024/1959.pdf) |
| 2025-03-27 | Sui **Seal**: code repository created | [GitHub](https://github.com/MystenLabs/seal) |
| 2025-04-03 | **Seal** on testnet: encryption with access rules on the chain | [Mysten Labs](https://mystenlabs.com/blog/mysten-labs-launches-seal-decentralized-secrets-management-on-testnet) |
| 2025-04-15 | **Nautilus**: private computing in a TEE beside the chain, checked on it. Repository and post the same day | [Sui](https://blog.sui.io/nautilus-offchain-security-privacy-web3/), [GitHub](https://github.com/MystenLabs/nautilus) |
| **2025-04-17** | **AEVOR: first commit** | `87d416a` |
| **2025-04-20** | **AEVOR: whitepaper** with privacy levels, private and hybrid contracts, selective disclosure, TEE | `c2a5a30` |
| **2025-06-17** | **AEVOR: "object-level privacy"** by that name | `3e1ec17` |
| **2025-06-29** | **AEVOR: public and private pathways** side by side | `17eb21e` |
| 2025-09-03 | Seal on mainnet | [Mysten Labs](https://www.mystenlabs.com/blog/seal-mainnet-launch-privacy-access-control) |
| 2025-12-30 | Sui announces private transactions for 2026, and says privacy parts were built before its mainnet but held back | [Bitcoinist](https://bitcoinist.com/sui-plans-private-transactions-for-2026/amp/) |
| 2026-06-04 | Sui **Confidential Transfers**: code repository created; public test from 8 June | [GitHub](https://github.com/MystenLabs/confidential-transfers), [crypto.news](https://crypto.news/sui-launches-privacy-feature-that-keeps-regulators-in-the-loop/) |

## What resembles what

| AEVOR | Closest at Sui | Alike | Different | Who was first |
|---|---|---|---|---|
| Five privacy levels, per object and per transaction | None found | — | Sui's transfers hide balances and amounts of a token. Nothing found that gives every object a level | AEVOR's design; not found at Sui |
| Public and private work side by side, mixed in one transaction | Confidential Transfers: a "public domain" and a "confidential domain", moving between them by wrapping | The idea of two areas that meet | At Sui a separate token account; crossing reveals the amount. At AEVOR one lane, one transaction, any object | AEVOR's text 2025-06, Sui's code 2026-06. Shielded and public pools exist since Zcash (2016) |
| Hidden amounts with range proofs | Confidential Transfers (Twisted ElGamal, zero-knowledge proofs) | Purpose, range proofs | Sui needs no TEE. AEVOR computes in the TEE | Known technique, older than both |
| Selective disclosure, access for auditors | Seal's access rules; an auditor key in Confidential Transfers | Purpose | Seal: key servers. AEVOR: the enclave checks | Seal first (2025-03/04) |
| Private computing in a TEE, checked on the chain | Nautilus | TEE evidence checked on the chain; AWS Nitro | Nautilus runs beside the chain. AEVOR's validators themselves run in the TEE, and that evidence is its consensus | Nautilus first by two days; TEE contracts since 2020 |
| Validators producing side by side, objects as the unit of state | Sui's object model and consensus | Objects, parallel work | AEVOR certifies by TEE evidence instead of votes | Sui, years earlier |

## What this evidence is worth
- **Similar is not copied.** For that one would need access to AEVOR's text, and details that are unusual and appear in both. None were found.
- AEVOR's dates are those in its git history. Anyone can set such dates on their own machine. When GitHub received the commits, and since when the repository is public, is stronger evidence: ☐ the owner can look that up.
- Sui's code may have existed privately before the dates above.
- Read from published pages, code descriptions and news. ☐ Not read yet: Sui's draft specification of Confidential Transfers, the Seal white paper of January 2026, patent filings.
- What stands out as AEVOR's own, not found at Sui: levels on every object, mixing them in one transaction on two pathways, and TEE evidence as consensus.
