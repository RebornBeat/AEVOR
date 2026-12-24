# Sui after AEVOR, Sui Aether and SuiStack0X: dated findings

Kept at the owner's request. Dates, quotes and sources only. **Nothing from Sui is used in AEVOR's design.**
Searched 2026-12-23: all 628 posts of the Sui and Mysten Labs blogs (2022 to today), 240 pages of Walrus, and the change history of the public repositories named below. "Created" is the date GitHub's server gives a repository.

## 1. The owner's projects

| Date | Project | What it says |
|---|---|---|
| **2025-02-12** | **Sui Aether** ([repository](https://github.com/RebornBeat/Sui-Aether-Legacy), created 2025-02-13 03:20 UTC), commit `0cb6a3df51` | "core enhancements to the Sui blockchain, bringing **private objects** which surpasses Monero privacy" |
| **2025-02-13** | Sui Aether, commit `410539d4ff` | "**Object-First Consensus with Proof of Uncorruption (PoU)**"; "**Fully Private Smart Contracts**" run in decentralized TEEs; "Encrypted transactions remain private while being verifiable by the network"; "**Confidential NFTs**: Encrypted NFT metadata that only authorized users can decrypt" |
| **2025-02-18** | **SuiStack0X** ([repository](https://github.com/RebornBeat/SuiStack0X), created 2025-02-18 15:13 UTC), commit `c917b88` (the text calls it SuiBase at first) | "TEE-secured platform for compute, edge delivery, indexing, and deployment" on Sui; "**Serverless functions and application backends**"; "Private function execution"; "Encrypted data remains protected even during processing"; AWS Nitro Enclaves; "**Walrus**: Native storage integration"; "Private content storage and delivery"; works with Sui Aether, Walrus and SuiNS |
| **2025-04-17** | **AEVOR** (repository created 2025-04-17), `87d416a` | First commit |
| 2025-04-20 | AEVOR whitepaper, `c2a5a30` | Privacy levels, private and hybrid contracts, selective disclosure, auditor access, time-based disclosure, permissioned and hybrid networks |
| 2025-06-17 | AEVOR README, `3e1ec17` | "object-level privacy policies that allow individual blockchain objects to specify granular privacy requirements" |
| 2025-06-29 | AEVOR whitepaper, `17eb21e` | Public and private pathways side by side |

## 2. Object-based privacy

| Date | Who | What was actually said |
|---|---|---|
| **12 Feb 2025** | **Sui Aether** | "bringing private objects" to the Sui blockchain |
| 27 Mar 2025 | Seal, [first public code](https://github.com/MystenLabs/seal) | Example: data stored "encrypted as a Sui object", which its owner can decrypt |
| 17 June 2025 | AEVOR README | "object-level privacy policies that allow individual blockchain objects to specify granular privacy requirements" |
| 5 Nov 2025 | [Sui blog](https://www.sui.io/blog/seal-programmable-access-control), the first mention found there | One line in a Seal post: "Portable encrypted objects that only the current owner can open" |
| 30 Dec 2025 | Sui on X, [reported](https://bitcoinist.com/sui-plans-private-transactions-for-2026/amp/) | Private transactions are coming in 2026 |
| 4 Feb 2026 | [Sui blog](https://www.sui.io/blog/from-apps-to-composable-systems) | First puts its "object-centric model" and "first-class privacy primitives" in one sentence |
| 14 May 2026 | [Sui blog](https://www.sui.io/blog/introducing-sui-spheres) | Sui Spheres: "hybrid private-public workflows" |
| 8 June 2026 | [Sui blog](https://www.sui.io/blog/confidential-transfers-public-beta) | Confidential transfers in public beta |

- The Sui blog first mentions it about four and a half months after AEVOR's README and almost nine months after Sui Aether, and only as one feature.
- In none of the 628 posts does privacy appear as a property of every object, with its own level, mixed within one transaction.
- **Where Sui's privacy runs: outside the chain.** Seal: "**offchain services** generating decryption keys", decryption "on the client-side" ([3 Apr 2025](https://mystenlabs.com/blog/mysten-labs-launches-seal-decentralized-secrets-management-on-testnet)). Nautilus is announced as "Verifiable **Offchain** Privacy" ([15 Apr 2025](https://blog.sui.io/nautilus-offchain-security-privacy-web3/)). Sui Aether and AEVOR put it into the chain's own execution.

## 3. SuiStack0X, Walrus and the "Sui Stack"

**What Walrus said about its sites at the time** (its [documentation](https://github.com/MystenLabs/walrus-docs) as of 18 Feb 2025):
- "Since they live on Walrus, these sites **cannot have a backend in the traditional sense**, and can be therefore considered '**static**' sites."
- "Walrus Sites are **fully publicly accessible** … developers *must not* store secret values within the sites."

| SuiStack0X, 18 Feb 2025 | Sui and Walrus | Date |
|---|---|---|
| TEE-secured computing for Sui, AWS Nitro | **Nautilus**: private computing in a TEE, AWS Nitro first ([post](https://blog.sui.io/nautilus-offchain-security-privacy-web3/)) | 15 Apr 2025, 56 days later |
| Private content on Walrus | **Seal** for private data on Walrus ([post](https://mystenlabs.com/blog/mysten-labs-launches-seal-decentralized-secrets-management-on-testnet)); Walrus documents it the next day; "From Public to Private" ([post](https://walrus.xyz/blog/seal-decentralized-storage-encryption/)) | 3 Apr, 4 Apr, 28 May 2025 |
| One stack for the Sui ecosystem: compute, delivery, index, deployment, with Walrus and SuiNS | "**the emergence of the Sui stack**: an integrated decentralized infrastructure comprising compute, storage, privacy, identity, and liquidity" ([post](https://www.sui.io/blog/basecamp-2025-dubai-stack-btcfi-ai)). First use of the name found | 7 May 2025, 78 days later |
| Computing next to Walrus storage | io.net: Walrus storage with distributed computing ([post](https://walrus.xyz/blog/io-net-partners-with-walrus-to-enable-decentralized-storage-and-compute-capability-for-ai-and-ml-applications/)); Walrus, Nautilus and Seal used together ([post](https://www.sui.io/blog/alkimi-fixing-the-broken-ad-ecosystem)) | 16 June, 6 Aug 2025 |
| Edge delivery of Walrus content | Walrus with Pipe Network, delivery from the network's edge ([post](https://walrus.xyz/blog/walrus-integrates-with-pipe-network-to-increase-bandwidth-and-reduce-latency-across-multiple-chains/)) | 4 Aug 2025 |
| | **Games:** LINE FRIENDS game on Walrus ([post](https://walrus.xyz/blog/line-friends-ai-minini-game/)); "encrypted in-game assets" ([post](https://walrus.xyz/blog/seal-decentralized-storage-encryption/)); Vendetta, "encrypted, trustless gameplay mechanics" with Seal and Walrus ([post](https://www.mystenlabs.com/blog/seal-mainnet-launch-privacy-access-control)) | 23 Apr, 28 May, 3 Sep 2025 |

☐ **Serverless on Walrus: no source found yet.** No Sui or Walrus post searched uses the word for its own service, and today's documentation still says "a Walrus Site serves static files only, so backends, databases, and server-side rendering are out of scope". To be added when a source is known.

## 4. Earlier Sui texts on record

| Date | What | Source |
|---|---|---|
| Dec 2023 to July 2024 | Test project for encrypted NFTs: "on-chain privacy for NFTs", content "exclusively accessible to the NFT owner"; the encryption itself is done "off-chain" | [encrypted-nft-poc](https://github.com/MystenLabs/encrypted-nft-poc) |
| 18 June 2024 | Walrus announcement: may host dapps, "enabling fully decentralized front- and back-ends on chain" | [Mysten Labs](https://www.mystenlabs.com/blog/announcing-walrus-a-decentralized-storage-and-data-availability-protocol) |
| 6 Feb 2025 | First version of the Seal programming library published | [npm](https://www.npmjs.com/package/@mysten/seal) |

## 5. Still to search
- ☐ Sui's and Walrus' posts on X, talks and videos, older versions of the Sui documentation
- ☐ Serverless and gaming on Walrus: the source the owner remembers
- ☐ Sui's draft specification of Confidential Transfers, the Seal white paper, patents
- ☐ For the owner's repositories: since when each was public
