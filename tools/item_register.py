#!/usr/bin/env python3
"""Rebuild docs/review/34_ITEM_REGISTER.md from CHECKLIST.md and the verdicts below.

Verdicts: LIVE (a started program reaches it), BUILT (exists and is tested, nothing started reaches it),
PART, NONE, DECIDED, DONE (removal, rename or test), DOC, DOC-PART, DOC-NONE.
Basis: C = checked in code in the 2026-12 review, R = the checklist's later milestone records it, M = as marked.
"""
import collections, pathlib, re
root = pathlib.Path(__file__).resolve().parent.parent
src = (root / "docs/review/CHECKLIST.md").read_text().split("\n")

REFS = {  # clause -> documents to read first
 "a": "guide 02.xx, 10.02b; WP 4.6", "b": "guide 02.xx; 29 §2.4", "c": "WP 7; guide c6, 3.06", "d": "21 §3-4; 19 §3; WP 9.2",
 "e": "guide 09.xx", "f": "16 F-B1; 01 B1; WP 5", "g": "11 §3; WP 5.3; guide 02.06b", "h": "guides 02.06, 02.06b; WP 5.2-5.3",
 "i": "22 §10; 28 §2; guide 09.07; WP 11", "j": "01 B9; index FA13b", "k": "WP 9; Tokenomics; index FA9", "l": "WP 10; index FA11",
 "m": "WP 7; guides 3.06, 10.30", "n": "WP 10; index FA11", "o": "guide testing/04; §0 R-11", "p": "ADD10; index FA13g", "q": "31 §3; guides 4.13, 4.19, q2-q5",
 "r": "guide 6.5b; 08 §5", "s": "09; 15 §1b; 01 B1-B2", "t": "26; 15 §1b; 01 B5", "u": "guides 02.03, 02.xx; 29 §2.4", "v": "guide 6.5a; 05; §17.185-190",
 "s6": "guides 3.05, 10.11c", "w": "33; 29 §1-2; guides 02.02c-02.08", "x": "23; 12; 17; BENCHMARK_LEDGER", "y": "24; WP 8; §17.201", "z": "25; 27; 28 §2; 05; guide 02.02b",
 "aa": "26; 30; 24; 33"}
RULE = {  # PoU design rule (33 §1) an item bears on
 "w4":"D3,D4","w5":"D2","w6":"D2,D3","w8":"D5","w9":"D5","w10":"D8","w12":"D5","w17":"D2,D3","w18":"D4","w20":"D5","w22":"D3","z1":"D1","z2":"D1","z3":"D1","z4":"D2",
 "z5":"D2,D11","z14":"D1","z17":"D10","v1":"D10","aa2":"D6","aa3":"D8","aa7":"D8","aa10":"D3,D6","x1":"D6","x2":"D6","x5":"D6","y1":"D6","y2":"D6","y3":"D6","y8":"D5","i6":"D5","i8":"D5","i9":"D10","i17":"D5","i18":"D10","z6":"D5,D10",
 "v3b":"D1","m11":"D1","u7":"D6"}
V = {}
def put(verdict, basis, why, ids):
    for i in ids.split(): V[i] = (verdict, basis, why)
put("LIVE","R","flow commitment bound into every sealed lane","a1 a2 a3 u1 u6 v7 v16 c5 r8")
put("DOC","R","whitepaper 4.6","a4")
put("DONE","R","duplicate compared, then deleted (§17.106, §17.183)","b1 b2 b3 u2 c3 c4 i1 w2 z13")
put("DONE","R","rename or removal done (m55)","u3 v8 v9 v10 v11 v12 s6")
put("NONE","C","module still present; removal or decision owed","c1 c2 e1 m4 r10 p1 p2")
put("BUILT","C","module exists; no started program calls it","c9 c10")
put("LIVE","R","interpreter reads and writes declared objects only (m79-m84)","c6 c7")
put("PART","R","capacity limit enforced; public/private heap isolation is not","c8")
put("NONE","C","no test asserts the full-path totals","d1")
put("NONE","C","`GasEstimator` still exported by aevor-vm","d2")
put("DECIDED","C","Bulletproofs only; groth16, halo2, plonk, stark and recursive verifiers always refuse","f1 f2 s4")
put("NONE","C","`mpc` protocols are empty structs","g1 g2 g3 z8")
put("BUILT","R","level added and enforced for TEE access; no multi-party enforcement","h1 r11")
put("BUILT","C","`SecretSharedOwnership` is tested and has no caller","h2 h6 h9 h10")
put("DOC","C","guides 02.06 and 02.06b exist","h11")
put("LIVE","R","canonical slasher used by the node","i2 i3 w3")
put("BUILT","C","`aevor-security` is used by no other crate","i4 i5 i6 i7 i8 i9 i10 i11 i17 i18 z6 y10")
put("BUILT","C","crate tested; used by no other crate","j1 j2 j3 k1 k2 k3 k4 k5 l5 n5 n6 n7 p4 z11")
put("PART","R","instruction set grew to a usable contract set (WU-26); not declared final","m3")
put("BUILT","C","`aevor-ir` lowers and runs reference contracts; no language produces it","m6 m7 m9")
put("NONE","R","Move compiler accepts anything and emits nothing (§17.202)","m5 m12")
put("LIVE","R","gas charged per instruction","m10")
put("DECIDED","R","recorded decision","m1 m2 m20 v13 y4 r12 s1 t11 aa5")
put("LIVE","C","faucet sends signed transfers (R-11); run against a live node","o1 o5 q22")
put("DONE","R","tests exist","o2 o6 o7 o8 o9 p7 p10 q9 q10 q14 q15 q17 q18 q19 i14 i15")
put("BUILT","R","collectors exist; no started program feeds them","p3 p6")
put("LIVE","R","served by `aevor-api` over REST, GraphQL, gRPC and WebSocket","q1 q2 q3 q4 q5 q7 q8 q16")
put("PART","C","checks exist, but no key can be registered and a keyless request passes the write check","q6")
put("NONE","R","module is an empty stub","q12 q13 q20")
put("DONE","R","implemented with equivalence tests (m63)","r4 r5 r6 r7 u4 w15")
put("PART","R","1 of 14 traits implemented","r3")
put("LIVE","R","in use","s5 s7 u7 x4 x8")
put("BUILT","C","store exists and is tested; the node keeps its own state","t1 t3 t4 t5 t6 t7 t8 t9 t10")
put("LIVE","C","the executor stores every object through it; survives restart","t2 t12")
put("BUILT","R","library only; `multi_tee` has no live caller","v1 v14 z17")
put("BUILT","C","module exists, not called","v2")
put("DECIDED","R","superseded or re-scoped, not needed (§17.185)","v3 v4 v5")
put("LIVE","R","wired into the executor or node (§17.188-190)","v3b v6 v6.1 v6.2 v6.3 v6.4 v6.5 v18")
put("LIVE","R","deploy, call and trace through the real node (WU-23)","s6.1 s6.2 s6.3 s6.4 s6.5 s6.6 s6.7 s6.8 s6.9 s6.10 s6.11 s6.12 s6.13 s6.14 s6.15")
put("BUILT","C","attestation gate tested; the network path never consults it","w5 z4")
put("DECIDED","C","security levels are information for dapps, never a consensus rule; showing them is P-2","w4 w18")
put("BUILT","C","`finalize_block` has no live caller and signs for the whole committee itself","w1 w6 w22")
put("NONE","C","blocked by the Tendermint patch, which is to be removed (P-3); design in `33` §8","w7 w8 w9 w11 w12 w17 w20 w21")
put("PART","C","scheduled set changes in every node's config; tested. No on-chain rotation","w10 w19")
put("PART","C","Noise-encrypted validator links and TLS for RPC; no QUIC or RDMA","y1")
put("LIVE","C","rounds run over `aevor-network`'s secure transport","aa2")
put("BUILT","C","module exists; the live path does not use it","y2 y3 y5 y6 y7 y8 y9 y11 y14 y16")
put("PART","C","runs in the ordinary process; inside hardware only if the whole node runs in a confidential VM","z1 z15")
put("LIVE","C","lanes are sealed with hardware evidence when present, simulation otherwise; never run on hardware","z2 z14 aa1")
put("LIVE","C","evidence verified in software for all five platforms; never run on real evidence","z3 z16 z21")
put("BUILT","R","policy types tested; not used on the network path","z5")
put("LIVE","R","shared crypto layering and pinned root","z10")
put("LIVE","R","registration and allocation only (§17.209)","z12 z18 z27")
put("PART","R","bytecode instructions exist; no language reaches them","z7")
put("LIVE","R","slot limiter and deterministic context on the execution path","z19")
put("BUILT","R","library tests only","z20")
put("PART","C","lane verification is spread by platform on the live path; state sharding is not","aa3 aa7")
put("PART","C","four processes on one machine agree, lose one and recover; not multi-machine","aa10")
put("BUILT","C","`open_on_subnet` tested; a started node cannot select a subnet","aa9")
# Second pass, 2026-12-24: every row that still carried its old mark, checked in code.
put("NONE","C","`aevor-zk` range proofs have no caller in the transaction path","f3")
put("NONE","C","needs the MPC protocols, which are empty structs","g4 g5 g6 g7 g8 g9 g10 h3 h4 h5 h7 h8 k8 k15")
put("NONE","C","`aevor-security` has no live caller, so there is one live authentication surface (`aevor-api`)","i12 r14")
put("BUILT","C","unit tests in `aevor-security` only; validator links and RPC have their own limits","i13 i16")
put("NONE","C","registry is a name map, not owned objects","j4")
put("NONE","C","owner decision","j5 l4")
put("NONE","C","no tests; the module holds types only","j6 j7 k10 k11 o3 p8 p9 y13 q11")
put("NONE","C","one or two functions, no tests","k9 o4")
put("BUILT","C","unit tests in `aevor-ns`; no node serves names","j8 j9 j10")
put("NONE","C","no test and no multi-network registry","j11")
put("NONE","C","nothing executes a passed proposal","k6 k7 k16 k17")
put("BUILT","C","unit tests in `aevor-governance`; no chain integration","k12 k13 k14")
put("NONE","C","bridge is used by no other crate","l1 l2 l3 l10 l11 z9")
put("BUILT","C","unit tests in `aevor-bridge`; no chain connection","l6 l7 l8 l9")
put("PART","C","levels and TEE use are enforced at run time; the fifth level has no share protocol","m8")
put("PART","C","the interpreter is deterministic and tested; never run on two TEE platforms","m11")
put("NONE","C","no such front end exists","m13 m14 m15 m16 m17 m18 m19 m21 m22 m23 m24 m25 m26")
put("NONE","C","no adapter in `aevor-bridge` (one mention of Solana in a test)","n1 n2 n3 n4 n9")
put("PART","C","EVM, UTXO and Move modules only","n8")
put("NONE","C","external project","n10")
put("NONE","C","the node exposes no metrics","p5 p12 p13")
put("BUILT","C","tested in `aevor-metrics`, fed by nothing","p14")
put("NONE","C","neither side is live, so no overlap to settle yet","p11 r13 w14 y12")
put("NONE","C","no crate outside `aevor-core` uses its error type","r1 r2")
put("NONE","C","core types unused by the engine","r9")
put("NONE","C","tidy-up; no behaviour depends on it","s2 s3 u5 w16")
put("BUILT","C","unit tests in `aevor-storage`; the node does not use the store","t13 t15 t16 t17 t18")
put("DONE","C","`sparse_merkle_backend_reproduces_state_and_proves_in_engine`","t14")
put("PART","C","the interpreter refuses confidential objects outside TEE mode, tested; `privacy_boundaries` unused","v15")
put("DONE","C","TEE slot limiter has a concurrency test","v17")
put("LIVE","C","layered and shared","w13")
put("NONE","C","needs multi-core hardware","x1 x2 x3 x5 x6 x7 aa4 aa6")
put("BUILT","C","unit tests in `aevor-network`; peers come from the config file","y15 y17")
put("NONE","C","allocation only; nothing runs, bills or meshes a service","z23 z24 z25 z26")
put("PART","C","a light node checks a proof against a trusted root; no sync","aa8")
put("DOC-NONE","C","","d3 e2 g11 k18 l12 m27 p15 q21 t19 v19 y18 z22 aa11")
put("DOC-PART","C","","h12 u8 w23")
put("DECIDED","C","a note, not work","w24")
# The software TEE takes the hardware path.
put("LIVE","C","one path for every platform: evidence, code list, declared platform (`33` §2 D1); never run on hardware","z2 z14 aa1 z3 z16 z21")
put("PART","C","accepted code, platforms and trust roots are set by the `[tee]` config; the consensus gate's own policy is unused","z5")
DOCS = {"2.06":"02.06","2.06b":"02.06b","3.02":"3.02","4.13":"4.13","4.19":"4.19","5.04":"5.04","5.08":"5.08","5.11":"5.11","10.21":"10.21","2.xx":"02.xx","10.02b":"10.02b",
 "1.04":"testing/04","1.05":"testing/04","5.05":"testing/03"}
files = [p.name for p in (root / "docs/guides").rglob("*.md")]
def doc_state(num, mark):
    n = num.replace("ADD-", "")
    cand = [f for f in files if re.match(rf"0?{re.escape(num)}-", f)]
    if num in ("3.06",): return "DOC-NONE", "guide 3.06 covers the contract environment, a different subject"
    if cand: return "DOC", cand[0]
    if num in DOCS and "testing" in DOCS[num]: return "DOC-PART", f"tester guide `{DOCS[num]}.md`"
    if "☑" in mark: return "DOC", "covered by another guide (see row)"
    if "◐" in mark: return "DOC-PART", "covered in part by another guide (see row)"
    return "DOC-NONE", ""
PART_REF = {"1":"06; 32; guides/testing","2":"WP 3-4; 29; guides part02","3":"WP 7; guides part03","4":"31; guides part04","5":"30; 05; guides part05","6":"05; 25; 27; 28","7":"18; 19; WP 12",
 "8":"19-21; Tokenomics; WP 9","9":"22 §10; 28; guides part09","10":"29; WP; guides part10","11":"LAUNCH_GUIDE; WP 10; 18"}

rows, docs, sec = [], [], ""
clause = None
for n, line in enumerate(src, 1):
    if line.startswith("## "): sec = line
    m = re.match(r"### \((\w[\w.\-]*)\)", line)
    if m: clause = m.group(1)
    cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("|") else []
    if "§15.1" in sec and len(cells) >= 5 and re.fullmatch(r"(s6\.\d+|v6\.\d|v3b|[a-z]{1,2}\d+)", cells[0]):
        i = cells[0]; key = "s6" if i.startswith("s6.") else re.match(r"[a-z]+", i).group(0)
        if i in V: verdict, basis, why = V[i]
        else:
            mark = cells[2] if cells[2] != "—" else cells[3] if cells[3] != "—" else cells[4]
            isdoc = cells[2] == "—" and cells[3] == "—"
            verdict = ("DOC" if isdoc else "DONE") if "☑" in mark else ("DOC-PART" if isdoc else "PART") if "◐" in mark else ("DOC-NONE" if isdoc else "NONE")
            basis, why = "M", ""
        rows.append((i, re.sub(r"[*]+", "", cells[1])[:78], verdict, basis, why, REFS.get(key, "29"), RULE.get(i, "")))
    if line.startswith("## §16.") or "§16." in sec[:8]:
        if len(cells) >= 3 and re.match(r"(\*\*)?(\d+\.[\dx]+[a-c]?|ADD-\d+)", cells[0]) and "§16.12" not in sec:
            num = cells[0].strip("*").split("–")[0].split("—")[0].strip()
            mark = cells[-1] if num.startswith("ADD") else cells[3] if len(cells) > 3 else ""
            st, why = doc_state(num, mark)
            docs.append((cells[0].strip("*"), re.sub(r"[*]+", "", cells[1])[:78], st, why, PART_REF.get(num.split(".")[0], "29; PROMPTS")))
gaps = [
 ("G-01","Oracle network","NONE","nothing exists","WP 6.4; LAUNCH_GUIDE; index FA12"),("G-02","Agentic transaction layer","NONE","nothing exists","LAUNCH_GUIDE; index FA12"),
 ("G-03","Cross-chain TEE access layer","NONE","nothing exists","WP 10; index FA11"),("G-04","SDKs in five languages","NONE","Rust client library only","31; index FA6"),
 ("G-05","Hardware wallet","NONE","","32 §6"),("G-06","Property testing","NONE","","guide 09.00"),("G-07","Published test vectors","NONE","","index FA13c"),
 ("G-08","Version negotiation","PART","rules version is attested; no negotiation or deprecation","21 §2.3"),("G-09","Validator failover without double signing","PART","vote journal prevents double votes after a restart; no failover","33 §4.2"),
 ("G-10","Subnet SLA measurement","NONE","","18"),("G-11","Vesting","NONE","","Tokenomics"),("G-12","Attestation provisioning","NONE","","25; 27"),("G-13","Platform migration","NONE","","28 §2.4"),
 ("G-14","Archive and RPC node mode","NONE","mode is parsed; behaviour is the same as full","30"),("G-15","dApp suite","NONE","","LAUNCH_GUIDE; 18"),
 ("G-16","TEE and CPU acceleration","BUILT","detection only, no caller","23 §4"),("G-17","Audit of review documents 00-28","DONE","read in full in the 2026-12 review","this file"),
 ("G-18","Value transfer","LIVE","R-11","22 §7; 29 §1.4"),("G-19","Disclosure authorisation","DONE","§17.138","WP 5"),("G-20","Two attestation mechanisms","PART","flow commitment merged; the PoU gate still expects the other type","33 §2 D2"),
 ("G-21","Program deployment","LIVE","WU-23","guides 3.05, 10.11c"),("G-22","VM jit, stdlib, privacy modules","BUILT","no caller; removal of `privacy` recommended","guide 09.xx"),("G-23","Latency-based peer choice","BUILT","§17.201; no live caller","WP 8")]
out = ["# 34 — Item register (2026-12 review)", "",
"One verdict per itemised checklist row. It replaces the marks in CHECKLIST §7, §15 and §16 where they differ;",
"`§0` holds the current work list. Rebuild with `python3 tools/item_register.py`.", "",
"**Verdict:** LIVE a started program reaches it · BUILT exists and is tested, nothing started reaches it · PART · NONE ·",
"DECIDED · DONE (removal, rename, test) · DOC / DOC-PART / DOC-NONE.",
"**Basis:** C checked in code in this review · R from the checklist's later milestone records and passing tests, not",
"re-demonstrated · M as marked in the original table, not re-checked. **Rule:** the PoU rule in `33` §1 it bears on.",
"**Read first:** numbers are `docs/review/NN_*`; WP is the whitepaper; index is `docs/mainnet/00b`.", ""]
c = collections.Counter(r[2] for r in rows); b = collections.Counter(r[3] for r in rows); dc = collections.Counter(d[2] for d in docs)
out += [f"**Capability rows: {len(rows)}** — " + " · ".join(f"{k} {v}" for k, v in c.most_common()) + ".",
        f"Basis: C {b['C']} · R {b['R']} · M {b['M']}.",
        f"**Document rows: {len(docs)}** — " + " · ".join(f"{k} {v}" for k, v in dc.most_common()) + ".", "",
        "## Capabilities", "", "| Item | What | Verdict | Basis | Finding | Read first | Rule |", "|---|---|---|---|---|---|---|"]
out += ["| " + " | ".join(x.replace("|", "/") for x in r) + " |" for r in rows]
out += ["", "## Gaps found earlier", "", "| Item | What | Verdict | Finding | Read first |", "|---|---|---|---|---|"] + ["| " + " | ".join(g) + " |" for g in gaps]
out += ["", "## Documents", "", "| Item | Document | Verdict | Where | Distil from |", "|---|---|---|---|---|"] + ["| " + " | ".join(x.replace("|", "/") for x in d) + " |" for d in docs]
(root / "docs/review/34_ITEM_REGISTER.md").write_text("\n".join(out) + "\n")
print(len(rows), dict(c), dict(b)); print(len(docs), dict(dc)); print("verdicts naming no row:", sorted(set(V) - {r[0] for r in rows}))
