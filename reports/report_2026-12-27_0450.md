# 🔥 AML Roaster Report
**2026-12-27 04:50 UTC** · Ethereum Mainnet · ETH $1,577.47
**Blocks:** 26719189 — 26719388 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26719189 to 26719388 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x4750bcfcc340aa4b31be7e71fa072716d28c29c5` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26719343-26719343 |

### 💬 What Happened
The sender’s wallet sent a packet of zero-value ETH to the Tornado Cash Router, which is like dropping a silent, empty envelope into a mailbox that hides who mailed it. Even though nothing moved, the transaction was still recorded as a direct hit on a known mixer service. The action happened in a single block, with the sender’s wallet active and holding a decent ETH balance.

### 🔥 The Roast
So the guy just hit the "Send 0 ETH" button on a mixer, because apparently he thinks a zero-eth deposit is a good way to make a bank feel like it’s losing money. Mixer_touch scored 100— that’s the rule that says, “Hey, you just deposited into a known anonymizing service.” mixer_contract_call gave 70, meaning he’s trying the fancy zero-value trick that might be a withdrawal relay or a secret vote. exchange_avoidance added 30 because he chose the secret tunnel over the public highway (no KYC). All together, a composite score of 200—like a perfect score on a test you didn’t even take.

### 🎯 Verdict & Next Steps
**The transaction’s composite score of 200 and associated mixer activity rules classify it as a CRITICAL risk, requiring immediate review.**

Flag the wallet for manual investigation, cross‑reference with internal watchlists, and monitor subsequent activity for repeat mixer patterns or attempts to re‑enter the blockchain with the same address.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1641 days |
| Total Transactions | 18006 |
| Current Balance | 40.380824 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
This transaction triggered the following AML rules: [mixer_touch] (direct deposit to Tornado Cash Router), [mixer_contract_call] (zero-value contract call to the same router), and [exchange_avoidance] (routing to a mixer instead of a regulated exchange). The sender’s wallet is active, has a high transaction count, and holds a significant ETH balance, indicating potential use of the mixer for obfuscation. The transaction occurred in a single block with no accompanying token transfers, further aligning with known mixer activity patterns. The composite score of 200 signals a high-risk indicator that merits manual review.

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x4af043aca08bbe1fa2ac78eb205ea353327aa5ce` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26719234-26719234 |

### 💬 What Happened
A wallet was caught interacting with Tornado Cash Router. Our engine flagged it at score 200.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 200)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 785 days |
| Total Transactions | 8499 |
| Current Balance | 1.422749 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**2 suspicious findings** detected across 2 unique wallets. Highest risk score: **200**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 0 |
| Wallets flagged | 2 |
| Suspicious value | 0.0000 ETH ($0) |
| Blocks scanned | 26719189 — 26719388 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 1 of 2 attempted analyses this run.
