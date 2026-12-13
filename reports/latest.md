# 🔥 AML Roaster Report
**2026-12-13 12:14 UTC** · Ethereum Mainnet · ETH $1,470.78
**Blocks:** 26621066 — 26621265 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26621066 to 26621265 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x03392600086874456e08d2bac104380bcdebcfc0` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26621130-26621130 |

### 💬 What Happened
The sender’s wallet sent a tiny, zero‑eth transaction to the Tornado Cash router, a known crypto mixer that scrambles who owns the money, much like dropping a package into a slot that hides the sender’s identity. The wallet is active, has a decent balance, and just used the mixer in a single block.

### 🔥 The Roast
Looks like wallet 0x033926… decided to play hide‑and‑seek with a zero‑eth deposit into Tornado Cash. 100 points for the mixer touch (meaning a direct deposit to a known mixer), 70 for the zero‑value contract call—like ordering a pizza and then not paying for it. The engine gave it a 200 composite score, higher than my coffee budget for the week. If you wanted to avoid KYC, you’d need to throw a party at the exchange instead of using the mixer. The only thing worse than a zero‑eth deposit is a zero‑eth explanation.

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score and multiple mixer‑related flags indicate significant risk of illicit activity.**

Flag the transaction for manual review by the AML team and request additional context on the sender’s transaction history to assess potential links to illicit activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1296 days |
| Total Transactions | 5470 |
| Current Balance | 0.715053 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Rule [mixer_touch] (direct deposit to a known mixer) triggered with a score of 100, as the transaction was sent directly to the Tornado Cash router. Rule [mixer_contract_call] (zero‑value contract call to the mixer) added 70 points, indicating a likely withdrawal relay or obfuscation attempt. Rule [exchange_avoidance] (routing funds away from a regulated exchange) contributed 30 points, reflecting the sender’s avoidance of KYC controls. CRITICAL (rule score 200)

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xc7f8278721c86ea7a5b5a08ce47359a1f6601c8d` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26621126-26621129 |

### 💬 What Happened
The sender sent a very small amount of ETH to a service called Tornado Cash, which is like dropping a package into a secret mailbox that hides who actually sent it. The transaction was a zero‑value call, meaning nothing actually moved, but the address still interacted with the mixer. In plain terms, it’s like someone waving at a secret door that could let money slip through without anyone knowing who’s behind it.

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their crypto. They hit a mixer (think of a blender for money) and then sent a zero‑value contract call, which is basically shouting into a void—no one heard anything but the mixer did. The exchange avoidance flag shows they’re trying to dodge the usual ‘know‑your‑customer’ checkpoints—like trying to skip the line at the bank by walking through a secret door. Bottom line: they’re trying to make their money disappear faster than a magician’s rabbit, and we’re not buying the illusion.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of mixer touch, zero‑value contract call, and exchange avoidance triggers a high‑risk flag.**

Flag this transaction for manual compliance review, investigate the source and potential destination of the funds, and monitor the wallet for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 327 days |
| Total Transactions | 1568 |
| Current Balance | 0.103099 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction triggered Rule [mixer_touch] (direct deposit to Tornado Cash Router – a known mixer) with a score of 100, indicating a high risk of obfuscation. Rule [mixer_contract_call] (zero‑value contract call to Tornado Cash Router) added 70 points, suggesting potential withdrawal relay or governance vote activity. Rule [exchange_avoidance] (routing funds to a mixer instead of a regulated exchange) added 30 points, reflecting an attempt to avoid KYC/AML controls. Composite score of 200 signals a critical risk pattern requiring compliance review.

</details>

---

## Finding #3: CRITICAL — Score 160

| | |
|---|---|
| **Sender** | `0xfcc0c9335d978a9f52d4e6ff6ad648cf0b11e5f5` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **10.0000 ETH** ($14,708) |
| **Blocks** | 26621213-26621213 |

### 💬 What Happened
The sender moved 10 ETH, about $14,700, straight into the Tornado Cash router, which is a service that mixes coins to hide their trail. Think of it like dropping a package into a mailbox that never shows who mailed it. This was a one‑off, high‑value send from a wallet that was only 45 days old.

### 🔥 The Roast
So this guy just shot 10 ETH into a mixer (mixer_touch – literally sending money to a black hole that pretends to be a legitimate exchange). He also hit the high_value rule (30 points) because 10 ETH is a pretty hefty pizza bill. And he skipped the KYC checkpoint entirely, which is what exchange_avoidance (30 points) is all about. Basically, he tried to play hide‑and‑seek with his cash while the blockchain was watching. If you ever wonder how to lose a big pot of money without leaving a paper trail, just follow this guy’s playbook.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction combines a high-value transfer, direct mixer usage, and avoidance of regulated exchanges, raising significant layering risk.**

Flag the transaction for manual compliance review; request source of funds and transaction history; consider adding the sender to the watchlist pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 45 days |
| Total Transactions | 32 |
| Current Balance | 0.345028 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 160):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **high_value** (+30) — High-value transfer: 10.0000 ETH ($14,727)
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Transaction ID involves a direct transfer of 10.0000 ETH from wallet 0xfcc0c9335d978a9f52d4e6ff6ad648cf0b11e5f5 to the Tornado Cash Router 0xd90e2f925da726b50c4ed8d0fb90ad053324f31b in block 26621213. The sender wallet is 45 days old, has 32 prior transactions, a current balance of 0.345028 ETH, and was active yesterday. Composite AML score of 160 triggered by [mixer_touch] (100), [high_value] (30), and [exchange_avoidance] (30). This pattern indicates potential layering and avoidance of regulated exchanges, warranting further investigation.

</details>

---

## Scan Summary

**3 suspicious findings** detected across 3 unique wallets. Highest risk score: **200**.

| | |
|---|---|
| 🔴 CRITICAL | 3 |
| 🟠 HIGH | 0 |
| Wallets flagged | 3 |
| Suspicious value | 10.0000 ETH ($14,708) |
| Blocks scanned | 26621066 — 26621265 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
