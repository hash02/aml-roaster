# 🔥 AML Roaster Report
**2026-12-08 01:31 UTC** · Ethereum Mainnet · ETH $1,432.81
**Blocks:** 26582036 — 26582235 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26582036 to 26582235 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x679c71482da5fc6d64b6bb319483843a011efc8b` |
| **Target** | Tornado Cash (0.1 ETH Pool) (`0x12d66f87a04a9e2207...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26582156-26582156 |

### 💬 What Happened
A user’s wallet sent a tiny, empty packet of ether (essentially nothing) into a privacy tool that scrambles who sent it, like dropping a postcard into a shredder that only shows the delivery address but hides the sender.

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their crypto: they slid a zero‑value slip into Tornado Cash’s 0.1 ETH pool (that’s the mixer_touch score of 100, meaning a direct deposit to a known mixer). Then they added a zero‑value contract call (mixer_contract_call 70) – like leaving a note that says “I’m not even going to give you anything, just to look fancy.” Finally, the whole thing scored 30 on exchange_avoidance – basically, they routed their funds away from a regulated exchange to dodge KYC, as if they thought the crypto world had a “no‑question‑asked” policy.

### 🎯 Verdict & Next Steps
**CRITICAL: The combination of mixer interaction, zero‑value contract call, and avoidance of regulated exchanges triggers high‑risk AML flags.**

Flag the sender wallet for manual review, request source‑of‑funds documentation, and monitor for further suspicious activity. If additional red flags appear, consider adding the address to the internal watchlist.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 2169 days |
| Total Transactions | 23 |
| Current Balance | 0.096868 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (0.1 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (0.1 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (0.1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Rule [mixer_touch]: Direct deposit to Tornado Cash (0.1 ETH Pool) identified. Rule [mixer_contract_call]: Zero‑value contract call to Tornado Cash, suggesting obfuscation or governance activity. Rule [exchange_avoidance]: Funds routed to a mixer instead of a legitimate exchange, indicating potential KYC/AML circumvention. Evidence includes a single transaction on block 26582156 with zero token transfers, 0 USD value, and a sender wallet age of 2169 days with recent activity.

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x679c71482da5fc6d64b6bb319483843a011efc8b` |
| **Target** | Tornado Cash (1 ETH Pool) (`0x47ce0c6ed5b0ce3d3a...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26582049-26582049 |

### 💬 What Happened
The sender just slid a tiny, invisible packet of ETH through a crypto mixer called Tornado Cash. Think of it like slipping a note into a mailbox that forwards it to a random stranger, so no one can track who started the chain. No actual money changed hands in this particular transaction—just a zero‑value call.

### 🔥 The Roast
So the wallet decided to take a trip to the 'anonymous lounge' and paid with a $0 bill. That’s like showing up to a fancy dinner and ordering the dessert menu but never eating anything. The mixer touch score of 100 means it hit the exact spot where regulators say, ‘Yikes, that’s a known privacy tool.’ The contract call hit 70, proving it wasn’t just a one‑off slip; it’s probably a regular commuter to the mixer’s back door. And the 30 for exchange avoidance? That’s the wallet saying, ‘Who needs a bank when you can hide in the dark corners of the blockchain?’

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of mixer usage, zero‑value contract calls, and avoidance of regulated exchanges signals a high‑risk activity pattern.**

Flag the sender wallet for manual review and consider cross‑checking with other transactions for potential layering. If further suspicious activity emerges, initiate a formal SAR filing.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 2169 days |
| Total Transactions | 23 |
| Current Balance | 0.096868 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (1 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (1 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction is flagged under Rule [mixer_touch] (score: 100) for a direct deposit to the Tornado Cash 1 ETH Pool, a known mixer. Rule [mixer_contract_call] (score: 70) indicates a zero‑value contract call to the same pool, suggesting potential use of a withdrawal relay or governance vote that may obscure origin. Rule [exchange_avoidance] (score: 30) reflects routing of funds to a mixer instead of a regulated exchange, thereby evading standard KYC/AML controls. The composite score of 200 warrants a high‑risk classification.

</details>

---

## Finding #3: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x565a01d001256cc83c984866dc7e3758111d66ad` |
| **Target** | Tornado Cash (0.1 ETH Pool) (`0x12d66f87a04a9e2207...`) |
| **Activity** | **2** txs totaling **0.1000 ETH** ($143) |
| **Blocks** | 26582226-26582233 |

### 💬 What Happened
A brand‑new wallet just sent 0.1 ETH straight into a crypto mixer called Tornado Cash. Think of it like dropping a $143 package into a secret box that then spits it out elsewhere so no one can trace where it came from. The wallet had only two transactions and was created the same day it made this move, so it looks very fresh and suspicious.

### 🔥 The Roast
Looks like this wallet’s idea of a good time is playing hide‑and‑seek with a mixer. The engine gave it a 130, which is higher than a normal coffee order. It scored 100 on [mixer_touch] (meaning it touched a known mixer) and 30 on [exchange_avoidance] (meaning it avoided a regulated exchange). If the wallet had a face, it would probably be a very young, anonymous teenager.

### 🎯 Verdict & Next Steps
**HIGH — the transaction matches known mixer activity and avoids regulated exchanges, producing a composite score above the high‑risk threshold.**

Flag the wallet for manual review, verify the source of the funds and the destination of the mixed output, and consider adding it to the watchlist for future monitoring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000136 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (0.1 ETH Pool) — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (0.1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The wallet (0x565a01d001256cc83c984866dc7e3758111d66ad) was created on the same day it performed two transactions totaling 0.1000 ETH ($143). It deposited the entire amount into the 0.1 ETH pool of Tornado Cash, a known mixer, triggering Rule [mixer_touch] with a score of 100. Additionally, the wallet bypassed any regulated exchange, fulfilling Rule [exchange_avoidance] with a score of 30. The composite score of 130 exceeds the threshold for a high‑risk flag, warranting further investigation.

</details>

---

## Finding #4: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x77660dd81053c375f8ca1527cd8a90f4b69408f4` |
| **Target** | Tornado Cash (0.1 ETH Pool) (`0x12d66f87a04a9e2207...`) |
| **Activity** | **2** txs totaling **0.1000 ETH** ($143) |
| **Blocks** | 26582202-26582223 |

### 💬 What Happened
A brand‑new wallet just dropped 0.1 ETH into Tornado Cash's 0.1 ETH pool. The transaction looks like someone anonymously slipped a small amount into a mixing service, which hides the trail. Think of it as tossing a coin into a black box that rewires it before giving it back, so no one knows who started with it.

### 🔥 The Roast
This new wallet is so fresh it hasn't even had a birthday yet, yet it's already doing the "mixer_touch" dance (meaning it touched Tornado Cash, a known mixer, and got a 100‑point hit). To avoid the pesky "exchange_avoidance" rule (meaning the user is steering funds away from regulated exchanges that would ask for ID), it got a 30‑point bonus. The total score of 130 is higher than most people get at a casino. Basically, it's like a kid in a candy store buying a lottery ticket to avoid paying taxes. This transaction is a red flag hotter than a sauna in a snowstorm.

### 🎯 Verdict & Next Steps
**HIGH — the transaction triggers both mixer and exchange avoidance rules, indicating a high likelihood of source obfuscation.**

Flag the transaction for enhanced due diligence. Conduct a manual review of the source of funds and any related wallet activity, and consider reporting to the compliance team for possible further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 3 |
| Current Balance | 0.000145 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (0.1 ETH Pool) — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (0.1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
HIGH (rule score 130) Rule [mixer_touch] (score: 100) was triggered by a direct deposit to the Tornado Cash 0.1 ETH Pool, a recognized mixer used to obfuscate source and destination of funds. Rule [exchange_avoidance] (score: 30) was triggered by routing funds to a mixer instead of a regulated exchange, indicating an attempt to circumvent KYC/AML controls. The wallet is brand‑new with only three transactions and a current balance of 0.000145 ETH, raising suspicion of a potential structuring or layering activity.

</details>

---

## Finding #5: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0xc3e7430c968fc591c74abab847b0e09f40b592be` |
| **Target** | Tornado Cash (0.1 ETH Pool) (`0x12d66f87a04a9e2207...`) |
| **Activity** | **2** txs totaling **0.1000 ETH** ($143) |
| **Blocks** | 26582196-26582198 |

### 💬 What Happened
A brand‑new wallet just sent 0.1 ETH to a service that mixes coins to hide their trail. Imagine dropping a parcel into a black box that re‑packages it before sending it elsewhere; that’s what a mixer does. The wallet only made three tiny transactions before this big move, so it’s basically brand new with no history.

### 🔥 The Roast
The wallet just hit a known mixer (score 100), which is like a shady laundromat for coins—no one knows who washed it. HIGH (rule score 130) It even avoided the obvious exchange route (score 30), steering clear of KYC controls like a cat dodging a bath. Bottom line: this is a red flag, not a green light.

### 🎯 Verdict & Next Steps
**HIGH – the combination of a new wallet, a direct deposit to a known mixer, and avoidance of exchanges signals a high likelihood of attempts to obscure the source of funds.**

HIGH (rule score 130) Consider placing a temporary hold on the wallet if further suspicious activity is detected.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 3 |
| Current Balance | 0.018594 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (0.1 ETH Pool) — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (0.1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Rule [mixer_touch] triggered with a score of 100 due to direct deposit to Tornado Cash (0.1 ETH Pool), a known mixer service. Rule [exchange_avoidance] scored 30 because the funds bypassed legitimate exchange channels, indicating KYC/AML avoidance. The sender wallet is new (0 days), has only three total transactions, and sent the full 0.1 ETH in a single block, which is consistent with typical mixer usage patterns. The transaction to Tornado Cash falls within a block range (26582196-26582198) and has no token transfers, reinforcing the pattern.

</details>

---

## Scan Summary

**5 suspicious findings** detected across 4 unique wallets. Highest risk score: **200**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 3 |
| Wallets flagged | 4 |
| Suspicious value | 0.3000 ETH ($430) |
| Blocks scanned | 26582036 — 26582235 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
