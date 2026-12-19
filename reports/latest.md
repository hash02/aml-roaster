# 🔥 AML Roaster Report
**2026-12-19 04:22 UTC** · Ethereum Mainnet · ETH $1,557.91
**Blocks:** 26661786 — 26661985 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26661786 to 26661985 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 330

| | |
|---|---|
| **Sender** | `0x000000cd6521ed1a65fae0678ea15af4eead74fe` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **6** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26661865-26661961 |

### 💬 What Happened
The wallet sent six tiny, identical packets of nothing (zero ETH) into a special mixing service that scrambles who sent the money, like putting six identical envelopes into a slot that hides the sender’s name. Even though nothing was actually transferred, the pattern of the deposits looks like someone is trying to hide the origin of money in a very precise way.

### 🔥 The Roast
So this guy decided to play hide‑and‑seek with his ETH by dropping six identical zero‑value packets into a mixer. It’s like showing up to a party with six empty boxes and hoping nobody notices you’re the one bringing them. The mixer_touch rule hit 100 (meaning the wallet touched a known mixer), mixer_contract_call scored 70 (a zero‑value call to the router, probably a stealthy withdrawal), structuring also 70 (all the same amount, textbook smurfing), peel_chain_linear 60 (six in a row, like a conveyor belt of empty packets), and exchange_avoidance 30 (choosing the mixer over a legit exchange). Basically, he’s doing the “I have nothing, but I’m still a bad guy” routine.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of zero‑value mixer deposits, identical amounts, sequential pattern, and use of a known mixer signals a high likelihood of layering and structuring activity requiring immediate review.**

CRITICAL (rule score 330)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1378 days |
| Total Transactions | 7625 |
| Current Balance | 31.005486 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (5 rules, composite score: 330):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **structuring** (+70) — All 6 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 6 sequential similar deposits — layering pattern
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
This transaction exhibits several red‑flag patterns per AML rules: [mixer_touch] (score 100) for direct deposit to the Tornado Cash Router, a known mixer; [mixer_contract_call] (score 70) for a zero‑value contract call that may indicate a withdrawal relay; [structuring] (score 70) due to six identical zero‑value deposits, indicative of smurfing; [peel_chain_linear] (score 60) reflecting sequential layering; and [exchange_avoidance] (score 30) for routing funds to a mixer instead of a regulated exchange. The composite score of 330 places this activity in the high‑risk category for potential layering and structuring.

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x03392600086874456e08d2bac104380bcdebcfc0` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26661982-26661982 |

### 💬 What Happened
A wallet sent a tiny, zero‑value transaction to a privacy service called Tornado Cash, which is like dropping a note into a black box that scrambles who you are. The note never actually moved any money, but it still went through the mixer’s router, hiding the source of any future funds that might come out of it.

### 🔥 The Roast
So our friend 0x033926… decided to play hide and seek with a mixer. The first rule hit (mixer_touch, score 100) says the wallet touched the Tornado Cash router, a known privacy blackhole. Then we get a second hit (mixer_contract_call, score 70) – a zero‑value contract call, basically shouting into the void with no money. And the cherry on top: exchange_avoidance (score 30) – the wallet is skipping the normal exchange lane, probably to dodge KYC. In plain English, this wallet is basically saying, "I don’t care about being tracked, just send me to the privacy party!"

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 200 and multiple high‑risk mixer rule triggers warrant immediate manual review.**

Flag this transaction for AML review and monitor the wallet for future high‑value movements. If the wallet re‑enters the network with substantial funds, consider escalating to the compliance team for deeper investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1301 days |
| Total Transactions | 5534 |
| Current Balance | 0.710539 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule 3.1 (mixer_touch) due to a direct deposit to the Tornado Cash Router. Rule 3.2 (mixer_contract_call) is satisfied by a zero‑value contract call, indicating potential obfuscation or governance interaction. Rule 3.3 (exchange_avoidance) is flagged because the sender routed funds through a mixer rather than a regulated exchange. The sender wallet has high activity (5534 transactions) and is currently active, raising concerns about possible layering or anonymity-seeking behavior.

</details>

---

## Finding #3: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0xcd61b593b1e6540e19a126e19b072dc367327d39` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **2** txs totaling **2.0000 ETH** ($3,116) |
| **Blocks** | 26661833-26661859 |

### 💬 What Happened
A user sent 2 ETH, split into two equal parts, straight into a privacy service that scrambles who sent the money, like putting a package in a box and sending it to a drop box with no trace of the sender.

### 🔥 The Roast
Looks like the wallet decided to play hide‑and‑seek with the regulators by slipping 2 ETH into a mixer. That’s a 100‑point mixer_touch hit, meaning the engine is basically shouting, "Hey, you’re using a known privacy tool!" The 30‑point exchange_avoidance says the user is steering clear of any exchange that would ask for ID, which is like going to a secret club where you can’t show your ID. Bottom line: this is a red flag faster than a spam email.

### 🎯 Verdict & Next Steps
**HIGH — the combination of mixer usage and avoidance of regulated exchanges, along with a high composite score, indicates significant risk.**

Flag the transaction for manual review by the compliance team and request additional context on the source and intended use of the funds. Consider monitoring the wallet for future activity and cross‑checking against known suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 156 days |
| Total Transactions | 79 |
| Current Balance | 0.045543 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The account (0xcd61b593b1e6540e19a126e19b072dc367327d39) executed two transfers totaling 2 ETH directly to the Tornado Cash Router address (0xd90e2f925da726b50c4ed8d0fb90ad053324f31b) within blocks 26661833-26661859. This activity triggered the mixer_touch rule (score 100) due to direct deposit into a known mixer and the exchange_avoidance rule (score 30) because the funds bypassed any regulated exchange, avoiding KYC controls. The wallet has a relatively short age of 156 days, 79 prior transactions, and a current balance of 0.045543 ETH, with recent activity. HIGH (rule score 130)

</details>

---

## Scan Summary

**3 suspicious findings** detected across 3 unique wallets. Highest risk score: **330**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 1 |
| Wallets flagged | 3 |
| Suspicious value | 2.0000 ETH ($3,116) |
| Blocks scanned | 26661786 — 26661985 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
