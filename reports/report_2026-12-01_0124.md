# 🔥 AML Roaster Report
**2026-12-01 01:24 UTC** · Ethereum Mainnet · ETH $1,658.02
**Blocks:** 26531754 — 26531953 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26531754 to 26531953 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x66621c9432d5205c5f299b8aa5f3c88b6f399999` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26531781-26531781 |

### 💬 What Happened
A user sent a tiny, zero‑value amount of ETH to a known mixer service, which is like dropping a package into a slot that hides who sent it. The wallet was only 28 days old, had already made 121 transactions, and still holds a small balance of about 0.04 ETH. The single transaction was a direct deposit to Tornado Cash's router, followed by a zero‑value contract call that could be a withdrawal relay or a way to hide the transfer.

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their crypto. They sent a 0‑ETH tip to Tornado Cash (score 100 on mixer_touch), then did a fancy zero‑value call (70 on mixer_contract_call) like a magician pulling a rabbit out of a hat that never existed. And because they skipped the exchange to dodge KYC (30 on exchange_avoidance), it's as if they’re trying to avoid a polite conversation with a bank. CRITICAL (rule score 200)

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of mixer interaction, zero‑value contract call, and recent wallet activity triggers a high risk flag for potential illicit money movement.**

Flag the wallet for enhanced due diligence, request source of funds and transaction purpose, and monitor for subsequent activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 28 days |
| Total Transactions | 121 |
| Current Balance | 0.039711 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Rule [mixer_touch] triggered by a direct transfer to the Tornado Cash Router, indicating potential use of a known mixer. Rule [mixer_contract_call] triggered by a subsequent zero‑value contract call, suggestive of withdrawal or obfuscation activity. Rule [exchange_avoidance] triggered by routing funds away from a regulated exchange, implying avoidance of KYC controls. Transaction evidence: single zero‑value ETH transfer, wallet age 28 days, 121 total transactions, current balance 0.039711 ETH, last activity day 0.

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x5555555731006f71f121144534ca7c8799f66aa3` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26531754-26531754 |

### 💬 What Happened
The wallet sent a transaction that literally transferred zero ETH to the Tornado Cash router, which is a service that scrambles who owns the money. Think of it like dropping an empty envelope into a black box that then hides who dropped it. Even though nothing moved, the action itself raises red flags because the system knows this router is a mixer that people use to hide the trail of funds.

### 🔥 The Roast
Zero ETH? That's like showing up to a potluck with an empty plate and still bragging about your cooking. The sender got a 100-point hit on the mixer_touch rule (meaning they directly deposited into a known mixer), then a 70-point hit on mixer_contract_call (they called the mixer but didn’t actually send any money—like calling a pizza place and ordering a pizza you never eat). With a 30-point exchange_avoidance score, they’re avoiding the obvious exchange route, which is the crypto equivalent of taking a detour through a shady alley instead of the highway. Bottom line: it’s a classic “I have nothing to hide, but I want to hide where I came from” play, and the system’s laughing at how obvious it is.

### 🎯 Verdict & Next Steps
**CRITICAL – the transaction satisfies multiple high-risk mixer indicators, suggesting deliberate obfuscation of ownership.**

Flag the wallet for manual review, request additional KYC information from the owner, and monitor subsequent activity for any further suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1334 days |
| Total Transactions | 9237 |
| Current Balance | 23.162118 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
This transaction is flagged under [mixer_touch] with a score of 100 due to the direct deposit to the Tornado Cash Router, a known mixer service. Additionally, [mixer_contract_call] scored 70 for the zero-value contract call, indicating potential obfuscation or withdrawal relay activity. The [exchange_avoidance] rule added 30 points by routing funds through a mixer instead of a regulated exchange. The sender’s wallet has been active for 1334 days, with 9237 total transactions and a current balance of 23.162118 ETH, suggesting established activity but with recent zero-value interaction that raises suspicion.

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
| Blocks scanned | 26531754 — 26531953 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
