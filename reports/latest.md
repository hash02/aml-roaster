# 🔥 AML Roaster Report
**2026-12-23 05:13 UTC** · Ethereum Mainnet · ETH $1,519.06
**Blocks:** 26690732 — 26690931 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26690732 to 26690931 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xd04e9f0945dea8373d882c730e2c93a74b591796` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26690747-26690747 |

### 💬 What Happened
The sender sent a tiny, invisible packet of ETH straight into the Tornado Cash router. Think of it like dropping a note into a black box that rewrites who wrote it, but there was nothing in the note to begin with, so it’s just a zero‑value shuffle.

### 🔥 The Roast
So someone just decided to play hide‑and‑seek with their 5 ETH, but only the empty hand. They hit the mixer like it’s a slot machine, but the payout was a phantom. Mixer_touch scored 100, because the router is the ‘Tornado’ that turns your coins into a storm of anonymity. mixer_contract_call got 70 because the transaction is a zero‑value call—maybe a vote, maybe a prank. exchange_avoidance is 30, because instead of dropping the coins at a legit exchange, they chose the ‘no‑KYC’ party. CRITICAL (rule score 200)

### 🎯 Verdict & Next Steps
**CRITICAL – The transaction exhibits a high‑risk mixer pattern with zero value, warranting urgent manual review.**

Flag the sender and receiver addresses for manual investigation, trace downstream flows, and monitor for subsequent high‑value movements or re‑entrance into exchanges.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1289 days |
| Total Transactions | 8702 |
| Current Balance | 5.161371 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Transaction from address 0xd04e9f0945dea8373d882c730e2c93a74b591796 to address 0xd90e2f925da726b50c4ed8d0fb90ad053324f31b (Tornado Cash Router) on block 26690747. The transfer was a zero‑value ETH transaction, indicating a contract call with no token movement. The sender’s wallet has 8702 past transactions, 1289 days of age, and an active balance of 5.161371 ETH, with no inactivity period. AML engine flagged the activity under rule names [mixer_touch] (score 100), [mixer_contract_call] (score 70), and [exchange_avoidance] (score 30), resulting in a composite score of 200. CRITICAL (rule score 200)

</details>

---

## Scan Summary

**1 suspicious finding** detected across 1 unique wallet. Highest risk score: **200**.

| | |
|---|---|
| 🔴 CRITICAL | 1 |
| 🟠 HIGH | 0 |
| Wallets flagged | 1 |
| Suspicious value | 0.0000 ETH ($0) |
| Blocks scanned | 26690732 — 26690931 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
