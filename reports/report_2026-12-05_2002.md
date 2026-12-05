# 🔥 AML Roaster Report
**2026-12-05 20:01 UTC** · Ethereum Mainnet · ETH $1,309.98
**Blocks:** 26566033 — 26566232 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26566033 to 26566232 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x213cfeb89529efc2eae2a502d4a8253fe4ae76ef` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26566189-26566189 |

### 💬 What Happened
The wallet sent a tiny, invisible packet of ETH straight into Tornado Cash, a service that scrambles who owns the money. It didn’t move any actual coins, just triggered a function on the mixer’s smart contract, which is like sending a letter to a blackhole that pretends to be a mailbox. The sender’s account was active right then, so the activity happened today.

### 🔥 The Roast
Congrats, you just sent a zero‑ETH 'ghost' to Tornado Cash, the blockchain version of a secret Santa where nobody knows who gave the gift. The wallet, 552 days old (almost a year), is like a seasoned gamer who still thinks they can win without any upgrades. The 0 ETH transfer is a prank call to the mixer—like texting 'hi' but with no actual message. The engine scored 200 points: 100 for mixer_touch (a direct deposit to a known mixer), 70 for mixer_contract_call (a zero‑value smart‑contract call that could be a withdrawal relay or an obfuscation trick), and 30 for exchange_avoidance (routing funds to a mixer instead of a regulated exchange).

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 200)**

Flag the wallet for manual AML review and consider placing a temporary hold pending investigation. Notify the compliance team to monitor subsequent activity for further suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 552 days |
| Total Transactions | 5682 |
| Current Balance | 1.653730 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction triggered the mixer_touch rule (direct deposit to Tornado Cash Router), scoring 100. It also triggered mixer_contract_call rule (zero‑value contract call to the router) scoring 70, and exchange_avoidance rule (routing funds to a mixer instead of a regulated exchange) scoring 30. CRITICAL (rule score 200) CRITICAL (rule score 200)

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x7ff75b24b684a5c60ba042eb89303c8383ee3c27` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26566174-26566174 |

### 💬 What Happened
A brand‑new wallet (it was created today) sent a tiny, zero‑value Ethereum transaction to the Tornado Cash router, a service that hides who actually sent the money. It’s like dropping an empty pizza box into a black hole that later spits it out somewhere else, making it hard to trace where it came from or where it will go.

### 🔥 The Roast
Looks like this wallet just decided to play hide‑and‑seek with a zero‑eth pizza delivery to a mixer. The fact that it’s brand new and still has some ETH in it is like a kid with a toy car that just bought a toy house—there’s definitely something to check. Mixing services are the blockchain equivalent of a magician’s hat—everything disappears, but the audience still wonders who did the trick. The zero‑value contract call? Classic ‘I’m not actually sending money, but I’m still part of the party’ move. If this were a bank, we’d call it a suspicious “no‑transaction” deposit, which is exactly what our engine flagged.

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score of 200 from multiple mixer‑related rules indicates a significant risk pattern that warrants immediate human review.**

Flag the wallet for manual investigation, request additional transaction history and source‑of‑funds information, and monitor for subsequent activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.008339 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction was a direct deposit to the Tornado Cash Router, triggering the [mixer_touch] rule (score 100). The zero‑value contract call to the same address activated the [mixer_contract_call] rule (score 70), indicating potential withdrawal relay or obfuscation. Additionally, routing funds through a mixer instead of a regulated exchange engaged the [exchange_avoidance] rule (score 30). CRITICAL (rule score 200)

</details>

---

## Finding #3: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x03392600086874456e08d2bac104380bcdebcfc0` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26566106-26566106 |

### 💬 What Happened
A user sent a tiny, zero‑value ETH transaction to the Tornado Cash router, a tool used to mix and hide where money came from. Think of it like dropping a blank envelope into a mail slot that then scrambles the postmark—no one can see the original sender. The transaction was just a single block, so it’s a quick, silent tap.

### 🔥 The Roast
Looks like this wallet just decided to play hide‑and‑seek with its own money. Sending $0 to Tornado Cash is like paying a cashier with an empty envelope—nice try, but the cashier still knows you’re broke. The mixer_touch rule (score 100) flags that exact move, while mixer_contract_call (score 70) says the wallet also hit a smart‑contract button that probably didn't do anything useful. And exchange_avoidance (score 30) is the reminder that the user is skipping the normal, honest route to an exchange, as if they’re trying to avoid the friendly neighborhood KYC officer.

### 🎯 Verdict & Next Steps
**CRITICAL – the composite score of 200 and direct interaction with a known mixer indicates a high likelihood of obfuscation activity requiring immediate review.**

Flag the wallet for manual AML review, monitor future activity for any withdrawal or conversion of mixed funds, and consider placing a temporary hold pending investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1288 days |
| Total Transactions | 5333 |
| Current Balance | 0.738599 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction involved a direct deposit to the Tornado Cash router (Rule: mixer_touch), a zero‑value contract call to the same address (Rule: mixer_contract_call), and routing funds away from a legitimate exchange (Rule: exchange_avoidance). CRITICAL (rule score 200) CRITICAL (rule score 200) The sender’s wallet is active, with a balance of 0.738599 ETH and 5333 total transactions, suggesting ongoing potential for further suspicious activity.

</details>

---

## Scan Summary

**3 suspicious findings** detected across 3 unique wallets. Highest risk score: **200**.

| | |
|---|---|
| 🔴 CRITICAL | 3 |
| 🟠 HIGH | 0 |
| Wallets flagged | 3 |
| Suspicious value | 0.0000 ETH ($0) |
| Blocks scanned | 26566033 — 26566232 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
