# 🔥 AML Roaster Report
**2026-12-31 14:02 UTC** · Ethereum Mainnet · ETH $1,639.00
**Blocks:** 26750523 — 26750722 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26750523 to 26750722 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 330

| | |
|---|---|
| **Sender** | `0x4af043aca08bbe1fa2ac78eb205ea353327aa5ce` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26750670-26750702 |

### 💬 What Happened
The sender made three tiny, zero-value moves to a special mixing address, like dropping three paperclips into a black hole so no one can trace where the original mail came from. In plain terms, they’re using a crypto mixer to hide the trail of their money, even though nothing actually moved.

### 🔥 The Roast
So this guy decided to play hide-and-seek with his ETH, but he forgot the hiding spot was a secret club called Tornado Cash (meaning the address is a known crypto mixer). He sent three 0.0000 ETH packets—think of it like sending three invisible notes—to the mixer’s router. The mixer_touch rule (100 points) says, “Yep, you’re touching a known mixer.” The mixer_contract_call rule (70 points) flags the zero-value contract call, probably a sneaky withdrawal or a vote. Structuring (70 points) catches the identical tiny deposits—classic smurfing. Peel_chain_linear (60 points) sees the three similar deposits in a row—layering time! Exchange_avoidance (30 points) points out that instead of going to a regulated exchange, he’s routed through a shady mixer. Bottom line: he’s playing with a black box, and we’re not impressed.

### 🎯 Verdict & Next Steps
**CRITICAL – the combined mixer use, zero-value structuring, and peel-chain layering strongly suggest an attempt to conceal transaction origins.**

Flag the wallet for immediate manual review, request additional source-of-funds documentation, and consider blocking the address if further suspicious activity is detected.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 790 days |
| Total Transactions | 8613 |
| Current Balance | 1.410115 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (5 rules, composite score: 330):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The wallet performed three consecutive zero-value ETH transfers to the Tornado Cash router, triggering multiple AML engine rules: [mixer_touch] (100), [mixer_contract_call] (70), [structuring] (70), [peel_chain_linear] (60), and [exchange_avoidance] (30). The identical amounts and sequential pattern constitute textbook structuring and peel-chain layering, commonly associated with attempts to obfuscate transaction origins. The use of a known mixer further elevates the suspicious activity profile. This pattern warrants escalation to the compliance team for deeper source-of-funds investigation.

</details>

---

## Finding #2: CRITICAL — Score 330

| | |
|---|---|
| **Sender** | `0x0a5b2bf3ccfb44c1d22f07eed9553ecba752d4ad` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **4** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26750547-26750644 |

### 💬 What Happened
Four tiny, empty transactions (0 ETH each) were sent from a wallet that has been active for almost a year and still holds almost six ETH. The money went straight into Tornado Cash's router, a service that scrambles the source of funds, like putting a letter into a black box that hides who mailed it. CRITICAL (rule score 330)

### 🔥 The Roast
Looks like our friend decided to play a game of 'Who Can Send the Smallest Amount?' with a total of zero ETH, because obviously the real money is hidden somewhere else. The mixer_touch score of 100 says they literally dropped their wallet into the Tornado Cash black box, which is like giving your cash to a magician to make it disappear. The mixer_contract_call score of 70 means they called the router with a silent knock (no ETH), probably just to mess with the logs. Structuring at 70 shows they’re doing the classic 'smurfing' trick—four identical empty deposits in a row, like a bunch of identical socks in a pile to hide the real pattern. And the peel_chain_linear at 60 is the detective saying, 'Hey, you’re stacking these empty envelopes like a deck of cards, maybe to build a larger stack later.'

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of zero-value mixer deposits, structuring, and peel chain indicates a high probability of illicit layering activity.**

Flag the account for manual review, request source of funds and transaction intent, and implement enhanced monitoring of any future activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 552 days |
| Total Transactions | 12794 |
| Current Balance | 5.791851 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (5 rules, composite score: 330):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **structuring** (+70) — All 4 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 4 sequential similar deposits — layering pattern
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The wallet performed four sequential zero-value transactions to the Tornado Cash Router (Rule: mixer_touch), each with an identical amount of 0 ETH (Rule: structuring). Additionally, the transaction pattern exhibits a peel chain (Rule: peel_chain_linear), suggesting layering. The use of a known mixer and avoidance of a regulated exchange (Rule: exchange_avoidance) further increases suspicion. The combination of mixer_contract_call (score 70) indicates possible obfuscation or governance interaction. CRITICAL (rule score 330)

</details>

---

## Finding #3: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x0fc6731b73af78cc3a57aa72a2d5eeb9c885cec8` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.1000 ETH** ($164) |
| **Blocks** | 26750624-26750624 |

### 💬 What Happened
A new wallet sent 0.1 ETH (about $164) straight to a Tornado Cash router, which is like dropping a package into a box that hides who sent it. The sender’s account is brand new—just 5 days old—and already made a dozen transactions, so it looks like a quick move to disguise the money’s origin.

### 🔥 The Roast
So, this newbie wallet decided to play hide‑and‑seek with 0.1 ETH, sliding it into Tornado Cash’s router like a magician putting a coin into a hat. The engine gave it a 100 on the mixer_touch score (meaning it landed straight in the mixer’s black hole) and 30 on exchange_avoidance (so it skipped the shiny, regulated exchanges where people actually know who you are). Basically, the wallet is doing a classic ‘don’t want to be seen’ dance, and the system is yelling, ‘stop it, we see you!’

### 🎯 Verdict & Next Steps
**HIGH — the transaction meets multiple high-risk AML patterns, including direct mixer use and potential exchange avoidance.**

Flag this transaction for manual review, request additional source‑of‑funds information, and consider monitoring the sender’s wallet for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 5 days |
| Total Transactions | 13 |
| Current Balance | 0.369476 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Transaction of 0.1 ETH from address 0x0fc6731b73af78cc3a57aa72a2d5eeb9c885cec8 to Tornado Cash Router (0xd90e2f925da726b50c4ed8d0fb90ad053324f31b) on block 26750624 triggers multiple AML risk flags. The composite score of 130 is driven by [mixer_touch] (score 100) for direct mixer use and [exchange_avoidance] (score 30) for routing funds to a mixer instead of a regulated exchange. The sender’s wallet is only 5 days old, with 13 total transactions and a current balance of 0.369476 ETH, indicating a potentially suspicious new‑wallet activity pattern. HIGH (rule score 130)

</details>

---

## Scan Summary

**3 suspicious findings** detected across 3 unique wallets. Highest risk score: **330**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 1 |
| Wallets flagged | 3 |
| Suspicious value | 0.1000 ETH ($164) |
| Blocks scanned | 26750523 — 26750722 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
