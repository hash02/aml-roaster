# 🔥 AML Roaster Report
**2026-12-17 05:01 UTC** · Ethereum Mainnet · ETH $1,395.39
**Blocks:** 26647630 — 26647829 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26647630 to 26647829 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x213cfeb89529efc2eae2a502d4a8253fe4ae76ef` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26647780-26647780 |

### 💬 What Happened
A user sent a tiny, zero-dollar amount of ETH to a well-known mixer service called Tornado Cash. The transaction was a simple contract call that didn’t move any money but likely used the mixer to hide the source. It’s like dropping a note into a mailbox that instantly forwards it to a secret location, making it hard to see who actually sent it.

### 🔥 The Roast
Looks like someone tried to hide their money by sending a ghost ETH to a mixer – a zero-dollar drop that’s as useful as a broken vending machine. The address 0x213cfeb… just shoved the funds into the Tornado Cash Router, scoring a 100 on the mixer_touch (meaning they hit the mixer’s front door). Then, to keep the mystery alive, they made a zero-value contract call, getting a 70 on mixer_contract_call (like a prank call to the mixer that costs nothing). Finally, they avoided the normal KYC-friendly exchanges with a 30 on exchange_avoidance, because who needs a bank when you can just vanish into the ether? Bottom line: they’re trying to be as anonymous as a celebrity at a costume party, but the crypto detectives are not impressed.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of direct mixer engagement, zero-value contract interaction, and avoidance of regulated exchanges signals a high probability of illicit layering or anonymity exploitation, necessitating immediate human review.**

Flag the wallet for manual investigation, trace subsequent transactions for downstream recipients, and add the address to a watchlist for ongoing monitoring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 563 days |
| Total Transactions | 5880 |
| Current Balance | 3.309453 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
This transaction demonstrates direct engagement with a known mixer (Rule: [mixer_touch] score 100), a zero-value contract call to the same mixer (Rule: [mixer_contract_call] score 70), and avoidance of regulated exchanges (Rule: [exchange_avoidance] score 30). The sender’s address, 0x213cfeb89529efc2eae2a502d4a8253fe4ae76ef, has a wallet age of 563 days and a recent activity timestamp, indicating active use. The transaction was executed on block 26647780 and involved no token transfers, suggesting potential layering or obfuscation techniques. Given the combination of these high-risk patterns, the activity warrants further human review under AML compliance protocols.

</details>

---

## Finding #2: CRITICAL — Score 160

| | |
|---|---|
| **Sender** | `0x60b8fd3123a04e6f16e2b502f045d8950a030a53` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **10.0000 ETH** ($13,954) |
| **Blocks** | 26647643-26647643 |

### 💬 What Happened
A user sent 10 ETH (about $13,954) straight into a privacy service called Tornado Cash, which is like dropping a package into a slot that hides who sent it; the sender’s wallet was active and recently used, so it looks like a normal user, but the money goes through a mixer that scrambles its origin.

### 🔥 The Roast
So this guy decided to play hide‑and‑seek with his 10 ETH, sending it straight to a mixer. That’s the same as dropping your paycheck into a black‑box vending machine that only knows the price, not the person. The engine gave it a 100 on mixer_touch (because it’s a known mixer), 30 on high_value (because 10 ETH is a big transfer), and 30 on exchange_avoidance (because he skipped the legit exchange). The composite score of 160 is the engine’s way of saying, "Whoa, who’s that?"

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of mixer usage, high‑value transfer, and exchange avoidance constitutes a high risk of illicit activity.**

Flag the transaction for manual review and request source‑of‑fund documentation; if additional red flags surface, consider freezing the wallet pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 615 days |
| Total Transactions | 194 |
| Current Balance | 0.954551 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 160):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **high_value** (+30) — High-value transfer: 10.0000 ETH ($13,954)
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction involved a single 10 ETH transfer from wallet 0x60b8fd3123a04e6f16e2b502f045d8950a030a53 to the Tornado Cash Router (0xd90e2f925da726b50c4ed8d0fb90ad053324f31b) on block 26647643, triggering the following AML rules: [mixer_touch] for direct deposit to a known mixer, [high_value] for a transfer exceeding $10,000, and [exchange_avoidance] for routing funds to a privacy service instead of a regulated exchange. The sender’s wallet is 615 days old, has 194 total transactions, and was active on the day of the transfer, indicating recent activity.

</details>

---

## Finding #3: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x40df516ee95ee2978ba17f892ff087be224e88af` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.1000 ETH** ($140) |
| **Blocks** | 26647812-26647812 |

### 💬 What Happened
A brand-new wallet just dropped 0.1 ETH into a mixer (Tornado Cash) like someone sending a cash bundle into a black box that hides the sender, all in a single block. The wallet only has made two moves in its first three days and still has a bit left over, so it’s acting like a fresh thief in a new neighborhood.

### 🔥 The Roast
So this little wallet just decided to play hide-and-seek with its money by sending it straight into a mixer. HIGH (rule score 130) The engine also gave it a 30 on [exchange_avoidance] (meaning it skipped the KYC‑friendly exchanges and went straight to the shady side). Together that’s a 130 score—like getting a perfect score on a test you didn’t even study for.

### 🎯 Verdict & Next Steps
**HIGH — the transaction’s combination of a fresh wallet, direct deposit to a known mixer, and avoidance of regulated exchanges produces a composite score of 130, indicating high suspicion.**

Flag the sender for manual review, investigate related addresses and transaction history, and consider holding the funds pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 3 days |
| Total Transactions | 2 |
| Current Balance | 0.336224 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x40df516ee95ee2978ba17f892ff087be224e88af) executed a single transaction of 0.1 ETH to the Tornado Cash Router address (0xd90e2f925da726b50c4ed8d0fb90ad053324f31b) in block 26647812. This activity triggered the [mixer_touch] rule (score 100) due to direct deposit to a known mixer and the [exchange_avoidance] rule (score 30) as the funds bypassed legitimate exchanges. The wallet’s age is only 3 days with two prior transactions and a current balance of 0.336224 ETH, indicating a nascent but potentially suspicious profile. Composite AML score of 130 warrants further scrutiny.

</details>

---

## Finding #4: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0xef7facd73376cdfb8aaeb4b440bff96527fbe75e` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.1000 ETH** ($140) |
| **Blocks** | 26647768-26647768 |

### 💬 What Happened
A very new wallet, only 12 days old, sent 0.1 ETH (about $140) straight to a Tornado Cash router, which is like dropping a package into a slot that hides who sent it and where it will end up.

### 🔥 The Roast
This little 12‑day‑old wallet decided it was a good idea to play hide‑and‑seek with its 0.1 ETH, sending it straight to Tornado Cash— the crypto world's version of a black‑hole ATM. HIGH (rule score 130) In other words, this is the crypto equivalent of a kid swapping their lunch money at a mystery food truck that never shows up at the school cafeteria. If you thought this was a harmless transfer, think again— this wallet is basically auditioning for the role of “master of disguise.”

### 🎯 Verdict & Next Steps
**HIGH — the transaction scores 130, exceeding the threshold for high‑risk mixer and exchange avoidance patterns.**

Flag the wallet for manual compliance review, verify the source of funds, and investigate any linked addresses or subsequent transactions.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 12 days |
| Total Transactions | 2 |
| Current Balance | 0.013102 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Transaction to 0xd90e2f925da726b50c4ed8d0fb90ad053324f31b (Tornado Cash Router) with a value of 0.1000 ETH on block 26647768. The sender wallet (0xef7facd73376cdfb8aaeb4b440bff96527fbe75e) is 12 days old, has made only two transactions, and has a current balance of 0.013102 ETH. The engine flagged the activity with [mixer_touch] (score 100) and [exchange_avoidance] (score 30), indicating potential mixer usage and an attempt to avoid exchange‑based KYC controls. HIGH (rule score 130)

</details>

---

## Scan Summary

**4 suspicious findings** detected across 4 unique wallets. Highest risk score: **200**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 2 |
| Wallets flagged | 4 |
| Suspicious value | 10.2000 ETH ($14,233) |
| Blocks scanned | 26647630 — 26647829 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
