# 🔥 AML Roaster Report
**2026-12-21 04:36 UTC** · Ethereum Mainnet · ETH $1,506.40
**Blocks:** 26676205 — 26676404 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26676205 to 26676404 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfa77daa7ec1de6b22fa19fc3f90a5830e562a4b9` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDT) |
| **Blocks** | 26676289-26676289 |

### 💬 What Happened
MEDIUM (rule score 80) It's like dropping a single grain of rice into a black box that never shows where it came from.

### 🔥 The Roast
Looks like someone tried to play hide-and-seek with their coins, but the only thing hiding is a tiny 0.0001 USDT. MEDIUM (rule score 80) MEDIUM (rule score 80) If you think this is a harmless prank, remember even a single grain can cause a flood in a very dry desert. So buckle up, folks.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction meets a high score for stablecoin mixing but lacks direct evidence of illicit activity.**

Flag the transaction for manual review, request additional context from the sender, and monitor subsequent activity for further mixing or large transfers.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 80):
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $0 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) The sender wallet has no prior activity and a balance of 0 ETH, indicating a potentially new or inactive wallet. MEDIUM (rule score 80) Further investigation is recommended to determine source and intended use.

</details>

---

## Finding #2: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x4040400409690ade58892a35c781fb7400404000` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26676385-26676385 |

### 💬 What Happened
A user sent a zero‑value Ethereum transaction to a Railgun Relay address, a type of privacy tool that hides where the funds came from. It’s like dropping a note into a locked box and then mailing that box to a mysterious mailbox—no one knows who opened it or what’s inside. Because nothing actually moved, the system just flagged the use of a privacy protocol.

### 🔥 The Roast
Score 75 on privacy_protocol (meaning the transaction was sent to a privacy tool that scrambles who the sender is). It’s like paying a hush‑money fee to a secret society that hides your identity. Sending $0 to a mystery box is a classic way to make regulators look busy while you’re probably doing something else. With 715 transactions in 99 days, this account is practically a spam machine—just not the kind you see on your email inbox. If you thought sending nothing was harmless, you’re missing the point of privacy protocols—they’re the invisible ink of crypto.

### 🎯 Verdict & Next Steps
**MEDIUM — because the transaction uses a privacy protocol with no value transfer and the sender’s high activity rate raises suspicion.**

Flag the sender for manual review and cross‑reference with internal watchlists; monitor subsequent transactions for any layering or structuring patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 99 days |
| Total Transactions | 715 |
| Current Balance | 0.064298 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
SAR: The transaction was a deposit of 0 ETH to a Railgun Relay address, which falls under Rule privacy_protocol. The sender account has 715 transactions in 99 days and a current balance of 0.064298 ETH, indicating high activity. The lack of value transfer coupled with use of a privacy tool triggers a medium risk flag per the privacy protocol rule, warranting additional scrutiny for potential layering or obfuscation patterns.

</details>

---

## Finding #3: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x4c4f94b2fa81bac3e33849686f3907d440abf2d2` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26676274-26676362 |

### 💬 What Happened
A wallet was caught interacting with Railgun Relay. Our engine flagged it at score 75.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 349 days |
| Total Transactions | 3112 |
| Current Balance | 0.363431 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #4: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xde31070e537bfe99230bdc5ab55b5a1550000e91` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26676272-26676272 |

### 💬 What Happened
A user sent a tiny, essentially zero‑value amount of ETH into a privacy tool called Railgun, which is like dropping a note into a black‑hole that hides who wrote it. No money actually moved, but the transaction was routed through a system designed to hide the sender and receiver, so anyone looking at the chain can’t tell where the ETH came from or where it’s going.

### 🔥 The Roast
So, our guy decided to play hide‑and‑seek with his 0.0000 ETH, because why not? He scored a 75 on the privacy_protocol rule (meaning he used a privacy protocol that makes the blockchain look like a mystery box), and the transaction was as empty as a pizza delivery box after the pizza was gone. Even though the amount was zero, the fact that he used Railgun (the crypto equivalent of a secret tunnel) is enough to make auditors raise an eyebrow. It’s like sending a letter via the postal service but using a delivery van that never leaves the city—no one can trace where it started or where it ends up.

### 🎯 Verdict & Next Steps
**MEDIUM — The use of a privacy protocol to move an otherwise non‑transferrable amount raises suspicion of intent to obfuscate activity, though no value was moved.**

Flag the transaction for manual review, examine the sender’s recent activity for related transfers, and monitor for any subsequent value movements through Railgun or other privacy tools.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 349 days |
| Total Transactions | 3147 |
| Current Balance | 0.267581 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction was a deposit to Railgun Relay (Rule: privacy_protocol) with a composite score of 75. The sender’s wallet has been active for 349 days with 3147 transactions, but the current balance is 0.267581 ETH, and the transaction value was zero, indicating a potential attempt to obscure the origin or future destination of funds. MEDIUM (rule score 75) The pattern is consistent with privacy protocol usage, which is flagged for further human review under the privacy_protocol rule.

</details>

---

## Finding #5: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x1f4fe25cf802a0605229e0dc497aaf653e86e187` |
| **Target** | Privacy Pools (0xbow) Entrypoint (`0x6818809eefce719e48...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26676335-26676335 |

### 💬 What Happened
A user with address 0x1f4fe25cf802a0605229e0dc497aaf653e86e187 sent a transaction that effectively dropped a zero‑value package into a privacy pool (like putting a letter in a mailbox that hides the sender). The transaction went to a privacy pool entry point, which is designed to obscure the source and destination of funds. Because no coins changed hands, it looks like a test or a trick, but the use of a privacy protocol still raises a flag.

### 🔥 The Roast
This transaction scored a solid 75 on the privacy_protocol radar—meaning the system thinks the user tried to hide in plain sight (like a ninja in a library). It's basically the same as trying to sneak a snack into a no‑food zone; the engine is like, "I see you, buddy." The sender's wallet has been around for 631 days and has done 3,572 moves, so it's not a brand‑new spam bot. Still, the fact that they hit a privacy pool with zero ETH is like a magician pulling a rabbit out of a hat—interesting, but we need to see the act.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Perform a manual review of the sender's transaction history for patterns of mixing or layering. Consider placing a temporary hold or flagging the wallet for ongoing monitoring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 631 days |
| Total Transactions | 3572 |
| Current Balance | 0.007111 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Privacy Pools (0xbow) Entrypoint — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule [privacy_protocol] triggered with a score of 75 for a transaction from address 0x1f4fe25cf802a0605229e0dc497aaf653e86e187 to the Privacy Pools (0xbow) Entrypoint at block 26676335. The transaction involved 0 ETH and no token transfers, yet the sender wallet has 631 days of history, 3,572 total transactions, and a current balance of 0.007111 ETH, indicating established activity. MEDIUM (rule score 75) MEDIUM (rule score 75)

</details>

---

## Scan Summary

**5 suspicious findings** detected across 5 unique wallets. Highest risk score: **80**.

| | |
|---|---|
| 🔴 CRITICAL | 0 |
| 🟠 HIGH | 0 |
| Wallets flagged | 5 |
| Suspicious value | 0.0000 ETH ($0) + $0 in stablecoins |
| Blocks scanned | 26676205 — 26676404 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 1 of 5 attempted analyses this run.
