# 🔥 AML Roaster Report
**2026-12-31 23:16 UTC** · Ethereum Mainnet · ETH $1,595.98
**Blocks:** 26753275 — 26753474 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26753275 to 26753474 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xde31070e537bfe99230bdc5ab55b5a1550000e91` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753469-26753469 |

### 💬 What Happened
A user sent a zero‑value Ethereum transaction to a Railgun relay, which is a privacy tool that mixes funds to hide their origin. MEDIUM (rule score 75)

### 🔥 The Roast
So, you’re basically trying to hide a $0 bill in a high‑tech cloak. The engine gave it a 75 on the privacy_protocol (meaning the system thinks you’re using a privacy tool that’s not Tornado Cash). Railgun’s like the secret sauce for anonymity, and you’re sprinkling it on a zero‑eth transaction like a chef adding salt to an empty pot. MEDIUM (rule score 75) 75 is high enough that the system thinks you’re playing a game of hide‑and‑seek with the regulators.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag the transaction for manual review, cross‑reference the sender’s KYC status, and monitor for any future activity that may involve actual value transfers.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 360 days |
| Total Transactions | 3635 |
| Current Balance | 0.123894 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction was routed through a Railgun relay, activating the privacy_protocol rule (score: 75). The sender’s wallet has a 360‑day history, 3,635 prior transactions, and a current balance of 0.123894 ETH, indicating normal activity levels. The transfer amount was zero ETH, with no token transfers. MEDIUM (rule score 75)

</details>

---

## Finding #2: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xccef06b2e82a184e34b118ed81f5ded120f8136c` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753462-26753462 |

### 💬 What Happened
A user with an 822‑day-old wallet just sent an empty transaction (0 ETH) to a Railgun relay address, which is like dropping a blank envelope into a privacy‑enhancing dropbox. No money moved, but the transaction flags that the user is trying to hide the flow of funds.

### 🔥 The Roast
So this guy decided to send nothing into a privacy protocol. Scored 75 on the privacy_protocol rule (meaning the transaction was sent to a known privacy protocol like Railgun, which attempts to obfuscate the sender and receiver). Looks like he's trying to be as invisible as a ghost on a deserted island. Maybe he thinks 0 ETH is a good way to say "I have nothing to hide"—but it actually hides the fact that he has something to hide. Classic "empty envelope" strategy, folks.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction involves a known privacy protocol and the sender has a high transaction count, indicating potential layering, but no value was transferred.**

Investigate the sender’s transaction history for related addresses and flag the address for ongoing monitoring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 822 days |
| Total Transactions | 3883 |
| Current Balance | 0.256965 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The sender's address (0xccef06b2e82a184e34b118ed81f5ded120f8136c) transferred 0 ETH to a Railgun Relay address (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9) on block 26753462, triggering the privacy_protocol rule. MEDIUM (rule score 75) The sender's wallet has 3883 prior transactions and a balance of 0.256965 ETH, suggesting ongoing activity. This activity warrants further review under the privacy_protocol rule.

</details>

---

## Finding #3: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xce37ff3b1626fefa89ada9639ac21c8c52cfe3f0` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753428-26753428 |

### 💬 What Happened
The user sent a tiny, basically zero amount of ETH to a Railgun Relay address. Think of it as dropping a blank postcard into a mail slot that hides who sent it—no money moved, but the address is associated with a privacy service.

### 🔥 The Roast
Score 75 on privacy_protocol (meaning this address is using a privacy service like Railgun). The sender tried to sneak a $0 bill through a bank with a box of invisible money—classic prank. It’s like showing up to a bank with a bag of empty donuts; you’re still suspicious because the bank doesn’t know who you are. The AML engine flags it because mixers can hide the trail even when nothing changes hands.

### 🎯 Verdict & Next Steps
**MEDIUM — The transaction involves a privacy protocol with no value transfer but the sender wallet shows high activity, indicating potential layering or obfuscation.**

Flag the wallet for manual review, monitor for subsequent transactions, and consider adding the address to a watchlist pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 360 days |
| Total Transactions | 2098 |
| Current Balance | 0.295866 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
SAR: The sender wallet (0xce37ff3b1626fefa89ada9639ac21c8c52cfe3f0) performed a transaction to the Railgun Relay address (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9) with a total value of $0 ETH. MEDIUM (rule score 75) The wallet has a history of 2098 transactions, is 360 days old, and currently holds 0.295866 ETH. MEDIUM (rule score 75)

</details>

---

## Finding #4: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x7b358bd82fa558ffecfdd87842d0a0a8a52bd475` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753356-26753356 |

### 💬 What Happened
A user sent a tiny, almost invisible amount of ETH to a Railgun relay, a kind of privacy service that scrambles who sent what. Think of it like dropping a note in a mailbox that hides the sender’s address. The transaction had no value and didn't move any tokens, just a ghost transaction into a privacy system.

### 🔥 The Roast
So this wallet, which has been around for 263 days and made 96 moves, decided to play hide‑and‑seek with a Railgun relay. It’s like putting your money in a black‑out box that makes it hard to trace. The engine gave it a 75 on the privacy_protocol rule (meaning it matched a known privacy protocol pattern). The rest of the data is as empty as a bank account after a free lunch. If you think this is suspicious, it’s probably just a prank.

### 🎯 Verdict & Next Steps
**MEDIUM — because the transaction used a privacy protocol with a composite score of 75, indicating moderate risk of layering or obfuscation.**

MEDIUM (rule score 75)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 263 days |
| Total Transactions | 96 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x7b358bd82fa558ffecfdd87842d0a0a8a52bd475) initiated a transaction to a Railgun relay address (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9) on block 26753356. The transaction involved 0 ETH and no token transfers, indicating a deposit into a privacy protocol. MEDIUM (rule score 75) MEDIUM (rule score 75) The transaction meets the threshold for a medium‑risk suspicion due to the use of a privacy protocol with zero value.

</details>

---

## Finding #5: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x6c5b288997c3af4a0eeb75ab033bc9a537e31910` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753315-26753315 |

### 💬 What Happened
A brand-new wallet just created on the blockchain sent an empty amount of ETH to a Railgun Relay, a privacy tool that hides who sent it and where it goes. Think of it like dropping an invisible package into a slot that scrambles its origin and destination. The whole thing happened in a single block and the value was zero, so there was nothing actually transferred.

### 🔥 The Roast
So we have a fresh wallet that decides to play hide‑and‑seek by sending 0 ETH into a privacy relay—essentially the blockchain version of sending an empty envelope to a black‑box mailbox. The privacy_protocol score of 75 (meaning the transaction uses a privacy tool like Railgun that obfuscates details) is high for a move that literally transfers nothing. Congrats, you just made the most expensive invisible transaction ever. Who needs money when you can have zero and still get a privacy badge? The whole thing is as subtle as a neon sign that says "I exist, but I do nothing."

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol by a brand‑new wallet with zero funds warrants moderate scrutiny.**

Flag the wallet for manual review, monitor for any future activity, and consider it low risk pending further data.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The sender address was created on the same day as the transaction (wallet age 0 days) and has only two prior transactions, indicating a brand‑new user. MEDIUM (rule score 75) MEDIUM (rule score 75) The composite score of 75 reflects the privacy protocol risk but no evidence of illicit activity.

</details>

---

## Finding #6: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x2a47f59759e6b0b4ba0e746d72f4122de61fc62f` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753313-26753313 |

### 💬 What Happened
A user sent an empty amount of ETH to a Railgun Relay, which is a privacy tool that hides who sent the money. It’s like dropping an empty envelope into a slot that scrambles the sender’s name. MEDIUM (rule score 75)

### 🔥 The Roast
Score 75 on privacy_protocol (meaning the transaction looks like it’s trying to hide in a blackhole). The sender is basically saying, "I have nothing to hide, but I still want to play hide‑and‑seek." This is the crypto equivalent of putting a zero‑dollar pizza in a mystery box. The wallet is busy, but the pizza is empty, so the only thing you’re left with is a suspicious pattern.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Monitor subsequent activity from this wallet, investigate the source of the 0.010951 ETH balance, and consider additional KYC or transaction monitoring if further suspicious behavior is observed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 368 days |
| Total Transactions | 1847 |
| Current Balance | 0.010951 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction from wallet 0x2a47f59759e6b0b4ba0e746d72f4122de61fc62f to Railgun Relay (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9) triggered the privacy_protocol rule with a composite score of 75. The sender has 1,847 total transactions and a balance of 0.010951 ETH, indicating active use of the wallet. MEDIUM (rule score 75) This pattern warrants further investigation.

</details>

---

## Finding #7: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x7a2ea6ab500c17fd9e11c5d6f26fd4b2c1afd465` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753307-26753307 |

### 💬 What Happened
A user’s wallet sent an empty transaction (worth $0) into a special privacy address that hides how the money moves around on the blockchain, like dropping an empty envelope into a secret mailbox to keep the sender’s identity a mystery.

### 🔥 The Roast
So this guy tried to play hide‑and‑seek with his wallet, but he forgot the game’s main rule: you can’t hide nothing. He’s basically sending a blank check to a privacy service (the Railgun Relay) and hoping the auditors will get confused. It’s the blockchain equivalent of saying, "I have nothing to hide," and then putting a ‘privacy’ sticker on a paper airplane. The privacy protocol score of 75? That’s like the system saying, "Okay, we see you’re using a privacy trick, but we’re not convinced it’s a bad move yet."

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol with no transaction value raises moderate suspicion but is not definitive evidence of illicit activity.**

Flag the wallet for human review, investigate the source of the ETH balance, and monitor for subsequent transactions that might reveal layering or obfuscation patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 374 days |
| Total Transactions | 3349 |
| Current Balance | 0.421286 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction triggers rule [privacy_protocol] (score: 75) due to the transfer of ETH to a Railgun Relay address, a known privacy protocol. The sender wallet has a 374‑day history, 3,349 total transactions, a current balance of 0.421286 ETH, and zero days since last activity, indicating recent engagement. No value was transferred (0.0000 ETH), and no token transfers occurred. The composite score of 75 highlights moderate concern for potential layering or anonymity‑enhanced activity.

</details>

---

## Finding #8: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x0d0efc24db8fe005e24271c6f823cac22b0641d8` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753307-26753307 |

### 💬 What Happened
A user sent a tiny, invisible amount of ETH (essentially zero money) into a special address that acts like a secret dropbox. This dropbox is part of a privacy tool that scrambles the trail so you can’t see where the funds originally came from or where they might end up.

### 🔥 The Roast
So, our friend decided to play hide‑and‑seek with their $0.0000 ETH and sent it straight to a Railgun Relay—think of it as a high‑tech, no‑trace mailbox that only the sender and the system know about. The AML engine gave it a 75 out of 100, which is like saying, "Hey, this looks suspiciously like a privacy party, but no actual money is involved." The score comes from the privacy_protocol rule, which flags any use of privacy tech, even if the transfer is a zero‑value prank. It’s basically the blockchain equivalent of dropping a note into a locked box and hoping nobody sees who wrote it.

### 🎯 Verdict & Next Steps
**MEDIUM – the use of a privacy protocol on a wallet with recent activity and non‑zero balance raises a moderate concern for potential obfuscation of funds.**

Flag the transaction for manual review by compliance staff, focusing on the sender’s historical activity and any downstream transactions that may involve the same privacy relay.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 366 days |
| Total Transactions | 2252 |
| Current Balance | 0.099944 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction involved a single zero‑value ETH transfer from wallet 0x0d0efc24db8fe005e24271c6f823cac22b0641d8 to the Railgun Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9. According to rule [privacy_protocol], any interaction with a privacy protocol such as Railgun is considered a potential risk pattern for obscuring transaction provenance. The sender’s wallet has been active for 366 days, with 2252 prior transactions and a current balance of 0.099944 ETH, indicating a relatively active profile. MEDIUM (rule score 75)

</details>

---

## Finding #9: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x82e86a82f525b0f244d7993b029c229c17947442` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26753287-26753287 |

### 💬 What Happened
A user sent a tiny amount of ETH (essentially nothing) to a special address that hides where the money came from, like dropping a letter into a mailbox that doesn't show who mailed it. The transaction happened in a single block, and the sender’s wallet is only 33 days old but has been active a few times, holding a small balance.

### 🔥 The Roast
Looks like someone tried to hide their trail by using a Railgun Relay, the crypto equivalent of a magician’s disappearing act. The engine gave it a 75/100 privacy score, so it’s basically saying, ‘Nice try, but we can still see you’re playing hide-and-seek.’ If you’re looking for a clean getaway, maybe try a different trick. And hey, you’re only sending 0.0000 ETH, so your wallet probably thinks it’s a generous donation. Spoiler: it’s not.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag the transaction for manual review, verify the sender’s source of funds, and monitor any subsequent activity from this wallet for patterns consistent with illicit layering.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 33 days |
| Total Transactions | 21 |
| Current Balance | 0.005230 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction involves a privacy protocol (Railgun Relay) flagged under rule [privacy_protocol] with a composite score of 75. The sender’s wallet is 33 days old, has 21 total transactions, and a current balance of 0.005230 ETH, indicating a recently active account engaging in a single zero-value ETH transfer to a privacy-enhancing relay. MEDIUM (rule score 75)

</details>

---

## Scan Summary

**9 suspicious findings** detected across 9 unique wallets. Highest risk score: **75**.

| | |
|---|---|
| 🔴 CRITICAL | 0 |
| 🟠 HIGH | 0 |
| Wallets flagged | 9 |
| Suspicious value | 0.0000 ETH ($0) |
| Blocks scanned | 26753275 — 26753474 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
