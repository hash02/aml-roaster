# 🔥 AML Roaster Report
**2026-12-17 12:36 UTC** · Ethereum Mainnet · ETH $1,442.06
**Blocks:** 26649895 — 26650094 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26649895 to 26650094 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x623e41510a2e282545859f51a3d89f35b3a2c6a3` |
| **Target** | Tornado Cash TORN Token (`0x77777feddddffc19ff...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26649929-26649933 |

### 💬 What Happened
The sender’s wallet sent three tiny, identical amounts of ETH—each zero in value—to Tornado Cash, a service that mixes coins so people can’t trace them. It’s like dropping three identical coins into a slot machine that scrambles their origin, but in this case, the coins are basically nothing, so it’s more about the pattern than the money.

### 🔥 The Roast
HIGH (rule score 130) Structuring (meaning the same tiny amounts to avoid detection) scored a 70, and peel_chain_linear (like a chain of identical moves in a dance routine) hit 60. The wallet is only 41 days old, has 37 transactions, and still has a measly 0.000142 ETH left—looks like a guy trying to hide a grocery bill in a dumpster. HIGH (rule score 130) If this were a bank, they'd be like, “What’s the point of a zero‑value transaction?”

### 🎯 Verdict & Next Steps
**HIGH (rule score 130)**

Flag the transaction for manual review, investigate the source of the 0.0000 ETH deposits, and consider monitoring the wallet for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 41 days |
| Total Transactions | 37 |
| Current Balance | 0.000142 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern

**SAR Narrative** *(for compliance teams)*:
The wallet (0x623e41510a2e282545859f51a3d89f35b3a2c6a3) performed three consecutive ETH transfers of 0.0000 each to the Tornado Cash address (0x77777feddddffc19ff86db637967013e6c6a116c) between blocks 26649929 and 26649933. This activity triggers the structuring rule (identical, minimal amounts suggesting smurfing) with a score of 70 and the peel_chain_linear rule (sequential similar deposits indicating layering) with a score of 60. The sender’s wallet is 41 days old, has 37 total transactions, and retains only 0.000142 ETH, indicating a pattern of small, repeated deposits that may be an attempt to obscure the source or destination of funds.

</details>

---

## Finding #2: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x78fd29131e40d773f842cc9eee205097c160ca4a` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$3** (3 USDT) |
| **Blocks** | 26650082-26650082 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it like dropping a $3 bill into a slot machine that doesn’t tell anyone who dropped it in. That’s the whole story in plain terms.

### 🔥 The Roast
MEDIUM (rule score 80) MEDIUM (rule score 80) Someone is trying to hide the origin of their $3, good job, you’re on the list." 80 out of 100, so it’s not a gold star but it’s definitely a red flag. MEDIUM (rule score 80) Either way, it’s a bit suspicious, like someone trying to hide a $3 bill in a bank vault.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Perform a manual review of the sender’s wallet history and any linked addresses, and consider requesting additional transaction context from the user or platform.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $3 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) The transaction count is one, with no other known activity from the sender. This pattern warrants further review to determine the legitimacy of the source and intended use of the funds.

</details>

---

## Finding #3: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe2f8178bb76e2333980b81fc2f6f72ad7f2b8108` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$14** (14 USDC) |
| **Blocks** | 26649901-26649901 |

### 💬 What Happened
A person sent $14 worth of a stablecoin (a digital dollar) to a special wallet that hides the sender's identity, like putting a letter into a mailbox that doesn't show who mailed it. The transaction was quick and small, but the wallet used is known for mixing funds, which is a red flag.

### 🔥 The Roast
So you decided to play hide and seek with your $14. MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag this transaction for manual review by compliance. MEDIUM (rule score 80)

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $14 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80)

</details>

---

## Finding #4: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x78fd29131e40d773f842cc9eee205097c160ca4a` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26650082-26650082 |

### 💬 What Happened
A brand-new wallet just dropped a tiny amount of ETH into a privacy relay called Railgun. Think of it like someone putting a note in a mailbox that hides who sent it, but the note is practically empty. The wallet is brand new and hasn't done much yet.

### 🔥 The Roast
So this brand‑new wallet decided to play hide‑and‑seek with a privacy relay, scoring a solid 75 on the privacy_protocol radar. That's like a kid doing a magic trick with a disappearing act but nobody actually gave the money a name. The engine flagged it because mixers are the blockchain equivalent of a magician's assistant—always suspicious. MEDIUM (rule score 75)

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol by a brand new wallet presents a moderate risk of illicit activity, but no direct evidence of wrongdoing.**

Flag this transaction for manual compliance review, monitor future activity from this wallet, and consider additional due diligence if subsequent transactions exceed normal thresholds.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.013768 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction involves sender address 0x78fd29131e40d773f842cc9eee205097c160ca4a depositing ETH to Railgun Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9. Rule [privacy_protocol] triggered with a score of 75. Sender wallet age 0 days and only 2 total transactions suggest a newly created wallet. No token transfers and a $0 stablecoin value, but the use of a privacy protocol is a known AML risk pattern per rule [privacy_protocol].

</details>

---

## Finding #5: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x65e335758c51e539946be640a237b07ac6f3750f` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26649995-26650005 |

### 💬 What Happened
A wallet that has been active for about a year just sent two tiny, zero‑value transactions to a Railgun Relay address. It's like dropping a note into a mailbox that scrambles who wrote it, but the note is empty, so there's no money moving. The sender still holds a small amount of ETH in their own wallet.

### 🔥 The Roast
So this wallet decided to play hide‑and‑seek with its own dust. It sent nothing to a Railgun Relay (a privacy protocol that’s basically a magician’s hat for ETH). MEDIUM (rule score 75) The sender had 2,324 transactions in the last 301 days, so it’s not a brand‑new kid on the block. Bottom line: the wallet is trying to act like it’s on a secret mission, but all it’s doing is tossing a zero‑value envelope into the void.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Conduct a manual review of the sender’s wallet history and monitor subsequent activity for any suspicious patterns. If further anomalies arise, consider flagging the wallet for additional investigation or applying stricter monitoring rules.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 301 days |
| Total Transactions | 2324 |
| Current Balance | 0.088011 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The source wallet (0x65e335758c51e539946be640a237b07ac6f3750f) executed two zero‑value ETH transfers to a Railgun Relay address (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9) within block range 26649995–26650005. MEDIUM (rule score 75) The wallet has a 301‑day age, 2,324 prior transactions, and a current balance of 0.088011 ETH, suggesting ongoing activity. MEDIUM (rule score 75)

</details>

---

## Finding #6: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x4c4f94b2fa81bac3e33849686f3907d440abf2d2` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26649977-26649977 |

### 💬 What Happened
Someone moved a practically zero amount of Ethereum into a privacy‑focused address that hides who owns it. Think of it like slipping a note into a sealed envelope that only the recipient can open, but no money actually changed hands. This kind of movement can raise eyebrows because it uses a service designed to obscure transaction trails.

### 🔥 The Roast
The engine gave it a 75 on the privacy_protocol rule (meaning the transaction was sent through a service that keeps the sender’s identity hidden). It’s like paying a mystery shopkeeper with a zero‑value coupon that does nothing but make the shopkeeper look suspicious. The sender’s wallet is 345 days old, has done almost three thousand transactions, and still has 0.4 ETH left, so it’s not a fresh, one‑off. Looks like someone’s trying to make a “no‑money” trip to a privacy address for the ultimate “I’m not a person” stunt.

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol combined with a high‑volume wallet raises the possibility of layering or obfuscation activity.**

Flag the transaction for manual review and request additional context on the purpose of the zero‑value movement. Monitor the wallet for subsequent activity that could link it to higher‑value transfers.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 345 days |
| Total Transactions | 2943 |
| Current Balance | 0.404852 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction triggered the [privacy_protocol] rule with a composite score of 75, indicating the use of a privacy service to obfuscate sender identity. The sender’s wallet has a high transaction volume (2943 tx) and is relatively new (345 days old) with a balance of 0.404852 ETH, which may indicate ongoing activity. MEDIUM (rule score 75) The transaction involves zero value, but the use of a privacy service warrants further review.

</details>

---

## Finding #7: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xde31070e537bfe99230bdc5ab55b5a1550000e91` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26649946-26649946 |

### 💬 What Happened
A user sent a tiny amount of ETH (effectively nothing) to a service called Railgun Relay that hides the origin of the transaction. Think of it like dropping a note into a mailbox that scrambles the address so no one can tell who mailed it. The sender's account is fairly active and hasn't been idle for long, so the action is fresh.

### 🔥 The Roast
So our hero decided to play hide‑and‑seek with their ETH and chose Railgun Relay as the hiding spot. The engine gave it a 75 on the privacy_protocol score (meaning the transaction is wrapped in enough cloak and dagger to raise eyebrows). With zero value, it’s like paying with an imaginary coin – the only thing you get is a mystery trail. MEDIUM (rule score 75) Congrats, you’ve just added a new chapter to the “I’m a secret agent” storyline.

### 🎯 Verdict & Next Steps
**MEDIUM risk due to high privacy protocol score and recent activity pattern.**

Flag the wallet for additional monitoring and request transaction context from the sender in the next compliance review cycle.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 345 days |
| Total Transactions | 2995 |
| Current Balance | 0.308320 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule [privacy_protocol] triggered with a composite score of 75 for a deposit to the Railgun Relay, a known privacy protocol. The transaction involved no token transfers and a total value of $0, but the sender’s wallet is active (2995 tx) with a balance of 0.308320 ETH and no inactivity period. The pattern matches recent activity on a privacy service, which is flagged by the AML engine for further review. MEDIUM (rule score 75)

</details>

---

## Finding #8: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xe2f8178bb76e2333980b81fc2f6f72ad7f2b8108` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26649901-26649901 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH into a Railgun Relay, which is a privacy tool that hides the origin of the funds, but the transfer itself was basically nothing – it was like dropping a paper note into a mailbox that scrambles who wrote it.

### 🔥 The Roast
Look at this: a brand‑new wallet with only four moves decides to play hide‑and‑seek with a Railgun Relay. It's like a toddler who just learned to walk and immediately tries to disappear in a magician’s hat. MEDIUM (rule score 75) No coins were actually moved, just a zero‑value placeholder, so it's basically a prank call to the blockchain. If this was a real bank, they'd flag it as a suspicious whisper.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction uses a privacy protocol with a high composite score and originates from a brand‑new wallet, indicating potential layering risk.**

Flag the wallet for further monitoring, review any additional activity, and consider placing a watchlist on the sender address for future transfers. No immediate enforcement action is warranted, but keep an eye on subsequent transactions.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.003926 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0xe2f8178bb76e2333980b81fc2f6f72ad7f2b8108) is brand‑new (age 0 days) with a minimal transaction history (4 transactions) and a current balance of 0.003926 ETH. The transaction was a deposit to a Railgun Relay (privacy protocol) with a composite score of 75, indicating a privacy‑enhancing activity. MEDIUM (rule score 75) MEDIUM (rule score 75)

</details>

---

## Scan Summary

**8 suspicious findings** detected across 6 unique wallets. Highest risk score: **130**.

| | |
|---|---|
| 🔴 CRITICAL | 0 |
| 🟠 HIGH | 1 |
| Wallets flagged | 6 |
| Suspicious value | 0.0000 ETH ($0) + $17 in stablecoins |
| Blocks scanned | 26649895 — 26650094 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
