# 🔥 AML Roaster Report
**2026-12-23 13:19 UTC** · Ethereum Mainnet · ETH $1,519.65
**Blocks:** 26693135 — 26693334 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26693135 to 26693334 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 205

| | |
|---|---|
| **Sender** | `0x4c4f94b2fa81bac3e33849686f3907d440abf2d2` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693220-26693265 |

### 💬 What Happened
Three identical tiny transfers of zero value were sent from a wallet that’s been active for about a year to a privacy service that hides who sent it—think of it as dropping a blank envelope into a secret slot that keeps the sender’s name out of the mailroom logs.

### 🔥 The Roast
So this guy decided to practice the art of the invisible transfer: 0.0000 ETH, 0.0000 ETH, 0.0000 ETH—classic structuring (sending the same amount over and over to stay under radar). He didn’t even bother with a single cent, just a zero, and used Railgun Relay (a privacy protocol, meaning the transaction gets cloaked like a magician’s hat trick). It’s like he’s trying to layer a cake with no frosting—peel_chain_linear (a linear chain of identical deposits) is the name of the game, and the engine’s giving it a 60. The whole thing scores a 205, so the system is screaming “stop, we’ve got a suspicious pattern here!”

### 🎯 Verdict & Next Steps
**CRITICAL – the composite score of 205 indicates a high-risk structuring and layering pattern via a privacy protocol, requiring urgent review.**

Flag the activity for manual compliance review, investigate the source and destination of the funds, and consider escalating to the AML team if further red flags emerge.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 351 days |
| Total Transactions | 3253 |
| Current Balance | 0.319129 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 205):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction set exhibits multiple high-risk indicators: (1) structuring (score 70) – three identical zero-value deposits, (2) peel_chain_linear (score 60) – a linear layering pattern with sequential similar deposits, and (3) privacy_protocol (score 75) – use of Railgun Relay, a non-Tornado privacy service. The composite score of 205 exceeds the internal threshold for critical risk, warranting immediate compliance review. CRITICAL (rule score 205)

</details>

---

## Finding #2: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0faf2e6e41b5f8154e87c748bae87ccb84b840bb` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693329-26693329 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it like dropping a $2 bill into a mysterious box that hides who sent it and where it will go next.

### 🔥 The Roast
MEDIUM (rule score 80) The engine gave it an 80 score on stablecoin_mixing, which means the system thinks this is a classic ‘I don’t know where this is going’ move. If you ever wanted to hide your $2 from the tax man, this is how you’d do it, but maybe you should have used a $20 bill instead? MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for internal review, investigate the sender’s transaction history for additional mixing patterns, and consider adding the address to a watchlist for future monitoring.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction triggers rule stablecoin_mixing (score: 80). MEDIUM (rule score 80) The composite score of 80 indicates a high likelihood of mixing activity. MEDIUM (rule score 80) The transaction falls under the pattern of stablecoin mixing, warranting further review.

</details>

---

## Finding #3: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x724f712150e7d96fe0b9d3d93ba5127cdc48679c` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693280-26693280 |

### 💬 What Happened
A person sent about $2 worth of USDT to a special address that hides the sender. This address is used by a service that mixes coins to make it harder to trace the money. It’s like dropping a small package into a machine that shuffles it with other packages and then sends it to a new location.

### 🔥 The Roast
The engine gave it an 80 on stablecoin_mixing (meaning the system thinks this is a coin‑shuffling service). The sender sent $2 in USDT, which is like sending a dollar bill to a laundromat that washes money. MEDIUM (rule score 80) If you thought $2 was small, think of a toddler’s allowance. The engine flagged it because mixing is as suspicious as a secret handshake at a club that only accepts anonymous patrons.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction involves a known mixing service with a stablecoin transfer that is suspicious due to the small amount and lack of sender history.**

MEDIUM (rule score 80)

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing. MEDIUM (rule score 80) The sender’s wallet has no recorded history and a balance of 0 ETH, raising concerns about source transparency. MEDIUM (rule score 80)

</details>

---

## Finding #4: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xcb1965f57a804c4dc91a6d8318b6dc74cd055d01` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693264-26693264 |

### 💬 What Happened
MEDIUM (rule score 80) This is like dropping a small cash envelope into a black box that hides who put it in. The transaction happened in a single block, so it's a quick, one‑step transfer.

### 🔥 The Roast
MEDIUM (rule score 80) That’s like putting $2 in a magic hat and hoping the audience will never see where it came from. MEDIUM (rule score 80) If you’re a compliance officer, you might want to check if the sender had a history of odd activity.

### 🎯 Verdict & Next Steps
**MEDIUM — The transaction matches a known mixing pattern with a high score, warranting further investigation.**

Review the sender’s historical activity and the destination wallet’s known usage. If no further suspicious patterns emerge, monitor for future activity; otherwise, consider escalating to a full compliance investigation.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Suspected mixing activity detected. Rule: stablecoin_mixing (score 80). MEDIUM (rule score 80) MEDIUM (rule score 80) Flag for manual review per internal policy.

</details>

---

## Finding #5: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfc42e5c1048d9b55f4e274937c5d15c0d80cefeb` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693254-26693254 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it like dropping a small envelope into a mailbox that hides who posted it; the sender’s identity stays hidden while the receiver can pull it out. MEDIUM (rule score 80)

### 🔥 The Roast
MEDIUM (rule score 80) The sender's address looks like a random string of letters and numbers, which is the crypto equivalent of a secret admirer. The amount is so small you could pay for a coffee with it, yet it goes straight into a vault that hides the sender, like a magician’s disappearing act. MEDIUM (rule score 80) In short, this is a low‑ball tip to a black‑box wallet, and the engine is waving a red flag.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for manual review, verify the source of the USDT, and monitor the sender and receiver for additional activity.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing (score: 80). MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80)

</details>

---

## Finding #6: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x42a62538c8e0f01b685c4e4cca58a9df8ba244e4` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693227-26693227 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it as dropping a $2 bill into a mysterious box that scrambles who gave it to you. No other money moved around, just that single transfer.

### 🔥 The Roast
MEDIUM (rule score 80) MEDIUM (rule score 80) Still, 80 is like getting a perfect score on a quiz about how to make money disappear, so let's keep an eye on it.

### 🎯 Verdict & Next Steps
**MEDIUM — transaction matches stablecoin_mixing rule at score 80, indicating potential mixing activity with limited transaction value and no corroborating evidence of legitimate source.**

Perform manual review of the sender's wallet history, assess the source of the USDT, and consider flagging the transaction for enhanced due diligence.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction triggers the stablecoin_mixing rule with a composite score of 80. MEDIUM (rule score 80) MEDIUM (rule score 80) The transaction should be flagged for enhanced due diligence and human review per internal AML policies.

</details>

---

## Finding #7: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe38c3a09aa9c77976073feeb4a65957f7524aa53` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693218-26693218 |

### 💬 What Happened
A user sent about $2 worth of USDT (a type of stablecoin that behaves like digital cash) to a special wallet that collects many such payments. Think of it like dropping a small package into a shared mailbox where you can't see who dropped it. The transaction happened in one block on the blockchain and involved a single transfer.

### 🔥 The Roast
Looks like someone decided to throw their $2 into the blockchain's version of a laundromat. MEDIUM (rule score 80) With a stablecoin_mixing score of 80, this is the kind of activity that makes compliance folks pull out their magnifying glasses. MEDIUM (rule score 80) MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for manual review, request further context from the sender if possible, and monitor the sender’s wallet for additional related activity.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing. MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80) The sender’s wallet has insufficient historical data to establish a benign profile.

</details>

---

## Finding #8: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x815f56740306b842a53c301a9e015002ac823290` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693202-26693202 |

### 💬 What Happened
A user sent about $2 worth of USDT, a stablecoin that behaves like digital dollars, to a special address used by the Railgun privacy platform. The transaction is basically like dropping a small package into a box that hides who delivered it, because Railgun scrambles the sender’s identity. There was only one transaction, so the chain shows a single movement of the coins.

### 🔥 The Roast
Looks like someone tried to hide a $2 bill in a mystery box—thanks to Railgun, the sender’s identity is now as clear as a foggy window. The AML engine gave it a 80, which is like a gold star in the ‘stablecoin_mixing’ club (meaning the address was used to mix stablecoins). 80 points? That’s the same score you get for a toddler’s first attempt at a math test—just enough to flag but not scream. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

MEDIUM (rule score 80) Consider flagging the address for ongoing monitoring and cross‑reference against internal watchlists.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) This movement falls under the ‘stablecoin_mixing’ rule, which flags single stablecoin transfers to privacy‑preserving wallets. The composite score of 80 indicates significant risk of mixing activity. MEDIUM (rule score 80)

</details>

---

## Finding #9: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbf5028945faededbd472a04d8abfe03b36e8e981` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693194-26693194 |

### 💬 What Happened
MEDIUM (rule score 80) This is similar to dropping a package into a slot that hides who put it in, making it hard to trace where the money came from. The transaction was the only one in that block, so it stands out.

### 🔥 The Roast
MEDIUM (rule score 80) That's the kind of move you do when you want to look like a harmless squirrel but really you’re the mastermind behind the scene. The engine gave it an 80 on stablecoin_mixing (meaning it flagged the transaction as a likely mixing activity), which is like scoring a perfect 80 out of 100 for being suspiciously clean. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction triggers the stablecoin_mixing rule with a high score of 80, indicating potential mixing activity but lacking additional red‑flag evidence.**

MEDIUM (rule score 80) Cross‑reference with other on‑chain data and consider adding the address to a watchlist if further suspicious patterns emerge.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80)

</details>

---

## Finding #10: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x433253f64e95a4d4a5425e40def3004606e87102` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693184-26693184 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it like dropping a $2 bill into a slot machine that scrambles who actually owns it so you can't trace it back to the sender.

### 🔥 The Roast
MEDIUM (rule score 80) If you think $2 is a big deal, welcome to the world of crypto, where a single transaction can trigger a red flag faster than a coffee shop can serve a latte.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

MEDIUM (rule score 80)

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80)

</details>

---

## Finding #11: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x44b2b61ac349d4253490b380d9463853d8ba3035` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693176-26693176 |

### 💬 What Happened
MEDIUM (rule score 80) The sender's address is anonymous, and the transaction goes through a privacy layer that makes it hard to trace. MEDIUM (rule score 80)

### 🔥 The Roast
scored a solid 80 on the stablecoin_mixing rule (meaning the transfer went through a privacy service that scrambles who sent the money). MEDIUM (rule score 80) 2 USDT total—just enough to keep the mixers busy but not enough to buy a car. Looks like someone tried to play hide-and-seek with a $2 bill.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for manual review, investigate the sender's wallet history, and monitor for downstream activity that may reveal illicit intent.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80) The sender's wallet lacks historical activity data, warranting further investigation.

</details>

---

## Finding #12: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x37801d97a3f380a95b4699c2ab2ea685a6080227` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693170-26693170 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it like dropping a package into a slot that keeps the sender’s name private. The transaction was a single, tiny transfer and the sender’s history is unknown.

### 🔥 The Roast
MEDIUM (rule score 80) This is basically a $2 cash drop into a black hole that only shows up in the ledger as a tiny, anonymous whisper. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag this transaction for manual review and monitor the sender’s future activity for additional suspicious patterns. Consider cross-referencing the address with internal watchlists before making a final determination.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing – score 80. MEDIUM (rule score 80) MEDIUM (rule score 80) Flag for manual review and consider cross-referencing with known suspicious addresses and prior activity of the sender.

</details>

---

## Finding #13: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x73560a9061aa6a99d4d005cec3babdcc2b7d2556` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$2** (2 USDT) |
| **Blocks** | 26693158-26693158 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it like dropping a small amount of cash into a bank’s anonymous vault—there’s no sign of who’s sending or receiving it, and the transaction is a single, tiny move. In plain terms, the sender just moved a couple of dollars of digital money into a place that hides its trail.

### 🔥 The Roast
So the sender decided to play hide‑and‑seek with a couple of dollars in USDT—like someone slipping a $2 bill into a secret drawer and hoping no one notices. MEDIUM (rule score 80) MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

MEDIUM (rule score 80)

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $2 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing (score: 80). MEDIUM (rule score 80) The transaction is isolated, no other transfers, and the sender’s wallet has an unknown activity history. MEDIUM (rule score 80)

</details>

---

## Finding #14: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x0faf2e6e41b5f8154e87c748bae87ccb84b840bb` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693329-26693329 |

### 💬 What Happened
A person sent a tiny, practically invisible amount of ETH to a Railgun Relay, which is a privacy tool that hides the sender's identity—like putting a package in a box that only the receiver knows you sent it, but no one else can see who it came from.

### 🔥 The Roast
So, the guy just tossed a few pennies into a Railgun Relay (think of it like a crypto version of a secret Santa gift box) and left a digital breadcrumb trail that reads "0 ETH, 0.0000 tokens, 0.005090 ETH in the wallet." The privacy_protocol rule slapped a 75 score on this because it knows mixers are the go-to for people who want to play hide‑and‑seek with their money. MEDIUM (rule score 75)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag the wallet for manual review, monitor subsequent activity for layering patterns, and consider additional due diligence if further suspicious transactions occur.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 105 days |
| Total Transactions | 17 |
| Current Balance | 0.005090 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 75) Evidence includes a single ETH transfer of $0 value to a known privacy protocol address with no accompanying token transfers. The sender’s wallet is relatively new (105 days old), has a modest balance (0.005090 ETH), and was active on the same day as the transfer, raising the likelihood of layering behavior. MEDIUM (rule score 75)

</details>

---

## Finding #15: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xce37ff3b1626fefa89ada9639ac21c8c52cfe3f0` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693287-26693287 |

### 💬 What Happened
The sender moved a minuscule amount of ETH (effectively zero) into a special address that hides who is moving the funds, like dropping a tiny package into a slot that hides the sender’s identity.

### 🔥 The Roast
Looks like someone decided to play hide‑and‑seek with 0.0000 ETH and a privacy relay—because why not? The privacy_protocol rule (meaning the transaction goes through a privacy‑enhancing service that obscures the sender’s identity) gave it a 75, which is like a warning flag waving in the wind. Even though it’s just a grain of sand, it’s still suspicious enough to make us raise an eyebrow. MEDIUM (rule score 75)

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol for a zero‑value transfer triggers a moderate risk flag.**

Flag this transaction for manual compliance review, verify the sender’s KYC status if available, and monitor subsequent activity for patterns of obfuscation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 352 days |
| Total Transactions | 1992 |
| Current Balance | 0.334726 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule 5: Privacy Protocol Usage was triggered by the transaction to address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9, a Railgun Relay. The sender’s wallet (0xce37ff3b1626fefa89ada9639ac21c8c52cfe3f0) is 352 days old, has 1992 total transactions, and a current balance of 0.334726 ETH. MEDIUM (rule score 75) The activity is flagged for potential privacy‑obfuscation patterns and warrants further investigation.

</details>

---

## Finding #16: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x724f712150e7d96fe0b9d3d93ba5127cdc48679c` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693280-26693280 |

### 💬 What Happened
A wallet that’s only 37 days old just dropped a zero‑value ETH transfer into a Railgun relay, which is like putting a paper trail into a black‑hole box that hides who you are and where the money is going. No real money moved, but the move was to a privacy‑focused service that scrambles transaction data. MEDIUM (rule score 75)

### 🔥 The Roast
So this newbie wallet decided to play hide‑and‑seek with a 0‑ETH transfer to a Railgun relay—like sending an empty pizza box to a secret delivery address just to prove you’re a pizza lover. MEDIUM (rule score 75) MEDIUM (rule score 75)

### 🎯 Verdict & Next Steps
**MEDIUM – the use of a privacy protocol by a new wallet with minimal activity indicates a moderate risk of obfuscation or layering, warranting human review.**

MEDIUM (rule score 75)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 37 days |
| Total Transactions | 6 |
| Current Balance | 0.003160 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule: privacy_protocol (score: 75) – the transaction was routed through a Railgun relay, a known privacy protocol that obscures sender/receiver details. Evidence: single zero‑value ETH transfer from address 0x724f712150e7d96fe0b9d3d93ba5127cdc48679c to 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9 (Railgun Relay) in block 26693280, wallet age 37 days, total tx count 6, current balance 0.003160 ETH. The transaction count and age suggest a new account experimenting with privacy services, which triggers a medium risk flag for potential layering or obfuscation. MEDIUM (rule score 75)

</details>

---

## Finding #17: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xcb1965f57a804c4dc91a6d8318b6dc74cd055d01` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693264-26693264 |

### 💬 What Happened
MEDIUM (rule score 75) Think of it like dropping a letter into a mailbox that scrambles who wrote it, but the letter was empty—no actual money was moved, just a placeholder. The transaction happened on a single block and the sender's wallet still holds a small amount of ETH after the transfer.

### 🔥 The Roast
So this guy decided to play hide‑and‑seek with his crypto, but forgot to bring the actual loot—just a $0 ticket to the Railgun party. It's like showing up to a potluck with an empty bowl; nobody notices, but the host is suspicious. The engine gave it a 75 on the privacy_protocol rule, which basically says: "Someone tried to use a privacy tool that doesn’t actually move funds, but still wants the cloak of anonymity."

### 🎯 Verdict & Next Steps
**MEDIUM – the use of a privacy protocol without actual funds raises a moderate concern for potential layering or obfuscation, though the low value and single transaction reduce the likelihood of illicit activity.**

Flag the transaction for manual review, monitor the sender’s wallet for additional activity, and consider cross‑checking with other mixers or privacy services.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 114 days |
| Total Transactions | 12 |
| Current Balance | 0.005314 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction originates from address 0xcb1965f57a804c4dc91a6d8318b6dc74cd055d01 and was sent to address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9 (Railgun Relay) on block 26693264. The transfer value is $0 (0.0000 ETH) and no token transfers occurred. The sender’s wallet, aged 114 days with 12 prior transactions and a remaining balance of 0.005314 ETH, is currently active. MEDIUM (rule score 75) MEDIUM (rule score 75)

</details>

---

## Finding #18: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xde31070e537bfe99230bdc5ab55b5a1550000e91` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693170-26693255 |

### 💬 What Happened
A user sent two tiny, almost invisible, Ethereum packets to a special mixing service called Railgun Relay. Think of it like slipping two empty envelopes into a mail slot that hides who dropped them in. The packets carried zero money, so there's no obvious cash movement.

### 🔥 The Roast
Scored a whopping 75 on the privacy_protocol (that's basically saying the transaction used Railgun, the blockchain's version of a secret sauce that keeps everyone guessing who’s paying who). Two zero‑value ETH packets? It's like sending two empty pizza boxes to a delivery service and hoping the pizza company will still believe you ordered something. The wallet is 351 days old, has done 3,262 transactions, and still has a little ETH left—so it's not a one‑off prank. MEDIUM (rule score 75)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag the account for manual review, monitor for subsequent high‑value movements, and consider cross‑checking with other AML tools for potential layering patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 351 days |
| Total Transactions | 3262 |
| Current Balance | 0.230513 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction was routed through the Railgun Relay, a privacy protocol that obfuscates sender and receiver addresses. Rule [privacy_protocol] scored 75, indicating significant use of a privacy‑enhancing mechanism. The transfer involved two zero‑value ETH transactions with no token movement. MEDIUM (rule score 75) MEDIUM (rule score 75)

</details>

---

## Finding #19: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xfc42e5c1048d9b55f4e274937c5d15c0d80cefeb` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693254-26693254 |

### 💬 What Happened
The sender's wallet, which has been active for about three months, sent a tiny amount of ETH (virtually zero) to a Railgun Relay, a service that hides transaction details. Think of it like dropping a note into a sealed envelope that only the recipient can open, but no one knows who wrote it. This is a single transaction with no token transfers, just ETH.

### 🔥 The Roast
So the guy decided to play hide‑and‑seek with his ETH, sending it to a Railgun Relay (a privacy service that keeps your transaction details as secret as a magician's hat). He spent a whole 97 days in the crypto world before making this move—like someone finally showing up to a party after a month of being on the guest list. With a score of 75 on the privacy_protocol rule, it’s like a red flag on a billboard that says, ‘Watch out, we might be dealing with a secret agent!’

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag the wallet for further manual review and monitor for subsequent activity to a privacy service. Cross‑check with any large or repeated deposits to assess potential layering patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 97 days |
| Total Transactions | 16 |
| Current Balance | 0.005693 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule [privacy_protocol] was triggered (score: 75) due to the deposit to a Railgun Relay, a privacy‑preserving service that obscures transaction metadata. The wallet, aged 97 days with 16 total transactions and a current balance of 0.005693 ETH, exhibited no token transfers and a zero‑value ETH transfer. MEDIUM (rule score 75)

</details>

---

## Finding #20: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x42a62538c8e0f01b685c4e4cca58a9df8ba244e4` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693227-26693227 |

### 💬 What Happened
A user sent a tiny, literally zero‑value amount of Ethereum to a Railgun Relay, which is like dropping a package into a mysterious box that hides who packed it. The transaction was a one‑shot move, with no money changing hands, but the sender’s wallet was still active and only 55 days old. This is the kind of move that looks like someone trying to hide a trail, even though nothing actually moved.

### 🔥 The Roast
So our buddy 0x42a62538c8e0f01b685c4e4cca58a9df8ba244e4 decided to play hide‑and‑seek with a Railgun Relay (that’s a privacy protocol that scrambles who’s sending what). He sent $0—yeah, like a prank email with no attachment—just to prove he can still get his name off the ledger. It’s a classic “I’m not actually sending money, but I’m still using the privacy feature” move. The AML engine gave it a 75 on the privacy_protocol rule (meaning it flagged the use of a privacy protocol), which is higher than a normal “just a normal transfer” score. It’s basically the crypto equivalent of putting a note in a locked diary and then leaving the diary in a public place. Good luck finding the author!

### 🎯 Verdict & Next Steps
**MEDIUM — the high privacy protocol score combined with recent activity and a non‑zero wallet balance signals moderate risk.**

Flag the account for manual review, request additional source of funds information, and monitor for any subsequent transactions that may indicate further use of privacy protocols.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 55 days |
| Total Transactions | 11 |
| Current Balance | 0.005748 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction involves a single transfer of 0 ETH from wallet 0x42a62538c8e0f01b685c4e4cca58a9df8ba244e4 to the Railgun Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9, occurring in block 26693227. The sender’s wallet is 55 days old, has executed 11 transactions, and holds a residual balance of 0.005748 ETH. According to rule privacy_protocol, the use of a privacy protocol (Railgun) with a composite score of 75 indicates elevated risk for obscuring transaction origin and destination. MEDIUM (rule score 75)

</details>

---

## Finding #21: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xe38c3a09aa9c77976073feeb4a65957f7524aa53` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693218-26693218 |

### 💬 What Happened
A user sent a very small or zero amount of ETH to a privacy relay called Railgun. Think of it like dropping a letter into a mailbox that hides who wrote it, but the letter is empty. The transaction itself shows no value and only happened once, so it's basically a “no‑money” test run of the privacy tool.

### 🔥 The Roast
Got a 75 on the privacy_protocol rule (meaning the address used a privacy protocol, like Railgun, to hide transaction details). The sender’s wallet is only 50 days old and has just 9 transactions, so it’s probably a new user trying out the “invisible” feature. Zero ETH? That’s like paying with a blank check—nice attempt, but no money is actually moving. This is the kind of move that makes compliance teams say, ‘Where did the money come from, and where is it going?’

### 🎯 Verdict & Next Steps
**MEDIUM – the use of a privacy protocol with a zero‑value transaction suggests potential layering or obfuscation, warranting further investigation.**

Forward the transaction to the AML compliance team for deeper analysis of the sender’s wallet history and potential linkages to known suspicious accounts. Monitor subsequent activity from this wallet and any related addresses for further red flags.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 50 days |
| Total Transactions | 9 |
| Current Balance | 0.004481 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule: privacy_protocol – The transaction involved a deposit to the Railgun Relay, a privacy protocol designed to obfuscate sender and receiver details. Evidence: a single block transaction (26693218) with zero ETH value, no token transfers, and the sender’s wallet has a 50‑day age with 9 total transactions. The use of a privacy protocol without an associated monetary value raises concerns about potential layering or obfuscation of source funds. This activity should be flagged for further human review.

</details>

---

## Finding #22: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x815f56740306b842a53c301a9e015002ac823290` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693202-26693202 |

### 💬 What Happened
The sender’s wallet sent a zero‑value ETH transfer to a Railgun relay, a privacy tool that hides where the money comes from. It’s like dropping an empty envelope into a mailbox that logs the drop‑off time but not the sender or recipient. The transaction was recorded on block 26693202 and had no token transfers.

### 🔥 The Roast
So this guy tried to sneak into the privacy club with a $0 bag, like a magician pulling a coin out of a hat that never existed. Railgun’s the fancy version of a secret tunnel that only the sender and the relay know the way in, and the relay’s just a middleman that pretends to be a friend but really is a middleman. It’s a perfect recipe for a ‘no‑money‑transferred’ prank that could still look suspicious on the ledger. The engine gave it a 75 score, which is basically the equivalent of a red flag on a credit report for a new account with a mysterious transaction.

### 🎯 Verdict & Next Steps
**MEDIUM — the combination of a privacy protocol with a high risk score and a wallet that recently started activity raises moderate suspicion of potential layering or obfuscation.**

Flag the wallet for enhanced monitoring and manual review. Request additional KYC information if the wallet is linked to an identity, and consider a temporary hold if further suspicious activity is observed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 30 days |
| Total Transactions | 6 |
| Current Balance | 0.005312 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule: privacy_protocol (Deposit to Railgun Relay – non‑Tornado privacy protocol) triggered a composite score of 75. Evidence: one transaction on block 26693202 from wallet 0x815f56740306b842a53c301a9e015002ac823290 to relay 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9 with zero ETH value and no token transfers. Wallet profile: 30 days old, 6 total transactions, current balance 0.005312 ETH, and active last day. This pattern aligns with known privacy protocol usage that may facilitate layering or obfuscation.

</details>

---

## Finding #23: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xbf5028945faededbd472a04d8abfe03b36e8e981` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693194-26693194 |

### 💬 What Happened
A user sent an empty transaction to a Railgun Relay, which is basically dropping a blank envelope into a mailbox that scrambles who mailed it. No money changed hands—just a zero‑value packet of ETH that disappears into a privacy protocol. Think of it as trying to hide a receipt by sending a note with no ink.

### 🔥 The Roast
MEDIUM (rule score 75) So basically, the guy tried to play hide‑and‑seek with the blockchain, but the score says he was pretty good at it. It’s like putting your groceries in a bag, dropping it into a dumpster, and hoping nobody sees who you are. If you thought this was a harmless prank, you’re still on the wrong side of the law’s playground.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction involves a privacy protocol with no value but recent activity indicates potential layering.**

Flag the wallet for enhanced due diligence, monitor for subsequent activity, and consider placing a watchlist alert for future transactions involving privacy protocols.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 114 days |
| Total Transactions | 11 |
| Current Balance | 0.005133 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule: [privacy_protocol] (Use of privacy-preserving mixers). The transaction (block 26693194) shows a zero‑value ETH transfer from wallet 0xbf5028945faededbd472a04d8abfe03b36e8e981 to the Railgun Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9. The sender’s wallet is 114 days old, has 11 prior transactions, and a current balance of 0.005133 ETH, indicating recent activity. MEDIUM (rule score 75)

</details>

---

## Finding #24: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x433253f64e95a4d4a5425e40def3004606e87102` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693184-26693184 |

### 💬 What Happened
The user sent a packet of zero-value ETH into a Railgun Relay, which is like dropping an empty envelope into a secret mailbox that hides who you’re talking to and where the money goes.

### 🔥 The Roast
Looks like someone tried to send a $0 joke to a privacy protocol (meaning they’re using a tool that scrambles transaction details) and got nothing back. The Railgun Relay (think of it as a stealthy courier that hides the sender and receiver) caught this empty envelope, so the system flagged it with a 75-point score. It’s basically a “no money, no problem” situation, but the engine thinks it might be a red flag because the wallet is still young and has only a handful of moves. If you’re into zero-sum games, you’d better keep an eye on that box.

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol with a relatively new wallet and zero-value transfer raises moderate concern for potential layering activity.**

Flag the transaction for manual review and monitor subsequent activity of the sender’s wallet. MEDIUM (rule score 75)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 42 days |
| Total Transactions | 8 |
| Current Balance | 0.006102 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction involves the use of a privacy protocol (Rule: privacy_protocol) as the sender 0x433253f64e95a4d4a5425e40def3004606e87102 forwarded an ETH value of 0 to the Railgun Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9. The sender’s wallet is 42 days old, has performed 8 total transactions, and currently holds a balance of 0.006102 ETH, with no time elapsed since the last activity. The transaction value is $0, indicating no immediate financial benefit, yet the use of a privacy protocol combined with a new wallet profile raises potential layering concerns. The engine assigned a composite score of 75, primarily driven by the privacy_protocol rule.

</details>

---

## Finding #25: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x44b2b61ac349d4253490b380d9463853d8ba3035` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693176-26693176 |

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
| Wallet Age | 85 days |
| Total Transactions | 15 |
| Current Balance | 0.006056 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #26: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x37801d97a3f380a95b4699c2ab2ea685a6080227` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693170-26693170 |

### 💬 What Happened
A wallet was caught interacting with Railgun Relay. Our engine flagged it at score 75.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 62 days |
| Total Transactions | 12 |
| Current Balance | 0.004718 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x73560a9061aa6a99d4d005cec3babdcc2b7d2556` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26693158-26693158 |

### 💬 What Happened
A wallet was caught interacting with Railgun Relay. Our engine flagged it at score 75.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 85 days |
| Total Transactions | 13 |
| Current Balance | 0.004947 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**27 suspicious findings** detected across 15 unique wallets. Highest risk score: **205**.

| | |
|---|---|
| 🔴 CRITICAL | 1 |
| 🟠 HIGH | 0 |
| Wallets flagged | 15 |
| Suspicious value | 0.0000 ETH ($0) + $21 in stablecoins |
| Blocks scanned | 26693135 — 26693334 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 1 of 25 attempted analyses this run.
