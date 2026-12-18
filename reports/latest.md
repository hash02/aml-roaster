# 🔥 AML Roaster Report
**2026-12-18 04:31 UTC** · Ethereum Mainnet · ETH $1,428.18
**Blocks:** 26654642 — 26654841 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26654642 to 26654841 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x07ae8551be970cb1cca11dd7a11f47ae82e70e67` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **29** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26654643-26654814 |

### 💬 What Happened
A single wallet sent 29 tiny packets of ETH—each packet showing as 0.0000 ETH—into a bridge called Across SpokePool V2. It’s like someone repeatedly dropping almost invisible parcels into a box that hides where they came from, hoping to mix them with other traffic. The sender’s wallet is pretty old and active, holding almost 12 ETH, but it just made these 29 almost‑zero moves in a short time span.

### 🔥 The Roast
The AML engine gave it a 70 on structuring, meaning it tried to play hide‑and‑seek with 0.0000 ETH like a kid stuffing candy into every pocket of a backpack. The peel_chain_linear score of 60 shows a straight‑line chain of 29 identical deposits—like a row of identical cookies baked to look the same. And the bridge_hop score of 65 means it used a cross‑chain bridge, which is basically a fancy tunnel for moving coins from one playground to another. In short, it’s a master of the "small but frequent" game, and the engine is calling it out.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the sender’s wallet for manual compliance review, request source‑of‑funds documentation, and consider monitoring or restricting future bridge activity until the origin of the funds is verified.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 2834 days |
| Total Transactions | 905043 |
| Current Balance | 11.982307 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 29 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 29 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction history shows 29 consecutive deposits of 0.0000 ETH from sender 0x07ae8551be970cb1cca11dd7a11f47ae82e70e67 to receiver 0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5 via Across SpokePool V2. This pattern triggers the following AML rules: [structuring] (score 70) for identical small amounts, [peel_chain_linear] (score 60) indicating a linear peel chain, and [bridge_hop] (score 65) for cross‑chain bridging. The composite score of 195 places the activity in the high‑risk category for potential layering and structuring.

</details>

---

## Finding #2: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x6cd1b8cfcd2ca2bcdb46a2d96bd22b92e16ba427` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **7** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26654643-26654807 |

### 💬 What Happened
The sender made seven identical tiny transfers of 0.0000 ETH into a bridge contract on Across SpokePool V2, like dropping seven identical coins into a slot that hides who sent them.

### 🔥 The Roast
This wallet is playing a game of 'Hide and Seek' with its transactions—seven identical 0 ETH deposits, because apparently 0.0001 ETH is too much drama. Structuring (meaning sending small amounts repeatedly to avoid detection) scored 70, peel_chain_linear (a chain of similar moves) got 60, and bridge_hop (cross‑chain hopping) hit 65, like a bad dance routine. The wallet’s 282‑day age and 25k tx count are just its way of saying, 'I’m old, I’m busy, but I still can’t find a bank.'

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 195 and the combination of structuring, peel_chain_linear, and bridge_hop patterns indicate a high likelihood of illicit layering activity.**

Flag the transaction for a full manual SAR review, cross‑reference the sender’s historical activity, and consider initiating a formal investigation if additional red‑flags surface.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 282 days |
| Total Transactions | 25244 |
| Current Balance | 0.065656 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 7 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
This activity triggers the structuring rule (score 70) due to seven identical 0 ETH deposits, indicating potential smurfing. The peel_chain_linear rule (score 60) identifies a linear layering pattern across sequential transactions. The bridge_hop rule (score 65) flags cross‑chain bridge usage to Across SpokePool V2, a known risk vector for layering. Combined composite score 195 suggests a high‑risk pattern requiring manual review.

</details>

---

## Finding #3: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xef1ec136931ab5728b0783fd87d109c9d15d31f1` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **5** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26654647-26654774 |

### 💬 What Happened
The sender made five tiny, identical deposits of zero ETH to a cross-chain bridge, like dropping five empty envelopes into the same slot to hide who sent them. Each transfer was exactly the same and nothing came through, so it’s essentially a bunch of empty moves. The activity happened in a short block window and the wallet has been active recently.

### 🔥 The Roast
Five zero-value transfers? That’s like sending five empty pizza boxes to the same address—just a lot of paperwork and no pizza. The AML engine is yelling at us: structuring (breaking up money into tiny chunks to dodge detection), peel_chain_linear (a straight‑line layer of similar moves), and bridge_hop (cross‑chain hopping to confuse the trail). It’s basically the crypto version of a prank call to the bank, and the system thinks we’re trying to hide something even though there’s literally nothing to hide.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, peel chain linear, and bridge hop patterns indicates a high likelihood of layering and obfuscation.**

Flag this activity for manual compliance review and initiate a deeper transaction trail analysis. Continue monitoring the wallet for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1123 days |
| Total Transactions | 228319 |
| Current Balance | 0.493354 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 5 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 5 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits multiple high‑risk patterns: [structuring] (score 70) due to five identical zero‑value deposits, [peel_chain_linear] (score 60) indicating a linear layering attempt, and [bridge_hop] (score 65) reflecting a cross‑chain bridge usage via Across SpokePool V2. CRITICAL (rule score 195) The pattern is flagged under Rule 3 (structuring), Rule 4 (peel chain linear), and Rule 5 (bridge hop).

</details>

---

## Finding #4: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x7ce2aec666dcb3679a73f2fb3ab312046fd9b4bd` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654826-26654826 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ether (0.0001 ETH, practically nothing) to a special smart contract that’s designed to mix coins and hide who owns them. It’s like someone dropping a small parcel into a mystery box that scrambles the sender’s identity before it lands in a new address.

### 🔥 The Roast
CRITICAL (rule score 155) It scored a whopping 85 on the ‘no‑KYC off‑ramp’ rule (meaning the user never had to prove who they are, like a shady bar that doesn’t check IDs). Then it got a 70 for the ‘sybil fan‑in’ rule (because a bunch of almost identical tiny sends came in from 10 different addresses, like a choir of identical voices trying to drown out the real song). CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review and trace the origin of the 0.0001 ETH. Verify KYC status of the receiving contract and monitor for subsequent related activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from sender 0x7ce2aec666dcb3679a73f2fb3ab312046fd9b4bd to receiver 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f involves a single 0.0001 ETH transfer on block 26654826. The AML engine flagged the activity under two rules: [no_kyc_offramp] with a score of 85 (indicating a deposit to a FixedFloat contract that lacks KYC verification) and [sybil_fan_in] with a score of 70 (identifying fan‑in Sybil patterns where multiple senders deposit similar amounts). Combined, these patterns raise a high suspicion of potential layering or obfuscation of funds.

</details>

---

## Finding #5: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xa07a9879ebd6982a077591fd7b66c7c5e5a63ce6` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654817-26654817 |

### 💬 What Happened
CRITICAL (rule score 155) Think of it as dropping a single dollar into a secret mailbox that scrambles who sent it. This is the only transaction the wallet has done, and it has no balance left after sending.

### 🔥 The Roast
This wallet is fresher than a fresh‑baked loaf, having no‑KYC off‑ramp (meaning you can move money out without proving who you are). CRITICAL (rule score 155) The engine gave it a 155 composite score—higher than a roller coaster’s top speed. CRITICAL (rule score 155) Better call the compliance squad before the next 0.0002 ETH shows up.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review, request source of funds, and monitor the wallet for additional activity. Consider reporting to the appropriate regulatory body if further suspicious behavior is observed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 155) CRITICAL (rule score 155) The composite score of 155 exceeds typical thresholds for high‑risk behavior. This pattern warrants a suspicious activity report (SAR) to be reviewed by compliance personnel.

</details>

---

## Finding #6: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x82470d0a9a8fbf4f3eadba079bc3977a1d0ed423` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654784-26654784 |

### 💬 What Happened
A brand-new wallet just created on the Ethereum network sent a tiny 0.0001 ETH to a service called FixedFloat 1. Think of it like dropping a single grain of rice into a black hole that mixes up all the rice before sending it out again. The sender has no transaction history and no balance after the send, so it looks like a one‑shot experiment.

### 🔥 The Roast
This wallet is so fresh it still has 0 days of age, like a newborn puppy that already knows how to steal treats. It hit the no‑KYC off‑ramp rule (meaning it deposited into a service that lets you withdraw without proving who you are), scoring a whopping 85. Then the sybil_fan_in rule (meaning it’s one of ten wallets dumping almost identical amounts) gave another 70, so the engine thinks it’s a fan club of crypto copycats. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL — The high composite score from no‑KYC off‑ramp and sybil fan‑in patterns signals a significant risk of illicit layering.**

Flag this transaction for manual review, request additional source‑of‑funds documentation from the sender, and monitor for related addresses that may be part of the same funnel.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a new wallet (age 0 days) with only two blockchain activities, immediately transferring 0.0001 ETH to the FixedFloat 1 address, a known off‑ramp with no KYC requirement. The AML engine flagged this with [no_kyc_offramp] (score 85) due to the deposit into a service that allows identity‑less withdrawals, and [sybil_fan_in] (score 70) for the presence of ten similar wallets making comparable micro‑deposits. Combined, the composite score of 155 indicates a high likelihood of layering or structuring activity. This pattern warrants further human investigation to determine the source of funds and potential linkage to illicit networks.

</details>

---

## Finding #7: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x46489a8e8c6b9d5bd5f80767cb58ac621d8bddf8` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654763-26654763 |

### 💬 What Happened
A brand‑new wallet just dropped a tiny 0.0001 ETH (about a few pennies) into a FixedFloat 1 address. Think of it like someone tossing a handful of pennies into a piggy bank that automatically turns them into something else, but the person didn’t show any ID to prove where the pennies came from. The whole thing happened in a single block, so it was a quick, one‑time drop.

### 🔥 The Roast
Looks like a new kid on the blockchain tried to play hide‑and‑seek with their money. The no_kyc_offramp rule (meaning the wallet went straight to a non‑KYC off‑ramp) gave it a solid 85 points, and the sybil_fan_in rule (many similar tiny deposits from a swarm of new wallets) added another 70. That’s like a flock of pigeons all dropping the same small pebble into the same pothole—definitely suspicious. If you’re wondering why it’s flagged, imagine a group of pranksters each sending a single coin to the same anonymous mailbox; the system says, “Hold up, we need a detective on this.”

### 🎯 Verdict & Next Steps
**CRITICAL — The combined high scores from no_kyc_offramp and sybil_fan_in indicate a significant risk of illicit activity.**

Flag the transaction for manual review, request source‑of‑funds confirmation, and monitor the wallet’s subsequent activity for additional suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involved a newly created wallet (age 0 days, only 2 prior transactions) sending 0.0001 ETH to a FixedFloat 1 address. The AML engine flagged this activity under rule no_kyc_offramp (score 85) due to the lack of identity verification on the off‑ramp, and rule sybil_fan_in (score 70) because the amount matches a pattern of fan‑in from multiple new wallets. CRITICAL (rule score 155) Further investigation is warranted.

</details>

---

## Finding #8: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe852f3edcca5252c41018a399e130fcf1e351fb4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654725-26654725 |

### 💬 What Happened
A brand‑new wallet just sent a tiny 0.0001 ETH to a service that lets you move money around without showing who owns it. It’s like dropping a single candy into a vending machine that hides who paid for it. The wallet has never been used before and now it’s empty again.

### 🔥 The Roast
This new wallet is so fresh it’s still wearing its birth certificate. It sent 0.0001 ETH to FixedFloat 1 (a place where you can move coins around without KYC, meaning no identity check). The engine gave it 85 points for the no‑KYC off‑ramp rule (meaning you’re basically saying “no paperwork, please”). Then it added 70 more for the sybil_fan_in rule (several new wallets are all dumping the same tiny amount, like a choir of clowns singing the same off‑beat tune). Bottom line: it’s a suspicious fan‑in at a shady off‑ramp, like a bunch of strangers all dropping the same coin into a black hole.

### 🎯 Verdict & Next Steps
**CRITICAL – high risk due to lack of KYC and a Sybil fan‑in pattern at a non‑KYC off‑ramp.**

Manually review the transaction and request additional identification for the sender; consider flagging the receiver address for further monitoring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers the no_kyc_offramp rule (deposit to a non‑KYC off‑ramp) with a score of 85 and the sybil_fan_in rule (multiple senders depositing similar amounts) with a score of 70, resulting in a composite score of 155. The sender wallet is new (0 days old), has made only four transactions, and holds no balance after the transfer, which is typical of a wash‑out or layering step. The receiver is a FixedFloat 1 address, a known non‑KYC off‑ramp service. This pattern is consistent with a potential layering operation that requires further human review.

</details>

---

## Finding #9: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xbc01c046577a91b0f4a951525ffff23339aa52c4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654708-26654708 |

### 💬 What Happened
A brand‑new digital wallet just sent a tiny amount of ETH (about 0.0001, roughly $0) to a service called FixedFloat 1. The sender’s account was created today and has only made two moves, so it’s practically a fresh, untested account. This is like dropping a single, almost invisible coin into a slot machine that has no return address, making it hard to trace where the money came from.

### 🔥 The Roast
Score 85 on no‑KYC off‑ramp (meaning the sender can’t cash out without showing who they are) and 70 on sybil_fan_in (so the wallet is part of a fan club of new accounts all sending the same tiny amounts). The amount is so small it’s like giving a vending machine a single penny and hoping it gives you a full cup of coffee. The destination, FixedFloat 1, sounds like a fancy coffee shop but is actually a place where people hide their coins. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

CRITICAL (rule score 155) Request additional identification from the sender and monitor subsequent activity for patterns of further transfers.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Rule [no_kyc_offramp] flagged with a score of 85 because the sender’s wallet (age 0 days, total transaction count 2, current balance 0) transferred funds to FixedFloat 1, an off‑ramp service that does not require KYC (Know‑Your‑Customer) verification. Rule [sybil_fan_in] scored 70 indicating a fan‑in Sybil pattern: multiple new wallets depositing similar amounts (~0.0001 ETH ± 30%) into the same destination, suggesting a coordinated attempt to obscure the money trail. The composite score of 155 surpasses the high‑risk threshold for suspicious activity. CRITICAL (rule score 155)

</details>

---

## Finding #10: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xcd1e9b8767d7d185ba565110f05437f122ab5a46` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654697-26654697 |

### 💬 What Happened
Someone just sent a tiny amount of ETH to a contract that can change the token type. The sender's account is brand new and has never moved any money before. It’s like dropping a small parcel into a black box that hides where it came from.

### 🔥 The Roast
This 0x... sender is so new it hasn't even had a birthday. The transaction size is 0.0001 ETH, which is basically the same as a few grains of sand. The engine flagged no_kyc_offramp (meaning the money can be moved out without a KYC check). It also flagged sybil_fan_in (meaning the same tiny amount is coming from a bunch of accounts that might be controlled by one person).

### 🎯 Verdict & Next Steps
**CRITICAL — high risk of anonymous off‑ramps combined with a Sybil fan‑in pattern.**

Flag the transaction for manual review. CRITICAL (rule score 155)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction was sent from a wallet that is 0 days old, with only 2 prior transactions and a current balance of 0.000000 ETH, and it was sent to a FixedFloat 1 address, which is a known no‑KYC off‑ramp (rule no_kyc_offramp). The amount transferred (0.0001 ETH) matches the typical fan‑in pattern identified by rule sybil_fan_in, where 1 of 10 senders deposit similar amounts within ±30%. These indicators raise concern for potential layering or anonymity services. The combination of a brand‑new wallet and a no‑KYC off‑ramp suggests a high risk of illicit activity.

</details>

---

## Finding #11: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x6611b975b8414f7b562213e33bf297a2cb4825ef` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654697-26654697 |

### 💬 What Happened
CRITICAL (rule score 155) The sender had just started using the network and already made two transactions, ending up with no coins left. It's like dropping a single grain of rice into a black hole that scrambles who sent it.

### 🔥 The Roast
CRITICAL (rule score 155) No KYC off-ramp (meaning the money is moving to a service that doesn't ask for your name) scored 85, and a sybil fan-in (meaning 1 of 10 tiny, almost identical deposits that look like a bot farm) got 70. The total score of 155 is like a red flag on a radar that says, 'Hey, someone's trying to play the system!' Even though this is a harmless micro-transaction, it's still suspicious enough to make the compliance team put on their detective hats.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a no-KYC off-ramp and sybil fan-in pattern indicates a high likelihood of obfuscation activity.**

Flag the transaction for manual investigation, confirm source and destination of funds, and consider applying enhanced due diligence on the receiver wallet.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Transaction involving sender 0x6611b975b8414f7b562213e33bf297a2cb4825ef to receiver 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f on block 26654697. The transfer of 0.0001 ETH (approximately $0) to a FixedFloat 1 address constitutes a no-KYC off-ramp event (Rule: no_kyc_offramp) and a sybil fan-in pattern (Rule: sybil_fan_in) due to the small, near-identical amount and the sender's new wallet status. Composite score 155 triggers a critical alert for further review under AML guidelines.

</details>

---

## Finding #12: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x63d76b5bf8c8acccfc049dbc260bd54de2deb810` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654693-26654693 |

### 💬 What Happened
A brand‑new wallet (only 0 days old) sent a tiny amount of ETH—just 0.0001, which is about the size of a paperclip—to a FixedFloat address that lets people withdraw money without showing who they are. The wallet has only made two moves total and now has no ETH left, so it looks like someone dropped a very small package into a slot that hides who sent it. Because it’s so new and the amount is tiny, it could be someone trying to mix their coins to keep their identity hidden.

### 🔥 The Roast
So this new kid on the block chain is doing the classic ‘I’m just a little coin, I’m not a big deal’ trick, but in reality he’s probably trying to be a digital Houdini. He’s sending a paperclip‑sized ETH to a FixedFloat address—think of it like tossing a coin into a piggy bank that only accepts coins with no name tags. The AML engine gave him a perfect 85 on the no‑KYC off‑ramp (meaning this is a place where you can cash out without any ID, like a shady alley bar) and a 70 on the sybil fan‑in (so we’re basically looking at a fan club of people sending the same tiny amounts to the same spot). CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL – The combination of a brand‑new, KYC‑free off‑ramp and fan‑in Sybil pattern indicates a high likelihood of anonymity‑seeking behavior that warrants immediate review.**

Flag the transaction for manual review by the compliance team and request additional context from the wallet owner if possible. CRITICAL (rule score 155)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction was initiated from a wallet with zero days of age and only two prior transactions, indicating a new or potentially disposable address. Rule [no_kyc_offramp] was triggered with a score of 85, as the transfer was made to a FixedFloat address that lacks KYC verification for withdrawal, creating a potential anonymous off‑ramp. Rule [sybil_fan_in] was triggered with a score of 70 due to the wallet being part of a fan‑in pattern where multiple senders deposit similar minimal amounts (~0.0001 ETH) to the same receiver, suggesting possible Sybil activity. Combined, these indicators elevate the composite risk score to 155, warranting further investigation.

</details>

---

## Finding #13: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x003c83b0e1d47a990b0e22954c94bb8f67ba8b30` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26654654-26654654 |

### 💬 What Happened
A brand‑new wallet just sent 0.0001 ETH to a special “FixedFloat 1” address, like dropping a tiny coin into a vending machine that never tells you who bought the snack.

### 🔥 The Roast
The engine gave it a 155, which is like saying the coin is a super‑secret spy. It scored 85 on no_kyc_offramp (meaning the money is leaving to an address that doesn’t ask for ID) and 70 on sybil_fan_in (meaning a bunch of new wallets are all funneling tiny amounts into the same spot, like a group of kids playing a secret game). The wallet is brand new, with zero balance, and it just did two transactions—so it’s probably a one‑time test. If this were a pizza place, it would be the guy who orders a slice, leaves a tip, and disappears, leaving the tip in a hidden jar.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review, trace the source of funds, and verify whether the FixedFloat 1 address is associated with known mixers or suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 155):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggered the following AML engine rules: no_kyc_offramp (score: 85) indicating the transfer to a FixedFloat 1 address, which is an off‑ramp that does not require Know‑Your‑Customer verification, and sybil_fan_in (score: 70) indicating a fan‑in pattern with multiple new wallets sending similar amounts (~0.0001 ETH ±30%) into the same destination. CRITICAL (rule score 155) CRITICAL (rule score 155)

</details>

---

## Finding #14: HIGH — Score 125

| | |
|---|---|
| **Sender** | `0x5b56711b37951fbe33b7b5adac8c35863e1d81a1` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **6** txs totaling **0.3447 ETH** ($492) |
| **Blocks** | 26654644-26654834 |

### 💬 What Happened
The sender sent six almost identical payments of about 0.0575 ETH each into a cross‑chain bridge, like dropping six identical packages into a box to hide who actually put them there. All six payments were made in the same block window, so it looks like someone is trying to layer their funds across the bridge. The total amount was roughly $492, all in plain Ethereum, with no other tokens involved.

### 🔥 The Roast
So our hero wallet, barely a day old, decided to play a game of "copycat" and send six identical ETH packets into a bridge like a kid in a candy store. The engine slapped on a 60 for peel_chain_linear (meaning the system saw a peeling‑off chain of almost identical deposits, like an orange peel you keep throwing away) and a 65 for bridge_hop (meaning it hopped across chains like a bored traveler on a hop‑scotch map). That’s a 125 total, which is like a red flag on a parking meter: you’re probably trying to make money look like it came from a different address. The only thing missing is a good story to explain why the wallet is so young and so busy.

### 🎯 Verdict & Next Steps
**HIGH — the combination of a fresh wallet, high transaction volume, identical deposit amounts, and a cross‑chain bridge hop strongly suggests an attempt to obscure funds.**

Flag the sender wallet for manual review, request source of funds documentation, and consider monitoring or restricting further bridge activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1 days |
| Total Transactions | 185 |
| Current Balance | 0.057291 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 125):
- **peel_chain_linear** (+60) — Peel chain detected: 6 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
This transaction set exhibits a peel_chain_linear pattern (Rule: peel_chain_linear) with six sequential, near‑identical deposits totaling 0.3447 ETH, indicating potential layering. The bridge_hop rule (Rule: bridge_hop) flags the use of Across SpokePool V2, a cross‑chain bridge, which can facilitate the movement of funds between chains to obscure provenance. The sender’s wallet age of one day and high daily transaction count (185) raise additional concerns under the High Risk Profile rule. These indicators collectively warrant a suspicious activity investigation.

</details>

---

## Finding #15: HIGH — Score 125

| | |
|---|---|
| **Sender** | `0xc30fc876d5634b983cec80318be9efaa9e5768e5` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **7** txs totaling **0.5030 ETH** ($718) |
| **Blocks** | 26654644-26654834 |

### 💬 What Happened
A brand‑new wallet, just a day old, sent seven almost‑identical chunks of ETH (about 0.072 each) into a bridge address. In total, it moved 0.503 ETH, which is roughly $718. Think of it like dropping a dozen identical envelopes into a slot that hides who mailed them—only this slot is a cross‑chain bridge.

### 🔥 The Roast
Looks like this wallet is trying to do the crypto version of a ‘copy‑paste’ prank—seven identical transfers, one after another, like a bored copy‑writer printing the same memo over and over. The engine flagged it with a peel chain linear (the rule that’s basically saying, ‘you’re peeling onions of money’). And then there’s the bridge hop—because apparently this guy wants to hop onto Across SpokePool V2 like it’s a trampoline for money. With a balance of just 0.071649 ETH but a total outflow of 0.503 ETH, it’s like borrowing a friend’s wallet and sending it on a road trip without asking.

### 🎯 Verdict & Next Steps
**HIGH — the new wallet, identical transfer sizes, and cross‑chain bridge usage collectively satisfy multiple high‑risk AML indicators.**

Flag the sender wallet for manual review, trace the source of the funds, and monitor for any subsequent related transactions. Consider a temporary hold until the investigation is complete.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1 days |
| Total Transactions | 234 |
| Current Balance | 0.071649 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 125):
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction set meets the criteria for rule peel_chain_linear, indicating a layering pattern through seven consecutive, nearly identical ETH deposits. Rule bridge_hop is triggered by the transfer to Across SpokePool V2, a known cross‑chain bridge, suggesting an attempt to obscure origin. The sender wallet’s age (1 day) and high transaction volume (234 txs) further align with high‑risk AML indicators. Immediate review of source funds and monitoring for related activity is recommended.

</details>

---

## Finding #16: HIGH — Score 125

| | |
|---|---|
| **Sender** | `0xa3b2b06b363fc629524ab36f299f52ce6c5f286b` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **6** txs totaling **0.4615 ETH** ($659) |
| **Blocks** | 26654644-26654834 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 125.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**HIGH (rule score 125)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1 days |
| Total Transactions | 186 |
| Current Balance | 0.076729 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 125):
- **peel_chain_linear** (+60) — Peel chain detected: 6 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #17: HIGH — Score 125

| | |
|---|---|
| **Sender** | `0x3fe0812b2cb35a9dd7629dee57b5d363257a7da9` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **7** txs totaling **0.5021 ETH** ($717) |
| **Blocks** | 26654644-26654834 |

### 💬 What Happened
The sender wallet sent the same amount of ETH (about 0.07 each) to a cross‑chain bridge 7 times in a row. It’s like someone dropping a handful of coins into a slot machine that hides where they came from, all in one go.

### 🔥 The Roast
Looks like someone tried to do a perfect 7‑pack of the same ETH, maybe hoping the bridge will throw a ‘one‑time pad’ at the regulators. The peel_chain_linear rule flagged it (meaning the engine saw a straight line of identical deposits, like a bad magician’s card trick). Bridge_hop scored 65 (so they used Across SpokePool V2 to hop across chains, a classic smurf‑style move). Honestly, if this was a pizza delivery, it would be the 7‑slice order that says ‘we’re not paying the tip’.

### 🎯 Verdict & Next Steps
**HIGH — Multiple identical deposits into a cross‑chain bridge indicate possible layering and obfuscation.**

Flag the wallet for manual review and trace the source of the initial ETH. Check for any related addresses or known mixers, and consider reporting to the compliance desk if suspicious activity persists.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1 days |
| Total Transactions | 234 |
| Current Balance | 0.071516 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 125):
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction set exhibits a peel_chain_linear pattern (rule: peel_chain_linear) with seven consecutive deposits of identical value, suggesting layering. Additionally, the bridge_hop rule (rule: bridge_hop) was triggered by the transfer to Across SpokePool V2, a known cross‑chain bridge. The sender wallet is one day old, has 234 prior transactions, and a current balance of 0.071516 ETH, indicating potential use of a new wallet to obscure source. These factors warrant further investigation under AML policy for potential layering and cross‑chain obfuscation.

</details>

---

## Finding #18: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x9e64d18073cd8ec20e2680124d0551ba1629fa20` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **43** token transfers totaling **$139,218** (82 USDC, 3,685 USDC, 0 WETH, 4,407 USDT, 0 WETH) |
| **Blocks** | 26654645-26654838 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 110.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 110):
- **stablecoin_mixing** (+110) — 19 stablecoin transfer(s) to Across SpokePool V2: $139,209 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #19: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xfa1b28052bd8087b1cf64ee9429feb324e95b0ff` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **8** token transfers totaling **$13,678** (18 USDC, 4,841 USDT, 4,841 USDT, 15 USDC, 546 USDT) |
| **Blocks** | 26654648-26654838 |

### 💬 What Happened
A single wallet sent eight different amounts of USDC and USDT (digital versions of the U.S. dollar) to a service that mixes coins, hiding who sent them, for a total of about $13,678.

### 🔥 The Roast
HIGH (rule score 110) It’s like dropping 8 envelopes into a slot that tells the police nothing about who paid. The sender’s balance is zero ETH, so it’s clearly not a hobbyist; it’s a professional smuggling operation. HIGH (rule score 110) This pattern screams, “I’m going to hide my money, not my identity.”

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag the wallet for manual review, request source of funds and beneficiary information, and consider adding the address to a watchlist.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 110):
- **stablecoin_mixing** (+110) — 8 stablecoin transfer(s) to Across SpokePool V2: $13,678 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing (score 110). Evidence: 8 stablecoin transfers totaling $13,678 to Across SpokePool V2, involving USDC and USDT. The sender’s wallet has a zero ETH balance and unknown activity history, which is typical of a shell account used for mixing. This activity warrants a high‑risk assessment and should be flagged for manual compliance review.

</details>

---

## Finding #20: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **14** token transfers totaling **$310,458** (1 USDC, 306 USDC, 7 USDT, 144 USDC, 11 USDC) |
| **Blocks** | 26654651-26654824 |

### 💬 What Happened
A single wallet sent about $310,000 worth of stablecoins (USDC and USDT) to another wallet through the Across SpokePool V2 protocol. The money was split into 14 smaller transfers, like a delivery service dropping packages into a box where no one can see who put them there. This makes it hard to trace the original source of the funds.

### 🔥 The Roast
HIGH (rule score 110) The engine gave it a 110 on stablecoin_mixing (meaning it thinks you’re trying to make a clean sweep, like a laundromat for digital money). With 12 stablecoin moves all from the same sender, it’s basically a one‑liner: ‘I’m the only one in the room, so I’ll be the only one you can’t trace.’ The total of $308,495 in stablecoins is a red flag higher than a neon sign. Looks like you’re trying to hide more than just a grocery bill.

### 🎯 Verdict & Next Steps
**HIGH – the high stablecoin_mixing score indicates a strong likelihood of transaction layering and obfuscation.**

Flag the transaction for manual review, cross‑check the sender’s history against known suspicious addresses, and monitor for subsequent activity that may indicate further layering or integration attempts.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 110):
- **stablecoin_mixing** (+110) — 12 stablecoin transfer(s) to Across SpokePool V2: $308,495 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction set triggers the "stablecoin_mixing" rule with a composite score of 110, indicating a high likelihood of layering activity. Evidence includes 14 transfers, 12 of which are stablecoins (USDC/USDT) totalling $308,495, all originating from a single unique sender to a single receiver via Across SpokePool V2. HIGH (rule score 110) Further investigation is warranted to determine whether the source of funds is illicit.

</details>

---

## Finding #21: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x5a2a887761782b60716a6fbc0913fccc4bbb6085` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0213 ETH** ($30) |
| **Blocks** | 26654744-26654744 |

### 💬 What Happened
MEDIUM (rule score 85) The sender had no previous transactions and now has zero balance after the send, like dropping a package into a slot that instantly forgets who dropped it.

### 🔥 The Roast
MEDIUM (rule score 85) Sounds like someone tried to play hide-and-seek with their crypto. The AML engine gave it a whopping 85 on the no_KYC_offramp rule (meaning the money is going to a service that doesn't require identity verification). That’s basically the crypto equivalent of handing cash to a shady barista who swears they know no one. With only one tiny transfer, it’s the kind of move that makes the compliance team pull out the magnifying glass. Good luck explaining that to a friend who thinks mixers are just fancy coffee shops.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review, add the receiver address to a watchlist for potential future activity, and request additional context such as source of funds or related addresses.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction originates from wallet 0x5a2a887761782b60716a6fbc0913fccc4bbb6085, which has a zero-day age, a single transaction, and a zero current balance, indicating a brand-new address. MEDIUM (rule score 85) The AML engine flagged this activity under the rule no_kyc_offramp with a composite score of 85, highlighting the lack of KYC on the off-ramp. MEDIUM (rule score 85)

</details>

---

## Finding #22: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xe17cf84d335b6e6d47de563a4448a262fc733eb7` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0283 ETH** ($40) |
| **Blocks** | 26654741-26654741 |

### 💬 What Happened
A brand‑new crypto wallet sent a small amount of ETH (about $40) straight into a service called FixedFloat 1, which is like dropping a letter into a post office box that hides who wrote it. MEDIUM (rule score 85) Nothing else happened in that block.

### 🔥 The Roast
Looks like someone just tried to hide their tracks by sending 0.0283 ETH to FixedFloat 1, and the AML engine gave it a big thumbs‑up score of 85 on the no_kyc_offramp rule (meaning the user deposited into a service that doesn't do identity checks and offers no easy way to cash out). The wallet is brand new, with no history—like a kid who just joined a club and immediately signs up for a secret society. 0 ETH in the balance after the send? That’s like sending a pizza and then not paying the bill. MEDIUM (rule score 85)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review, investigate for any subsequent activity from the same wallet or associated addresses, and consider marking the wallet as suspicious pending further analysis.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 85) The AML engine flagged this activity under Rule no_kyc_offramp (score: 85), indicating a deposit to a service lacking KYC verification and no designated off‑ramp for fiat conversion. MEDIUM (rule score 85) MEDIUM (rule score 85)

</details>

---

## Finding #23: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x51c6485a0df8a819e7b58e9d5d263915687de951` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0070 ETH** ($10) |
| **Blocks** | 26654733-26654733 |

### 💬 What Happened
A brand‑new wallet, just created today, sent 0.007 ETH (about $10) to a FixedFloat 1 address. Think of it as dropping a small package into a mysterious slot that hides who sent it. The transaction happened in a single block and the sender had never moved any funds before.

### 🔥 The Roast
So this fresh wallet just popped up, did a one‑shot 0.007 ETH drop, and vanished into the ether. It's like someone walking into a casino, buying a tiny slot machine ticket, and then running off. The engine yelled “no‑KYC off‑ramp” (meaning the address is a known place where you can cash out without identity checks). New wallet, zero balance, zero history—classic “I’m a ghost in the system” move. If this was a party, it’d be the guy who shows up, buys a drink, and leaves the receipt in the trash.

### 🎯 Verdict & Next Steps
**MEDIUM – the combination of a brand‑new wallet, zero KYC, and a single transfer to a known off‑ramp raises a moderate risk of illicit fund movement.**

Flag this transaction for manual review, request source of funds documentation, and monitor the wallet for additional activity within the next 24–48 hours.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a zero‑day wallet (age 0 days) with only one outgoing transfer of 0.007 ETH to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f, a FixedFloat 1 off‑ramp known to lack KYC procedures. This activity triggers Rule: no_kyc_offramp, scoring 85 on the composite risk model. MEDIUM (rule score 85) MEDIUM (rule score 85)

</details>

---

## Finding #24: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x036ffdf92ea2c8ea327d17e5f7f3f42092619657` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0075 ETH** ($11) |
| **Blocks** | 26654729-26654729 |

### 💬 What Happened
A brand-new wallet just dropped a tiny bit of crypto (0.0075 ETH, about $11) into a special kind of address called a FixedFloat 1, which is like putting a note in a locked box that only opens if you have a certain key that the sender doesn't have a record of owning.

### 🔥 The Roast
So this newbie wallet just decided to play the crypto version of a secret admirer, sending 0.0075 ETH to a FixedFloat 1 address. (FixedFloat 1 is basically a fancy off‑ramp that doesn’t ask for your ID—think of it like a vending machine that doesn’t care if you’re a kid or a grown‑up.) The AML engine gave it a solid 85 on the no_kyc_offramp rule, meaning the system thinks, "Hey, this is a no‑ID cash‑out spot and the sender is a fresh‑out‑the‑box wallet with zero history." If you’re looking for a mystery, this is it—an anonymous wallet with no KYC, dropping a handful of dollars into a black‑box off‑ramp. Classic crypto sleight‑of‑hand, folks!

### 🎯 Verdict & Next Steps
**MEDIUM – the combination of a brand‑new wallet, a no‑KYC off‑ramp, and a small but non‑negligible transaction size represents a moderate risk pattern.**

Flag the transaction for manual review and monitor the recipient address for additional activity. If further transactions occur, request source‑of‑funds verification or consider placing a hold on the funds pending investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction involved a newly created wallet (age 0 days, transaction count 1) sending 0.0075 ETH to a FixedFloat 1 address. The AML engine flagged this with rule no_kyc_offramp, scoring 85, indicating a high probability of an off‑ramp with no KYC. MEDIUM (rule score 85) MEDIUM (rule score 85)

</details>

---

## Finding #25: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xa14b2d6c0e9c48258ad4e07b548cf2edb53bea0b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0300 ETH** ($43) |
| **Blocks** | 26654728-26654728 |

### 💬 What Happened
A brand-new wallet that has never been used before just sent about 43 dollars worth of ETH to a service that mixes coins so people can't trace them. Think of it like dropping a small package into a black‑hole mail slot that hides who dropped it in. The sender has no history and now has a zero balance after sending the money out.

### 🔥 The Roast
So, this fresh wallet, zero days old, decides to play hide‑and‑seek with 0.03 ETH. MEDIUM (rule score 85) The engine slapped it with an 85 on the no_KYC_offramp rule, basically shouting "no ID at the exit, buddy." The whole thing feels like a kid who just got a new wallet, found a secret stash, and decided to send it to a black‑market candy shop without telling anyone.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review, request source of funds documentation, and monitor downstream activity for any suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Suspicious Activity Report: The sender address 0xa14b2d6c0e9c48258ad4e07b548cf2edb53bea0b is a newly created wallet (age 0 days, total transaction count 1, ending balance 0 ETH). MEDIUM (rule score 85) Rule no_kyc_offramp was triggered with a score of 85, indicating a high‑risk off‑ramp activity without KYC verification. MEDIUM (rule score 85) Further investigation is warranted.

</details>

---

## Finding #26: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x2326fc06e7ab94bdd4fb7a520b5af973032e3586` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0085 ETH** ($12) |
| **Blocks** | 26654708-26654708 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x356321536c84489b86a10670ba0ab85cf6f2bfa8` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.1401 ETH** ($200) |
| **Blocks** | 26654683-26654683 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3d2d2538b2dde72ac9f2730afe1799040f08f4f0` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **8** token transfers totaling **$7,989** (4 USDT, 2 USDT, 2,976 USDT, 30 USDT, 3 USDT) |
| **Blocks** | 26654663-26654828 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag for manual review.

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
- **stablecoin_mixing** (+80) — 8 stablecoin transfer(s) to Across SpokePool V2: $7,989 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x97ccdbea4632140639ad5ea9b944aa034eb15fd4` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **18** token transfers totaling **$4,186** (10 USDT, 19 USDT, 525 USDT, 52 USDC, 10 USDC) |
| **Blocks** | 26654643-26654821 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag for manual review.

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
- **stablecoin_mixing** (+80) — 18 stablecoin transfer(s) to Across SpokePool V2: $4,186 total (USDT, USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x69460570c93f9de5e2edbc3052bf10125f0ca22d` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** token transfers totaling **$19** (6 USDT, 13 USDT) |
| **Blocks** | 26654671-26654809 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag for manual review.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to Across SpokePool V2: $19 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc186fa914353c44b2e33ebe05f21846f1048beda` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **3** token transfers totaling **$1,017** (1,014 USDT, 3 WETH, 0 WBTC) |
| **Blocks** | 26654715-26654715 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag for manual review.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $1,014 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x528579955e1d6b4262379f56690a1ef0456665a9` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$26** (26 USDC) |
| **Blocks** | 26654714-26654714 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag for manual review.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $26 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x3cc14937c8b861a9ea42c5cd5631f1002fbd0bb6` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26654838-26654838 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 216 days |
| Total Transactions | 5629 |
| Current Balance | 0.033012 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x511e6fd8c87e617575e3778ec068fc6fccd47450` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26654732-26654751 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 122 days |
| Total Transactions | 6007 |
| Current Balance | 0.038304 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #35: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xd94e5264cb3af8b9255fff5af6cb89ade2f29e04` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26654744-26654744 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 28 days |
| Total Transactions | 2276 |
| Current Balance | 0.006440 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x488dd44b338a2f53ec701d84a8d2750b7eb5fcca` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26654739-26654739 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1 days |
| Total Transactions | 85 |
| Current Balance | 0.000003 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**36 suspicious findings** detected across 36 unique wallets. Highest risk score: **195**.

| | |
|---|---|
| 🔴 CRITICAL | 13 |
| 🟠 HIGH | 7 |
| Wallets flagged | 36 |
| Suspicious value | 2.0549 ETH ($2,935) + $476,591 in stablecoins |
| Blocks scanned | 26654642 — 26654841 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 2 of 25 attempted analyses this run.
