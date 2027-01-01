# 🔥 AML Roaster Report
**2027-01-01 05:52 UTC** · Ethereum Mainnet · ETH $1,592.36
**Blocks:** 26755236 — 26755435 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26755236 to 26755435 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x7f95af307142ef3e553b9647541c8d8b07449b54` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755426-26755426 |

### 💬 What Happened
A brand-new wallet sent a tiny fraction of ETH (like sending a single grain of rice) to a service that lets people move their crypto around without checking who they are. The transaction was so small that it would barely show up on a normal bank statement, but it still counts as a move in the blockchain.

### 🔥 The Roast
This little wallet is like a kid who just got a birthday present and immediately drops it into a black hole that doesn’t ask for a name—no-KYC off‑ramp (meaning you can dump your money into a place that doesn’t ask for ID). The engine also flagged a Sybil fan‑in (think a bunch of fake friends all sending the same tiny amount into the same pot) pattern. CRITICAL (rule score 155) It’s as if someone just opened a new bank account and tried to cash out through a shady ATM that never asks for a photo ID. The score of 155 is like the red flag that screams, “We’re not doing this on a regular day.”

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a brand‑new wallet, lack of KYC on the off‑ramp, and a Sybil fan‑in pattern indicates a high likelihood of suspicious activity.**

CRITICAL (rule score 155)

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involved a sender wallet with a 0‑day age and only two total transactions, sending 0.0001 ETH to FixedFloat 1. Rule [no_kyc_offramp] was triggered due to the lack of identity verification at the off‑ramp, scoring 85. Rule [sybil_fan_in] was also triggered because the wallet is part of a cluster of 13 senders depositing similar amounts, scoring 70. CRITICAL (rule score 155)

</details>

---

## Finding #2: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x8e6a55f6de0edeb8e1390db737f341d32e56975d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755406-26755406 |

### 💬 What Happened
A brand-new wallet sent a tiny amount of ETH (0.0001 ETH, about a few cents) to a mixing service called FixedFloat 1. It's like dropping a single coin into a black box that scrambles who it came from, so no one can easily trace the sender. Because the wallet is brand‑new and only has done two transactions, it raises a red flag for further look‑at.

### 🔥 The Roast
Looks like this wallet tried to play hide‑and‑seek with 0.0001 ETH. CRITICAL (rule score 155) Composite 155 is like getting a perfect score on the ‘How suspicious can I be?’ test. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

CRITICAL (rule score 155)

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 155) The engine flagged a fan‑in Sybil pattern (rule: sybil_fan_in) due to 13 similar senders contributing comparable amounts (~0.000 ETH ±30%). Composite score of 155 exceeds the critical threshold defined in the AML policy. CRITICAL (rule score 155)

</details>

---

## Finding #3: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x4be1c30c6c5f42feb3d896f54022e16b84a28475` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755366-26755366 |

### 💬 What Happened
A brand-new wallet just slipped 0.0001 ETH (about a few cents) into a FixedFloat 1 address, which is basically like dropping a tiny package into a secret slot that hides who sent it. The sender's account is only a day old, has only two transactions, and now has no balance left. In plain terms, someone just moved a very small amount of crypto into a service that doesn’t ask for any identity verification.

### 🔥 The Roast
So we have a fresh wallet, no KYC, sending a micro‑transaction to a place that’s basically a crypto version of a “no‑question‑asked” ATM. The engine flagged a no_KYC_offramp (meaning the sender is bypassing identity checks) and a sybil_fan_in (meaning many new wallets are all sending similar tiny amounts to the same place). It’s like a bunch of new kids all dropping the same handful of coins into the same anonymous piggy bank—classic Sybil party. The composite score of 155 is high enough that the system is shouting, “Hey, someone’s playing the mixing game!”

### 🎯 Verdict & Next Steps
**CRITICAL: The composite score of 155, driven by no‑KYC off‑ramp and Sybil fan‑in patterns, indicates a high likelihood of suspicious activity requiring immediate human review.**

CRITICAL (rule score 155) If evidence of illicit intent is found, consider freezing the involved addresses and reporting to relevant regulatory authorities.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
This transaction triggers the following AML rules: [no_kyc_offramp] – the sender is depositing to FixedFloat 1, a known off‑ramp that does not require KYC, scoring 85. [sybil_fan_in] – 1 of 13 senders deposited a similar amount (~0.000 ETH ± 30%), scoring 70. The wallet profile shows 0 days age, 2 total transactions, and a current balance of 0, indicating a very recent and potentially suspicious activity pattern. The composite risk score of 155 warrants a higher‑level review.

</details>

---

## Finding #4: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x4d6bab48df37df9a91abdac3ee7332e7fd31c6ca` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755329-26755329 |

### 💬 What Happened
A brand-new wallet sent a tiny amount of ETH (0.0001) to a mixing service that hides the sender's identity. It's like dropping a single coin into a slot that scrambles who dropped it. The wallet has only had two transactions and hasn't held any balance yet.

### 🔥 The Roast
Score 85 on no_KYC_offramp (meaning the sender sent money to a place that doesn't ask for your ID). CRITICAL (rule score 155) This is the crypto equivalent of a group of strangers all trying to buy the same obscure souvenir at a pop‑up shop, but with no receipts. CRITICAL (rule score 155) Bottom line: the system flagged it for a reason, and it's not a nice little typo.

### 🎯 Verdict & Next Steps
**CRITICAL — because the transaction triggers high‑risk patterns of no‑KYC off‑ramp and Sybil fan‑in, indicating possible layering and identity obfuscation.**

Flag the wallet for manual review, request additional source‑of‑funds information from the sender, and monitor for further activity involving the same address.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 155) Rule no_kyc_offramp scored 85 due to the off‑ramp nature of the address, and rule sybil_fan_in scored 70 due to multiple new wallets sending similar amounts, indicating a potential Sybil fan‑in pattern. The transaction count is 1, with no prior balance, and the block number is 26755329. These indicators meet the criteria for a high‑risk suspicious activity report.

</details>

---

## Finding #5: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xdf16a9d067acdd2bcdd5fe79baffd09e42a09308` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755321-26755321 |

### 💬 What Happened
A brand‑new wallet just dropped a tiny packet of ETH (just 0.0001, about a nickel in crypto terms) into a deposit box called FixedFloat 1. The sender’s account is brand new and empty, and this is the only transaction it’s done. Think of it like someone who just got a new bank account, instantly sending a very small amount of cash to a mystery safe deposit box—no one knows who sent it or why.

### 🔥 The Roast
So we have a fresh wallet that’s basically a crypto version of a kid with a brand‑new Lego set that’s only built a single tiny block. The engine gave it a score of 155—like a student getting an A+ on a test that’s actually a test for fraud. The big red flag is no‑KYC off‑ramp (meaning the sender didn’t do any identity verification before moving the coins) and a sybil fan‑in pattern (think of it as a bunch of clones all sending the same small amount to the same box, like a spam email chain). CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL – the composite score of 155 signals a high‑risk transaction requiring immediate human review.**

Flag the transaction for manual compliance review, verify the sender’s identity through additional KYC procedures, and monitor the receiver address for subsequent suspicious activity.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction is flagged under Rule no_kyc_offramp, scoring 85, indicating a deposit to a FixedFloat 1 address with no KYC data available for the sender. Additionally, Rule sybil_fan_in scored 70, reflecting a fan‑in pattern where 1 of 13 senders contributed similar amounts (~0.000 ETH ± 30%) to the same destination. The composite score of 155 exceeds the critical threshold, warranting further investigation. CRITICAL (rule score 155)

</details>

---

## Finding #6: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x0ff16a4377ec4cbd09560fbe0f376ba3304fdc0f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755311-26755311 |

### 💬 What Happened
A brand‑new wallet, just created today, sent a tiny amount of 0.0001 ETH to a FixedFloat service. It’s like dropping a single grain of rice into a black hole that hides where it came from, then watching it disappear into a pool with no record of who owns it.

### 🔥 The Roast
So we’ve got a wallet that’s literally brand‑new (0 days old, only two transactions) and it just dropped 0.0001 ETH into a FixedFloat 1 account—no‑KYC off‑ramp (meaning the money is being sent to a service that doesn’t ask for identity, like a shady bar that only takes cash). The AML engine gave it a whopping 85 points for no‑KYC off‑ramp and another 70 for Sybil fan‑in (which is basically a group of fake wallets all pumping the same tiny amount into the same place, like a bunch of pranksters using the same trick). That’s a composite score of 155—high enough to make the compliance team’s alarm bells ring louder than a toddler at a birthday cake.

### 🎯 Verdict & Next Steps
**Critical risk due to high composite score and suspicious patterns of no‑KYC off‑ramp and Sybil fan‑in activity.**

CRITICAL (rule score 155)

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction is flagged under Rule [no_kyc_offramp] for sending funds to a FixedFloat 1 address that does not provide KYC, and under Rule [sybil_fan_in] for exhibiting a Sybil fan‑in pattern (multiple new wallets depositing similar amounts). The sender’s wallet is 0 days old, has a total of two transactions, and a current balance of 0 ETH, indicating a potential attempt to obscure the source of funds. The composite score of 155 exceeds the internal threshold for critical risk, warranting immediate human review.

</details>

---

## Finding #7: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x20ee16c181b048fe647208f60bd1d496bb9ed74f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755285-26755285 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (0.0001) to a FixedFloat 1 address. It's like someone dropping a single coin into a black‑box machine that scrambles its origin and gives you a different coin back, but we only see the one tiny deposit here.

### 🔥 The Roast
Well look at this, we have a wallet that's fresher than a fresh‑baked loaf (0 days old) sending 0.0001 ETH to a FixedFloat address—like a toddler sending a single marble to a stranger in a game of 'Who can hide the marble better?' The engine flags it as 'no‑KYC off‑ramp' (meaning the user never had to prove who they are before getting a free, untraceable coin) with a hefty 85 score. And on top of that, it’s part of a 'Sybil fan‑in' (score 70) where 1 of 13 similar tiny deposits come from almost identical accounts—like a choir of clones all singing the same tiny note. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL — high composite score (155) driven by no‑KYC off‑ramp and Sybil fan‑in flags indicates a high‑risk pattern that warrants immediate investigation.**

Flag the transaction for manual review, request KYC information from the sender, and monitor subsequent activity for additional layering or wash‑trading patterns.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction was initiated from a 0‑day old wallet (0 days since last activity, 2 total txs) with a balance of 0 ETH, sending 0.0001 ETH to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f. AML Engine flagged Rule [no_kyc_offramp] (score 85) indicating a deposit to a FixedFloat 1 off‑ramp with no KYC verification, and Rule [sybil_fan_in] (score 70) indicating fan‑in activity from 13 similar senders with amounts within ±30% of each other. Composite score 155 suggests a high‑risk pattern consistent with potential layering or obfuscation. The transaction should be reviewed for further KYC verification and potential source of funds.

</details>

---

## Finding #8: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x128ec29063331d3e9b56c83fc53c5e86a5ceb18b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755281-26755281 |

### 💬 What Happened
A brand‑new wallet with no history just sent a tiny 0.0001 ETH (about nothing) to a special address called FixedFloat 1. It’s like dropping a single marble into a black‑hole‑shaped slot that hides who put it there. The move is flagged because it’s a deposit to a non‑KYC off‑ramp and it’s part of a bunch of similar tiny deposits from many new wallets.

### 🔥 The Roast
So this little wallet decided it’s a secret agent dropping a micro‑coin into a black‑hole that nobody can trace. The engine gave it a score of 85 for [no_kyc_offramp] (meaning the destination is a place that doesn’t ask for identity verification) and 70 for [sybil_fan_in] (meaning 12 other new wallets are doing the same tiny trick). CRITICAL (rule score 155) CRITICAL (rule score 155) Still, the system thinks it’s a big deal, so let’s keep an eye on it.

### 🎯 Verdict & Next Steps
**CRITICAL — composite score 155 indicates high risk of unregulated activity.**

Initiate a compliance review of the sender and receiver addresses, gather additional context on the source of the funds, and consider requesting identity verification if possible. If further evidence supports suspicious activity, consider freezing the funds pending investigation.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet that was created on the same day as the transfer and has only two prior transactions, sending 0.0001 ETH to a FixedFloat 1 address, identified as a non‑KYC off‑ramp. AML Engine flagged the activity with [no_kyc_offramp] (score 85) and [sybil_fan_in] (score 70), indicating a fan‑in Sybil pattern where multiple new wallets deposit similar small amounts. The composite score of 155 exceeds the organization’s high‑risk threshold. CRITICAL (rule score 155) Further investigation is warranted to determine the source of funds and potential identity verification.

</details>

---

## Finding #9: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x895bff4303178d714a42bb6d2aeb99372fecf160` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755280-26755280 |

### 💬 What Happened
A brand-new wallet just sent a tiny amount of ETH (0.0001, almost nothing) to a service called FixedFloat 1, like dropping a single penny into a slot that hides who sent it. The wallet has no history and no KYC info, so the transfer is a classic example of a no‑KYC off‑ramp. It also shows up in a group of many new wallets sending similarly small amounts, which is a Sybil fan‑in pattern.

### 🔥 The Roast
This new wallet just decided to drop 0.0001 ETH into FixedFloat 1, which is basically like a kid throwing a single marble into a black‑hole vending machine—no one knows who paid it. The AML engine slapped it with a 155 composite score, giving 85 points for the no‑KYC off‑ramp rule (meaning the wallet is a ghost with no ID). It also scored 70 on the Sybil fan‑in rule, so it’s part of a chorus of fresh wallets sending the same tiny amounts—think of it as a choir of imposters, all singing the same off‑key note. Bottom line: the system is waving a red flag like a traffic cop at a suspiciously quiet intersection.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction exhibits high‑risk indicators with a composite score of 155, including a no‑KYC off‑ramp and Sybil fan‑in pattern, warranting immediate review.**

CRITICAL (rule score 155)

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet with zero days of age, only two prior transfers, and a current balance of 0 ETH, indicating a newly created address with no established transaction history. Rule no_kyc_offramp was triggered (score 85) because the funds were sent to FixedFloat 1, a service that does not perform identity verification. Rule sybil_fan_in (score 70) was also triggered due to the presence of 13 similar senders depositing comparable amounts (~0.000 ETH ± 30%), indicating a potential Sybil pattern. These combined indicators warrant a high‑risk classification and require further investigation.

</details>

---

## Finding #10: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xa1f41264f167bfe98ca87058889f36fea5a656dc` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755278-26755278 |

### 💬 What Happened
A brand new wallet sent a tiny amount of ether (0.0001 ETH) to a known 'FixedFloat' address that is often used to move money without a KYC check. The wallet had no previous history and only one other transaction, so it's like someone dropping a small parcel into a box and hoping nobody can trace who sent it. Because the amount is very small but the wallet is brand‑new, it looks suspiciously like someone trying to mix money anonymously.

### 🔥 The Roast
This transaction scored a whopping 85 on no_KYC_offramp (meaning the sender is basically saying 'I don't care about the ID, give me a place to stash my coins'). And 70 on sybil_fan_in (so it's part of a choir of identical tiny transfers, like a choir of identical voices that all sing the same low note). The total composite score of 155 is higher than a typical 'just a normal user' threshold, so the engine is shouting 'watch out!'. The sender's balance is 0.000000 ETH, so it's like a magician who disappears his money into thin air.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a new wallet, no-KYC off-ramp, and Sybil fan-in pattern indicates a high risk of anonymous money movement.**

Flag the transaction for manual investigation, verify the source of the funds, and monitor for additional activity to the FixedFloat address.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days) with only 2 prior transactions and a current balance of 0.000000 ETH. Rule no_kyc_offramp was triggered with a score of 85 due to the transfer to a FixedFloat address lacking KYC verification. Rule sybil_fan_in scored 70, indicating the wallet is one of 13 senders depositing similar amounts (~0.000 ETH ± 30%) consistent with a fan‑in Sybil pattern. The composite score of 155 exceeds the internal critical threshold, warranting escalation for manual review.

</details>

---

## Finding #11: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x9a7186cf07a748dfb6851bbe7be7f6466443f39c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755277-26755277 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag for manual review.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #12: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x92418926d59c5c50b9b2125cc732477cf9064161` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755266-26755266 |

### 💬 What Happened
A brand-new wallet just sent a tiny fraction of ETH (0.0001, which is practically nothing) to a service that turns your crypto into a more anonymous form, kind of like dropping a package into a box that hides who sent it. The wallet only had two transactions in total, and it’s literally brand‑new, so we have no history to look at. Think of it as a fresh, very small donation to a mystery service that doesn’t ask for any ID.

### 🔥 The Roast
This little wallet is trying to play hide‑and‑seek with regulators. It’s like a kid who just got a new backpack (0 days old) and immediately starts handing over a single candy bar to a mysterious candy shop that doesn’t ask for a receipt. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of a brand‑new wallet, a no‑KYC off‑ramp destination, and a Sybil fan‑in pattern triggers high suspicion of layering or structuring activities.**

Flag the wallet for manual review, document the low‑value deposits and lack of KYC, and monitor for subsequent activity to other mixers or off‑ramp services.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction was initiated from a newly created wallet (age 0 days) that performed two outbound transfers totaling 0.0001 ETH, immediately to a FixedFloat 1 service. The AML engine flagged this activity under rule [no_kyc_offramp] with a score of 85, indicating a deposit to an off‑ramp that does not require identity verification. Additionally, rule [sybil_fan_in] scored 70, reflecting a Sybil fan‑in pattern where multiple new senders deposit similar, low‑value amounts (~0.000 ETH ± 30%) to the same destination, suggesting potential layering or structuring. The composite score of 155 warrants elevated scrutiny.

</details>

---

## Finding #13: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xa783ba053d0ff69ed352f3ddad7d92546daa4317` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26755266-26755266 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag for manual review.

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
- **sybil_fan_in** (+70) — 1 of 13 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #14: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x7a9b985792589cec0eeb467029eddfd2973fa9ea` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0066 ETH** ($11) |
| **Blocks** | 26755409-26755409 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
Even our AI refused to look at this transaction.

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
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #15: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xc7bb803b4c6035bb3b733a7b12d4df8c48753eba` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0400 ETH** ($64) |
| **Blocks** | 26755369-26755369 |

### 💬 What Happened
Someone created a brand‑new wallet and immediately sent 0.04 ETH (about $64) to a FixedFloat 1 address. It’s like dropping a package into a slot that hides who sent it, leaving no record of where the money came from.

### 🔥 The Roast
Look at that brand‑new wallet, just popping up and slinging 0.04 ETH straight into FixedFloat 1—like a kid dropping a candy bar into a vending machine that swallows it and pretends it never existed. The engine’s no‑KYC off‑ramp rule (score 85) is basically shouting, "Hey, we see a no‑go zone here!" If 0.04 ETH feels tiny, imagine how many of those you could do in a day. The system is raising a red flag because the wallet has zero history and no identity verification, like a secret agent with a freshly printed ID.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction is flagged due to the new wallet, single transfer, no KYC, and off‑ramp to a FixedFloat service.**

Conduct a manual review of the sender’s wallet history, confirm source of funds, and monitor for additional activity. Consider flagging the wallet for ongoing monitoring and request additional information if possible.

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
Suspicious Activity Report: The sender wallet (0xc7bb803b4c6035bb3b733a7b12d4df8c48753eba) is brand‑new (0 days old) with a single outgoing transaction of 0.04 ETH to a FixedFloat 1 address. This transaction triggers Rule no_kyc_offramp (Score 85), indicating a no‑KYC off‑ramp activity—a known pattern for potential illicit fund movement. MEDIUM (rule score 85)

</details>

---

## Finding #16: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8f10b468b06c6fd214b65f87778827f7d113f996` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$43** (43 USDC) |
| **Blocks** | 26755315-26755315 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it as dropping a $43 pizza bill into a slot that instantly forwards it to a hidden box, so no one can tell where it originally came from.

### 🔥 The Roast
So this guy just decided to play hide‑and‑seek with his $43, sending it straight to SideShift Hot Wallet. MEDIUM (rule score 80) That’s like giving a 10/10 to a magician who turns your money into a disappearing act. If you’re wondering why it’s flagged, it’s because mixers are the crypto equivalent of a shady laundromat—no receipts, no records. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for manual review, verify the source of funds, and if possible request additional KYC information from the sender. Monitor for subsequent transactions to or from the same addresses.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $43 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80) MEDIUM (rule score 80)

</details>

---

## Scan Summary

**16 suspicious findings** detected across 16 unique wallets. Highest risk score: **155**.

| | |
|---|---|
| 🔴 CRITICAL | 13 |
| 🟠 HIGH | 0 |
| Wallets flagged | 16 |
| Suspicious value | 0.0476 ETH ($76) + $43 in stablecoins |
| Blocks scanned | 26755236 — 26755435 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 3 of 16 attempted analyses this run.
