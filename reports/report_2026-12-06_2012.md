# 🔥 AML Roaster Report
**2026-12-06 20:06 UTC** · Ethereum Mainnet · ETH $1,449.94
**Blocks:** 26573209 — 26573408 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26573209 to 26573408 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 188

| | |
|---|---|
| **Sender** | `0x91a0ab669b20930d96a486b3e263e550b95aba27` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **1.9320 ETH** ($2,801) |
| **Blocks** | 26573263-26573263 |

### 💬 What Happened
A brand‑new wallet, like a freshly opened package, instantly sent 1.932 ETH to a service that turns crypto into fiat without asking for any identity documents. The wallet had no previous activity and now has zero balance, meaning the money has been fully drained. In plain terms, it’s a quick, anonymous transfer that disappears into a “no‑KYC off‑ramp.”

### 🔥 The Roast
So this newbie wallet decided to do the classic burner‑wallet dance: it was born, it sent 1.932 ETH, and it vanished faster than a magician’s rabbit. It scored a whopping 63 on the novel_wallet_dump (meaning it’s as fresh as a brand‑new pizza) and 85 on no_kyc_offramp (because it’s going to a place that doesn’t ask for your ID—yikes!). With 40 on exit_rush, it’s basically a “cash‑in‑one‑shot” stunt—like a kid who puts a whole candy bar in the vending machine and then runs away. CRITICAL (rule score 188) Bottom line: this is the kind of move that makes auditors squint and compliance folks say, "Who’s behind this?"

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 188)**

Flag the transaction for manual review, trace downstream flows to identify any linked addresses, and monitor the sender’s wallet for additional activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 188):
- **novel_wallet_dump** (+63) — Wallet is 0 days old, moving 1.9320 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 1.9320 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction involves a wallet with a 0‑day age and a single outgoing transfer of 1.932 ETH to FixedFloat 1, an off‑ramp lacking KYC procedures. Rule [novel_wallet_dump] is triggered (score 63) due to the wallet’s brand‑new status and immediate large outflow. Rule [no_kyc_offramp] (score 85) is activated because the funds are routed to a service that does not verify sender identity. Rule [exit_rush] (score 40) indicates the wallet’s balance drops to zero after the transfer, consistent with a rapid fund removal pattern.

</details>

---

## Finding #2: CRITICAL — Score 187

| | |
|---|---|
| **Sender** | `0x37729a1b385916f080767a9dcbd1d993f2cfcc43` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **1.0069 ETH** ($1,460) |
| **Blocks** | 26573241-26573241 |

### 💬 What Happened
Someone just created a brand‑new crypto wallet and sent about $1,460 worth of Ether straight into a hot wallet that doesn’t ask for identity. The sender’s wallet was empty after the move, so it looks like a burner wallet that’s been used to dump funds quickly.

### 🔥 The Roast
Looks like a fresh‑from‑the‑oven burner just dropped a $1,460 pizza delivery tip into the SideShift hot wallet – no KYC, no questions. The engine gave it a 62 on novel_wallet_dump (meaning the wallet is as new as a brand‑new phone), 85 on no_kyc_offramp (so it’s like a cash‑only ATM), and 40 on exit_rush (the wallet was wiped clean in a flash). With a composite score of 187, it’s basically a red flag for "I just want to hide where this money came from" syndrome.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a brand‑new burner wallet, no‑KYC off‑ramp, and rapid balance drain triggers a top‑tier AML alert.**

Flag the sender address for enhanced monitoring, request source‑of‑funds documentation from the recipient if possible, and forward the case to the compliance review team for manual investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000002 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 187):
- **novel_wallet_dump** (+62) — Wallet is 0 days old, moving 1.0069 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to SideShift Hot Wallet — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000002 ETH) after moving 1.0069 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
This transaction triggers multiple high‑risk rules: [novel_wallet_dump] due to a 0‑day old wallet sending >1 ETH; [no_kyc_offramp] because the destination is a SideShift hot wallet with no identity verification; and [exit_rush] as the sender’s balance drops from 1.0069 ETH to near zero immediately after the transfer. The composite risk score of 187 exceeds the internal threshold for critical alerts. Further investigation is warranted to determine the source and intended use of the transferred funds.

</details>

---

## Finding #3: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xa3ab68aa7ad606af4c5be215ae6e2dd4102098b5` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573405-26573405 |

### 💬 What Happened
A brand‑new wallet, created just today, sent a tiny amount of ETH (about 0.0002, which is practically nothing in dollars) to a service called FixedFloat 1. Think of it like dropping a very small package into a mysterious box that hides who dropped it. The only record we see is this single, almost invisible transaction in the blockchain.

### 🔥 The Roast
So, this fresh wallet just popped onto the scene and decided to play hide‑and‑seek with 0.0002 ETH. It scored a whopping 85 on the no_kyc_offramp rule (meaning it’s using a service that lets you off‑ramp crypto without ever asking for ID) and 70 on the sybil_fan_in rule (because it’s one of a bunch of new wallets all doing the same tiny move, like a synchronized dance of fraud). The block number 26573405 is like a timestamp in a time‑travel diary, and the whole deal is as subtle as a whisper in a library. If you thought this was just a harmless tip, think again—this is the kind of micro‑transaction that makes the compliance team raise an eyebrow.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a brand‑new wallet, no‑KYC off‑ramp, and Sybil fan‑in pattern signals a high probability of illicit layering activity.**

Flag this transaction for manual compliance review, request additional source‑of‑funds information, and monitor the wallet for subsequent activity that may confirm layering or other suspicious patterns.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
This activity involves a newly created wallet (age 0 days, total transaction count 2, current balance 0.000000 ETH) that transferred 0.0002 ETH to a FixedFloat 1 address, a known no‑KYC off‑ramp service. The transaction triggers the [no_kyc_offramp] rule with a score of 85 and the [sybil_fan_in] rule with a score of 70, indicating a Sybil fan‑in pattern (multiple new wallets depositing similar amounts). The transaction occurred in block 26573405, with no token transfers and a total value effectively zero. CRITICAL (rule score 155)

</details>

---

## Finding #4: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xb38dcc4f5060c327144fb63c87717a3728394c60` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573385-26573385 |

### 💬 What Happened
A brand-new wallet that had never sent or received anything before just moved 0.0002 ETH to a service called FixedFloat 1. Think of it as a fresh envelope dropping a handful of coins into a vault that doesn't ask for your ID. The whole thing happened in a single block, so it’s a very quick, almost instantaneous deposit.

### 🔥 The Roast
Looks like someone just opened a brand-new wallet and decided to play the lottery by sending a sliver of ETH to FixedFloat 1. The engine slapped on a 155 score, with 85 for no‑KYC off‑ramp (meaning you can cash out without showing your face) and 70 for sybil fan‑in (so it’s like a party where everyone shows up wearing the same tiny hat). If this was a bank, it would be the kind of customer that keeps saying 'I just got a free coffee' but actually wants to hide the money. At this point, the wallet’s life is shorter than a Snapchat story, and the transaction is as thin as a paper airplane.

### 🎯 Verdict & Next Steps
**CRITICAL — high risk due to no‑KYC off‑ramp and fan‑in Sybil pattern.**

CRITICAL (rule score 155) Consider applying additional due diligence or reporting requirements as per internal policy.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet with age 0 days, total transaction count 2, and zero current balance, indicating a newly created address. The composite AML score is 155, with [no_kyc_offramp] scoring 85 for a deposit to FixedFloat 1 where no KYC is required for withdrawal, and [sybil_fan_in] scoring 70 for a fan‑in pattern of 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%). CRITICAL (rule score 155) These indicators trigger a high‑risk alert requiring manual investigation.

</details>

---

## Finding #5: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x8995d51b3fbbce54e92072458e4418d5ded20737` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573384-26573384 |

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #6: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xc21b7113eefbdac6b26bf7522d10f2e7c56d538d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573363-26573363 |

### 💬 What Happened
A brand-new wallet just dropped a tiny 0.0002 ETH into a FixedFloat address in the same block. Think of it as a brand-new delivery truck handing a minuscule package to a shady warehouse that doesn't require identity verification. Because the wallet only ever had two transactions and is brand‑new, we can’t trace where the coins originally came from.

### 🔥 The Roast
Look, this guy's wallet is as fresh as a mint on the first day of the year, sending a measly 0.0002 ETH to a FixedFloat address that basically says, "no KYC, no problem." That's like giving a bag of sugar to a bakery that doesn't ask for your ID—nice move, buddy. And with 32 other senders doing the same, it's a classic fan‑in Sybil pattern—like a choir of identical voices all singing the same tiny note. If you want to keep your money clean, you probably want to keep your wallets clean, too.

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score and presence of a no‑KYC off‑ramp and fan‑in Sybil pattern indicate a significant risk of illicit activity.**

Flag the transaction for manual review, verify the source of funds, and consider freezing the FixedFloat address if further suspicious activity is confirmed.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days) sending 0.0002 ETH to a FixedFloat 1 address. Rule [no_kyc_offramp] triggered with a score of 85 due to the deposit into an off‑ramp that does not require KYC. Rule [sybil_fan_in] triggered with a score of 70, indicating fan‑in behavior where 1 of 32 senders deposit similar amounts (~0.000 ETH ± 30%) into the same address, suggesting potential layering or structuring. The combined composite score of 155 warrants further investigation.

</details>

---

## Finding #7: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x9e7d85b981dc1d5fa8d3e6eba7f39ae4bb42d216` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573362-26573362 |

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #8: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xcaf5c76bd94c6c0af74c618dfd6512dc5663d14f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573360-26573360 |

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #9: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe5ef2427e76cccef86f97973c07c84fce43a12e3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573359-26573359 |

### 💬 What Happened
A brand‑new wallet just sent a very small amount of ETH (0.0002) to a FixedFloat address, like dropping a single coin into a slot that hides who sent it. The sender had only made two transactions total and has no balance left, so it looks like a fresh, one‑time use wallet.

### 🔥 The Roast
This wallet is fresher than a fresh batch of bread, but it tried to sneak into a no‑KYC off‑ramp, scoring a whopping 85 on the no_kyc_offramp rule (meaning it sent money to an address that lets you off‑ramp without any identity check). Then it joined a Sybil fan‑in party with 32 other wallets, each sending almost the same amount, scoring 70 on the sybil_fan_in rule (think of a group of identical twins all showing up at a party wearing the same shirt). The pattern is so suspicious it's like a copy‑cat that everyone else is avoiding. If this were a real person, they'd be the kid who shows up at the candy store with no cash and a bag of identical candies. In short, this is a textbook case of “fancy‑looking” money movement with no identity to back it up.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a no‑KYC off‑ramp transfer and a Sybil fan‑in pattern involving a brand‑new wallet indicates high risk for illicit activity.**

Flag the transaction for manual review by compliance analysts. Track subsequent activity from the sender and receiver addresses for layering or structuring patterns.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers the no_kyc_offramp rule with a score of 85, indicating a transfer to a FixedFloat address that allows off‑ramping without KYC verification. It also triggers the sybil_fan_in rule with a score of 70, evidencing a Sybil fan‑in pattern where 32 senders deposit similar amounts (~0.000 ETH ± 30%). The sender wallet is brand‑new (0 days old) with only two total transactions and a zero balance, raising additional red flags. These factors warrant escalation to compliance for manual review.

</details>

---

## Finding #10: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x50e31469ef94f3f99005110e0bfa17fe9bdf92a1` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573358-26573358 |

### 💬 What Happened
CRITICAL (rule score 155) The sender’s account is only a few hours old and has no balance, so it looks like a freshly created “throw‑away” wallet. Essentially, it’s like dropping a tiny coin into a slot that instantly shuffles it into a big pile, making it hard to trace who actually sent it.

### 🔥 The Roast
No_KYC_Offramp (meaning the transaction goes to an address with no KYC, i.e., a no‑know‑your‑customer off‑ramp) got 85 points, while Sybil_Fan_In (meaning many similar accounts funneling money into the same address, like a Sybil attack) scored 70. The composite is 155, which is the digital equivalent of a red‑light flashing on a police scanner. CRITICAL (rule score 155) If you’re trying to play hide‑and‑seek with your money, just remember the house always wins—especially when the house is the blockchain.

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 155 and the presence of both no‑KYC off‑ramp and Sybil fan‑in patterns indicate a high risk of illicit activity.**

Flag the transaction for manual investigation; consider placing the receiving address on a watchlist and request additional context from the sender.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transfer of 0.0002 ETH from a 0‑day wallet to a FixedFloat 1 address triggered the no_kyc_offramp rule with a score of 85, indicating an off‑ramp with no KYC verification. Additionally, the sybil_fan_in rule scored 70, suggesting a fan‑in pattern from multiple accounts depositing similar amounts (~0.000 ETH ± 30%) into the same address. CRITICAL (rule score 155) Further human review is recommended.

</details>

---

## Finding #11: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x5319716903052c16694c5efee4b2674a962b35cf` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573355-26573355 |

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #12: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x02467767741787ee6a15d2c52f29a62c3caf3d12` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573353-26573353 |

### 💬 What Happened
A brand-new wallet sent a tiny 0.0002 ETH to a fixed‑rate DeFi pool. The sender had never used the network before and now has no balance left. It’s like dropping a single drop of water into a giant bucket that hides who the drop came from.

### 🔥 The Roast
So this newbie wallet decided to play the "no‑KYC off‑ramp" game, scoring 85 points in the no‑KYC off‑ramp rule (meaning the address went straight to a DeFi product without any identity check, like dropping cash into a shady ATM with no receipt). Then it joined a choir of 32 other identical wallets all sending about the same amount (the sybil_fan_in rule scored 70, meaning it’s a fan‑in Sybil pattern, like a bunch of identical twins all singing the same off‑by‑one note). The total score of 155 is so high it could break the blockchain’s Wi‑Fi. If this were a bank, they’d probably put a red flag on the teller’s desk. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of a no‑KYC off‑ramp and fan‑in Sybil pattern produces a composite score of 155, exceeding the critical threshold.**

Flag the transaction for manual review and consider blocking the wallet. Request additional verification from the sender and monitor for subsequent activity.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involved a new wallet (age 0 days, only 2 prior transactions, zero balance) sending 0.0002 ETH to FixedFloat 1, a fixed‑rate DeFi product. Rule no_kyc_offramp was triggered with a score of 85, indicating a no‑KYC off‑ramp scenario. Rule sybil_fan_in was also triggered with a score of 70, evidencing a fan‑in Sybil pattern where multiple senders deposit similar amounts. The composite score of 155 signals a high‑risk activity that warrants further investigation.

</details>

---

## Finding #13: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x753e4e7ec31b74edfc0f290c10fc36c45867dc0b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573343-26573343 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (like a micro‑payment) to a service that lets you move funds without showing your identity. This is like dropping a single coin into a black‑hole slot that hides who sent it, making it hard to trace where the money came from. Because the wallet is brand new and has only sent a couple of tiny transactions, it looks suspicious to the compliance engine.

### 🔥 The Roast
The engine gave it a 155 because the wallet is fresher than a donut in a bakery and it’s trying to hide like a cat behind a curtain. It hit the no_kyc_offramp rule (meaning the money is going to a place that doesn’t ask who you are before you take it out) and the sybil_fan_in rule (meaning 32 other wallets are doing the same thing at the same time, like a synchronized swimming team but with crypto). So, basically, it’s a tiny coin drop into a cloak‑and‑dagger box that’s also part of a covert wallet‑swarming event.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction exhibits both a no‑KYC off‑ramp and a fan‑in Sybil pattern, raising significant concerns about anonymity and layering.**

Flag the transaction for manual review; investigate the origin of the 32 similar senders and verify whether the funds eventually exit to a regulated wallet or exchange. Consider adding the wallet to a watchlist pending further analysis.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a 0‑day wallet with only two prior transactions and no balance. The AML engine flagged no_kyc_offramp (score 85) due to deposit to FixedFloat 1, a known off‑ramp that does not perform KYC. Additionally, the sybil_fan_in pattern (score 70) indicates a fan‑in of 32 senders depositing similar amounts (~0.0002 ETH ± 30%). These findings warrant a review under AML guidelines for potential layering and anonymity usage.

</details>

---

## Finding #14: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xb24bc6037c8fbe2c64540fe7417ae74f50219c42` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573328-26573328 |

### 💬 What Happened
A brand‑new wallet just sent 0.0002 ETH (about a few cents) to a service called FixedFloat 1. Think of it as dropping a tiny package into a mystery box that hides who actually paid for it. The sender has never used the wallet before and has no balance left after the send, so it looks like a fresh, quick off‑ramp move.

### 🔥 The Roast
This is a classic case of the "no‑KYC off‑ramp" (meaning the recipient doesn’t require identity checks) hit 85 points. The engine also gave it a 70 for "Sybil fan‑in" (so many similar tiny senders are piling into the same box). Basically, the wallet is a brand‑new, low‑balance, low‑value drop that looks like it’s trying to hide the source – like a kid sneaking a candy bar into a school lunchbox. The composite score of 155 is high enough that even a tiny transaction can raise eyebrows. Bottom line: it’s a red flag, not a green light.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag this transaction for manual review by compliance, request additional source‑of‑funds information, and consider placing the wallet on a watchlist for future activity.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days) that executed a single outbound transfer of 0.0002 ETH to the FixedFloat 1 off‑ramp service. The AML engine flagged the activity under rule [no_kyc_offramp] with a score of 85, indicating a transfer to a service that does not require customer identification. Additionally, rule [sybil_fan_in] scored 70 due to the pattern of multiple senders depositing comparable amounts (~0.000 ETH ± 30%) into the same service, suggesting a potential Sybil attack or structured layering. The composite score of 155 warrants further investigation to determine the source of funds and the intent behind the transaction.

</details>

---

## Finding #15: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x8059879c07352ab773056fbcc076994f60e56d5f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573327-26573327 |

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #16: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x3a9d289dd2498887439f998b2d225424b1dd544f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573325-26573325 |

### 💬 What Happened
A brand‑new wallet, just created today, sent a tiny amount of ETH (0.0002) to a special deposit address that acts like a cash‑machine that takes your money and gives you a new address with no identity verification. This is like dropping a small parcel into a slot that hides who mailed it and where it ends up, but the parcel is so tiny you might not even notice it in the mail. The sender’s account was empty before and now has no balance after the send, so all the money has been moved out in a single instant.

### 🔥 The Roast
So we have a fresh wallet that’s basically a one‑night stand with no KYC. CRITICAL (rule score 155) Together, they’re shouting, “We’re not sure what’s happening here, so let’s get a human to listen!”

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of a brand‑new wallet, no‑KYC off‑ramp, and fan‑in Sybil pattern presents a high likelihood of suspicious activity.**

Flag this transaction for manual review and request additional context on the source of funds and the identity of the parties involved. Consider placing a hold on any future transfers from the same address until the investigation is complete.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created address (wallet age 0 days) that performed a single ETH transfer of 0.0002 to a FixedFloat 1 deposit address. The AML engine flagged the activity under rule [no_kyc_offramp] (score 85) due to the absence of identity verification at the off‑ramp, and under rule [sybil_fan_in] (score 70) indicating a fan‑in pattern of multiple new addresses sending similar amounts. CRITICAL (rule score 155)

</details>

---

## Finding #17: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x2a9f00b94ddbbb1369fb50fb18fd0c4559fe5562` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573316-26573316 |

### 💬 What Happened
A brand‑new wallet sent a tiny amount of ETH (about 0.0002, basically zero dollars) straight to a service that turns crypto into cash without asking for any identity proof. The wallet had only two moves and no money left, so it looks like someone just dropped a pocket‑full of coins into a black hole that hides who sent it.

### 🔥 The Roast
So we have a fresh‑from‑the‑factory wallet (0 days old, no balance left) doing the classic "I’m anonymous, I’m not going anywhere" move. It scored 85 on the no‑KYC off‑ramp rule (meaning it’s a pure anonymous cash‑out, like a ninja slipping out of a bank) and 70 on the sybil_fan_in rule (meaning a bunch of similar little coins are all trying to get into the same service, like a crowd of identical socks at a laundromat). The composite score of 155 is the kind of number that would make a compliance officer’s heart race faster than a crypto‑mining rig on a sunny Sunday. In other words, this is the crypto equivalent of someone dropping a tiny cash packet into a slot that hides who sent it, and then everyone in the neighborhood tries the same trick at the same time. Bottom line: it’s a red flag that even the most paranoid accountant would want to flag for a second look.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual compliance review, request source‑of‑funds documentation, and consider freezing the involved address if further suspicious activity is detected.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days, 2 total transactions, zero current balance) that transferred 0.0002 ETH to a FixedFloat 1 address, a known no‑KYC off‑ramp service. CRITICAL (rule score 155) CRITICAL (rule score 155) CRITICAL (rule score 155) The pattern warrants a manual review to determine the source of funds and verify the legitimacy of the off‑ramp usage.

</details>

---

## Finding #18: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x17adae37ccd697b25d9cb0936a2a8a52e6445d6b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573289-26573289 |

### 💬 What Happened
A brand-new wallet, barely a day old, sent a tiny 0.0002 ETH (about a few cents in value) to a fixed‑float address that is a known off‑ramp where people can move crypto out of the network without providing identity. It’s like dropping a small package into a vending‑machine slot that hides the sender’s face. The whole thing happened in a single block and the sender’s account has only had two tiny transactions so far.

### 🔥 The Roast
So, this new wallet decided to play hide‑and‑seek with the money, dropping a minuscule ETH into a FixedFloat 1 address that’s basically a cash‑out point with zero KYC. That’s the no_kyc_offramp rule (meaning the transaction goes to an off‑ramp that doesn’t ask for identity, so we can’t tell who’s pulling the strings). Then we get the sybil_fan_in (score 70) – like a fan‑in of 32 similar tiny coins all landing in the same pot, a classic Sybil pattern that looks like a bunch of clones pushing money into the same bucket. Basically, it’s a perfect recipe for a crypto smurfing operation, and the engine is giving it a 155 score, which is about as high as you get for a suspicious potluck.

### 🎯 Verdict & Next Steps
**CRITICAL – the transaction combines a no‑KYC off‑ramp with a Sybil fan‑in pattern, warranting immediate human review.**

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers two high‑risk rules: no_kyc_offramp (score 85) and sybil_fan_in (score 70). The sender wallet is new (0 days old) with only two transactions and no balance, and the amount (0.0002 ETH) is typical of fan‑in patterns seen in smurfing schemes. CRITICAL (rule score 155) The composite score of 155 indicates a critical level of concern under the AML engine.

</details>

---

## Finding #19: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xaaac63e930beed562b1fb1066e28bcea8bca9b2f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573283-26573283 |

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #20: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x3bb601d3a13786903043201a19b06389367e1310` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573274-26573274 |

### 💬 What Happened
A brand-new wallet just sent a tiny amount of ETH (about 0.0002, almost nothing) to a special service called FixedFloat 1. It's like sending a postcard to a mailbox that doesn't ask for your ID. Because the sender is brand-new and the transfer is to a service that doesn't do KYC, there's a red flag that the money might be coming from an unverified source.

### 🔥 The Roast
This new wallet is as fresh as a banana that's just been peeled – 0 days old. It just sent 0.0002 ETH to FixedFloat 1, a service that's basically a crypto ATM that doesn’t bother with KYC (Know Your Customer). That’s a classic “no‑KYC‑off‑ramp” scenario, meaning the money can leave the network without any identity check, which is about as safe as a paper boat in a hurricane. And to make it even more suspicious, the engine flagged a “sybil_fan_in” pattern – like a fan club where 32 different wallets are all sending almost the same tiny amount to the same place. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction shows high‑risk patterns such as no‑KYC‑off‑ramp and fan‑in Sybil activity.**

Flag the transaction for manual review, investigate the source wallet and the FixedFloat 1 service, and consider blocking further activity pending compliance clearance.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from address 0x3bb601d3a13786903043201a19b06389367e1310 to FixedFloat 1 involves 0.0002 ETH, a new wallet with zero days age and only two prior transactions. AML Engine flagged a no_kyc_offramp (no-KYC off-ramp) rule with a score of 85, indicating that the transfer leaves the network without identity verification. CRITICAL (rule score 155) These factors together constitute a high‑risk pattern that warrants further investigation.

</details>

---

## Finding #21: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x17044b9f0a1de86162418aa2770aa7b2b79455f4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573264-26573264 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (0.0002) to a FixedFloat address. The wallet was created today and hasn't had any other activity yet. This is like a brand new courier dropping a single package into a drop box that hides the sender's identity.

### 🔥 The Roast
So we’ve got a fresh‑from‑the‑oven wallet that decides to send a speck of ETH to a FixedFloat. No KYC? No problem, it’s just another day in the land of 'no_kyc_offramp' (meaning the wallet can move funds without any identity verification). And look at the fan‑in: 1 of 32 tiny senders, each about 0.000 ETH (±30%). Classic Sybil (sybil_fan_in) pattern, like a group of kids all sending the same size pizza slices to the same box. This is basically the blockchain equivalent of a prank call that everyone wants to investigate.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the recipient address for enhanced due diligence, investigate whether it is associated with known mixers or high‑risk jurisdictions, and monitor subsequent inbound/outbound transactions for patterns.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days, total tx count 2) sending 0.0002 ETH to a FixedFloat address. The AML engine flagged the activity under rule no_kyc_offramp (score 85) indicating a no‑KYC off‑ramp scenario, and under rule sybil_fan_in (score 70) indicating a fan‑in Sybil pattern with many senders depositing similar amounts. The composite score of 155 exceeds the threshold for a high‑risk flag. CRITICAL (rule score 155)

</details>

---

## Finding #22: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x5caa317575b4b3123e7f72946737a077815129d2` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573256-26573256 |

### 💬 What Happened
A brand-new wallet just sent 0.0002 ETH to a service that turns it into a more anonymous form. Think of it like taking a plain package, dropping it into a box that changes its address so no one can trace who sent it. The sender has never used the wallet before and has no balance left.

### 🔥 The Roast
Looks like someone just tried the no‑KYC off‑ramp buffet and ordered a single bite of 0.0002 ETH. With a composite score of 155, it’s basically the equivalent of a toddler at a candy store—no adult supervision and a suspicious pile of similar small orders. The sybil_fan_in rule (meaning many new wallets are sending almost identical amounts to the same place) turned up like a chorus of identical voices saying ‘we’re all friends’. This is a textbook case of a new kid in town trying to hide in plain sight.

### 🎯 Verdict & Next Steps
**The transaction displays high-risk features—no KYC off‑ramp and sybil fan‑in pattern—justifying a critical escalation for further investigation.**

Flag the transaction for manual review and verify the sender's identity. Consider restricting further activity until KYC is completed or a legitimate source is confirmed.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a wallet with an age of 0 days and only two prior transactions, indicating a brand-new account. The sender used a no‑KYC off‑ramp to FixedFloat 1, a service that provides anonymity, scoring 85 on the no_kyc_offramp rule. Additionally, the pattern of 0.0002 ETH matches 32 other new wallets depositing similar amounts, triggering the sybil_fan_in rule with a score of 70. The composite score of 155 highlights a high-risk scenario requiring escalation.

</details>

---

## Finding #23: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x0137234c402f749d1a5dfa45d5a66758ab3b2efd` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573252-26573252 |

### 💬 What Happened
CRITICAL (rule score 155)

### 🔥 The Roast
Score 155? CRITICAL (rule score 155) Basically, it’s a new kid on the block who’s trying to stay anonymous by sending the tiniest possible amount to a service that turns the transaction into a black hole. The engine thinks it’s a potential layering play, and it’s not a good look for a compliance team.

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score from no‑KYC off‑ramp and Sybil fan‑in indicates potential layering activity that warrants immediate manual review.**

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 155) CRITICAL (rule score 155) The composite score of 155 indicates significant concern for potential layering or anonymity‑enhancing behavior. CRITICAL (rule score 155)

</details>

---

## Finding #24: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xbff46f0b62a6a84f4473b0a4caba9c299a0ddd1b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573250-26573250 |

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #25: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x852833c24ea82240f4002c7c46703b9da7bc5965` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573250-26573250 |

### 💬 What Happened
A brand‑new wallet just dropped a tiny, almost invisible packet of ether (0.0002 ETH, basically peanuts) into a FixedFloat 1 address, which is like slipping a secret note into a locked box that no one can trace back to the sender. The wallet was created today, has only done two tiny transactions, and now it's empty again—think of it as a new kid in school who immediately goes on a disappearing act. In short, it looks like someone is trying to hide a very small transfer by using a quick, anonymous deposit service.

### 🔥 The Roast
Looks like we’ve got a fresh‑out‑of‑the‑oven wallet that decided to play hide‑and‑seek with a FixedFloat 1 address, scoring 85 on the no‑KYC off‑ramp (meaning no identity check, folks) and a 70 on the sybil_fan_in rule (meaning it’s part of a bunch of tiny, almost identical deposits—like 32 people all sending the same small amount, which is a classic Sybil pattern). In other words, this is the crypto version of a group of friends each dropping a single coin in a sink, hoping nobody notices the pattern. The composite score of 155 is like a red flag on a traffic light, but instead of a car, it’s a tiny, anonymous wallet. If you’re looking for a big splash, this is more of a micro‑tide—just enough to get your compliance radar buzzing.

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 155 indicates a high likelihood of suspicious activity due to no‑KYC off‑ramp and Sybil fan‑in patterns.**

Escalate this transaction for manual review, request source‑of‑funds documentation, and monitor the wallet for any additional activity.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction was executed by a wallet with zero days of age, a current balance of 0.000000 ETH, and a total transaction count of two, indicating a highly new and potentially unverified source. The deposit of 0.0002 ETH into the FixedFloat 1 address triggered rule [no_kyc_offramp] with a score of 85, reflecting a no‑KYC off‑ramp scenario. Additionally, the pattern of 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) activated rule [sybil_fan_in] with a score of 70, suggesting a fan‑in Sybil pattern. Combined, these indicators produce a composite risk score of 155, warranting further investigation.

</details>

---

## Finding #26: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xbe9511bb6b675aa2482469aa095465a55873a480` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573249-26573249 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x221bd267464aa5ccbfe4e2aa43ee7ecc4af77623` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573237-26573237 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xf603777a6702e12da177071e55a3f831ed01ad66` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573236-26573236 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xf44cbfbdf4b81ee570ae1e617eaa8fdeca9c99da` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573235-26573235 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x3a9b51599b46bcc8d86807c63a10957d097d47c4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573233-26573233 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xbdb6ddd0cdf7e7780f8b78d37596be65c170e559` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573233-26573233 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x84913fabd3a3fbaceb3066a1e5d73a3ec3a37998` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573225-26573225 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x2d80040eb7547ccb62ac47eab176b53493ce2482` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573214-26573214 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x3083b25799c6f7ddb8b3f036d827231311b61c62` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26573211-26573211 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 155.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **sybil_fan_in** (+70) — 1 of 32 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #35: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x4b62b82c1318df66e5a7f32c6199a3fa8e86b2de` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$13,392** (13,392 USDT) |
| **Blocks** | 26573405-26573405 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 110.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $13,392 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x8f10b468b06c6fd214b65f87778827f7d113f996` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$13,728** (13,728 USDT) |
| **Blocks** | 26573259-26573259 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 110.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $13,728 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #37: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x3f3ee0a9cac2d01db44001eca3e8382fbe40207b` |
| **Target** | ChangeNOW 10 (`0xa12e1462d0ced572f3...`) |
| **Activity** | **3** txs totaling **2.0313 ETH** ($2,945) |
| **Blocks** | 26573237-26573315 |

### 💬 What Happened
A wallet was caught interacting with ChangeNOW 10. Our engine flagged it at score 85.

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
| Wallet Age | 118 days |
| Total Transactions | 181660 |
| Current Balance | 19.764212 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to ChangeNOW 10 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #38: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x9483eee429a6069aa60aeb34ef1f88e57d34b3e5` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0069 ETH** ($10) |
| **Blocks** | 26573307-26573307 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 85.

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
| Current Balance | 0.000002 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to SideShift Hot Wallet — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #39: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xdfb8c7f287561b92220f6945a2a807511722072d` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.3612 ETH** ($524) |
| **Blocks** | 26573209-26573209 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 85.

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
| Current Balance | 0.000001 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to SideShift Hot Wallet — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #40: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x7962e491ae6e1f28b88a6cf9286d1b629ed099c0` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0105 ETH** ($15) |
| **Blocks** | 26573408-26573408 |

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

## Finding #41: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xdb4220759dacd6a09b9ed59f3849a7e6051527d2` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0696 ETH** ($101) |
| **Blocks** | 26573315-26573315 |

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

## Finding #42: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xda11785b3f077d5eb14b2fceff900ed39d9454a8` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0226 ETH** ($33) |
| **Blocks** | 26573314-26573314 |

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

## Finding #43: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xb234ef5cc545b507eaf0aace3bc9a7449689f528` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0209 ETH** ($30) |
| **Blocks** | 26573297-26573297 |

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

## Finding #44: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x1a9fb9795ae5921a27cea0ba2561fe1f6ef5793d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0221 ETH** ($32) |
| **Blocks** | 26573288-26573288 |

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

## Finding #45: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x4269623946ba5dad28718ca633830e7e32a31b1e` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0126 ETH** ($18) |
| **Blocks** | 26573278-26573278 |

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

## Finding #46: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xe01e4afea9acdcd786982acdae0fb6e49dfb4ea3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0110 ETH** ($16) |
| **Blocks** | 26573277-26573277 |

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

## Finding #47: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xbe15ac2d1526142df06a2f994b137f12a6f85b1a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.5000 ETH** ($725) |
| **Blocks** | 26573246-26573246 |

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

## Finding #48: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x2002bdd17b17dd09391be0d226a9cf6720ded4e5` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0124 ETH** ($18) |
| **Blocks** | 26573230-26573230 |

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

## Finding #49: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x615dba4dff5dd70ed87acbd7ca07e49802050d90` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0833 ETH** ($121) |
| **Blocks** | 26573221-26573221 |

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

## Finding #50: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfa7d198d06bfd3d9b5f22e63128742009b0a12ea` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$31** (31 USDT) |
| **Blocks** | 26573386-26573386 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $31 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #51: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x29d458972de60e387fcdfc39c0f8cc941ee2a000` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$20** (20 USDT) |
| **Blocks** | 26573349-26573349 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $20 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #52: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x4153dd95284cbc81e97cbe3c716982f7f2414716` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$508** (508 USDC) |
| **Blocks** | 26573218-26573218 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $508 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #53: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xed115edcc2e878e95e42db43fccc15aec1e9203c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** token transfer totaling **$10** (10 USDT) |
| **Blocks** | 26573406-26573406 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to FixedFloat 1: $10 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #54: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xff3804b4ba46cd8ecca59cc26e7b51c29729ecad` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** token transfer totaling **$50** (50 USDC) |
| **Blocks** | 26573406-26573406 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to FixedFloat 1: $50 total (USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #55: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0369c271bfd7e95e31bcc4903e17ea17ae7ed93b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** token transfer totaling **$20** (20 USDT) |
| **Blocks** | 26573403-26573403 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to FixedFloat 1: $20 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**55 suspicious findings** detected across 55 unique wallets. Highest risk score: **188**.

| | |
|---|---|
| 🔴 CRITICAL | 34 |
| 🟠 HIGH | 2 |
| Wallets flagged | 55 |
| Suspicious value | 6.1101 ETH ($8,859) + $27,759 in stablecoins |
| Blocks scanned | 26573209 — 26573408 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 7 of 25 attempted analyses this run.
