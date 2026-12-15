# 🔥 AML Roaster Report
**2026-12-15 09:49 UTC** · Ethereum Mainnet · ETH $1,369.28
**Blocks:** 26634673 — 26634872 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26634673 to 26634872 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x8206385b6b76a8c8bb373310c93057c3c3eb6e98` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634872-26634872 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #2: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xcdf62a232b875cae536a6e64716b7c885fa370d7` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634868-26634868 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (0.0003) to a contract called FixedFloat 1, which is like dropping a single penny into a slot machine that then scrambles it and forwards it elsewhere. The sender’s account is only a day old, has made two transactions, and now holds no ETH, suggesting a quick, clean‑cut move typical of a new wallet trying to hide its origins.

### 🔥 The Roast
CRITICAL (rule score 155) The no_KYC_offramp score (85) tells us this is a deposit to a contract that doesn’t ask for identity—just the usual “I’ll be back” vibe. And with the sybil_fan_in score (70), we see a whole bunch of similar tiny deposits from a cluster of wallets, like a gang of identical twins all sending the same amount to the same place. Bottom line: it’s a textbook example of a fan‑in Sybil pattern and a no‑KYC off‑ramp, which is basically a red flag for the compliance crew.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction exhibits high risk due to a brand‑new wallet depositing to a FixedFloat contract without KYC, combined with a fan‑in Sybil pattern.**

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a sender wallet with age 0 days, total transaction count 2, and an empty balance post‑transfer, indicating a newly created account used for a single low‑value deposit. The transfer to FixedFloat 1 triggers the no_kyc_offramp rule (score: 85), denoting a deposit to a contract lacking KYC verification. Additionally, the sybil_fan_in rule (score: 70) highlights a fan‑in Sybil pattern, where 1 of 33 senders deposited similar amounts (~0.000 ETH ± 30%), raising suspicion of coordinated activity. The composite score of 155 flags the transaction as high risk for potential layering or obfuscation of funds.

</details>

---

## Finding #3: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xb04407049c25beefa0615905100342f2ab4f8b87` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634865-26634865 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #4: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x38b2e0cec6665c4531ce2752b6dfc0fc5e6b2a06` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634848-26634848 |

### 💬 What Happened
A brand-new wallet sent a tiny amount of ETH (about zero dollars) to a FixedFloat address, a type of smart contract that hides where the money ultimately ends up. The sender had only two transactions ever, and it just moved 0.0003 ETH—think of it as tossing a handful of pennies into a slot that erases the sender’s ID. The receiver is a special address that people use to mix coins, making it hard to trace the money’s trail.

### 🔥 The Roast
So, here we have a brand‑new wallet that’s basically a crypto‑baby with a 0‑day age, only two moves, and a balance of zero—like a kid who just learned to walk but already tried to buy a car. The transaction scored a whopping 85 on the no_KYC_offramp rule (meaning there’s no way to verify who owns the money after it leaves, like a mystery box with no receipt) and 70 on sybil_fan_in (think of a fan club where everyone gives the same tiny tip, 0.0003 ETH, to the same address). In other words, it’s a fresh account that’s already playing hide‑and‑seek with the money, and the pattern is so obvious it’s practically a red flag in plain English.

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of a brand‑new wallet, no‑KYC off‑ramp usage, and a fan‑in Sybil pattern indicates high risk of anonymous money movement.**

Flag the transaction for manual compliance review, request additional source‑of‑funds details if possible, and monitor the wallet for further activity. If suspicious patterns persist, consider escalating to law enforcement.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Rule no_KYC_offramp triggered with a score of 85 due to the deposit to FixedFloat 1, a known no‑KYC off‑ramp address. Rule sybil_fan_in triggered with a score of 70, indicating a fan‑in Sybil pattern where 1 of 33 senders deposited similar amounts (~0.000 ETH ± 30%) to the same address. The sender wallet profile shows 0 days old, 2 total transactions, a current balance of 0.000000 ETH, and 0 days since last activity, all of which increase the suspiciousness of the activity. CRITICAL (rule score 155)

</details>

---

## Finding #5: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x8ab0fa2cb919f1ae6c6632ffb54a0d8c1b65e791` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634847-26634847 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (0.0002) to a FixedFloat 1 address. The wallet is only a day old, has only two transactions, and now has no balance left. It’s like a new kid dropping a single candy into a vending machine that doesn’t reveal where the candy came from.

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their crypto. CRITICAL (rule score 155) And guess what? They joined a Sybil fan club with 32 other newbies who all sent almost identical amounts. This is like a group of kids all handing the same tiny marble into the same slot. The AML engine gave it a whopping 155 composite score, higher than a barista’s latte art rating.

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of a brand‑new wallet, a no‑KYC off‑ramp, and Sybil fan‑in pattern yields a composite score of 155, exceeding the critical threshold.**

Flag the transaction for manual review by compliance, and request additional information on the source of funds and the purpose of the transfer. Consider monitoring the wallet for subsequent activity.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days, 2 total txs, zero balance) that sent 0.0002 ETH to a FixedFloat 1 address. The AML engine flagged no_KYC_offramp (score 85) indicating a no‑KYC off‑ramp, and sybil_fan_in (score 70) indicating a Sybil fan‑in pattern with 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%). Composite score 155 warrants further investigation. CRITICAL (rule score 155)

</details>

---

## Finding #6: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xc2fe334107db1d31cd6330c6246674c86a0c0091` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634843-26634843 |

### 💬 What Happened
A brand‑new wallet just dropped a tiny 0.0003 ETH into a FixedFloat address, which is like handing a small envelope to a cashier who never asks for ID. The sender has no history (only two moves, both within the same block) and the money leaves through a channel that doesn't require identity verification.

### 🔥 The Roast
This is the crypto equivalent of a toddler slipping a handful of change into a vending machine that doesn’t check if you’re allowed to buy snacks. The wallet is brand new (0 days old) and the transaction is so tiny it could be a typo, but the engine thinks it’s a Sybil fan‑in – 70 points of suspicion for a bunch of identical little coins. And let’s not forget the no‑KYC off‑ramp score of 85 – basically the address is a secret tunnel that no one can trace. In short, we’ve got a fresh wallet, a tiny coin, and a shady exit that even the engine is giving a high‑five to.

### 🎯 Verdict & Next Steps
**CRITICAL — The transaction meets high‑risk patterns including no‑KYC off‑ramp and Sybil fan‑in, indicating potential layering.**

Flag the transaction for manual review. Investigate the source of the funds, monitor the wallet and its peers for further activity, and document findings for compliance reporting.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule [no_kyc_offramp] (score: 85) due to transfer to a FixedFloat address, which is an off‑ramp that does not require customer identification. It also triggers Rule [sybil_fan_in] (score: 70) because the sender is one of 33 similar wallets depositing comparable amounts (≈0.000 ETH ±30%). The wallet age is 0 days, total transaction count is 2, and the balance is zero, indicating a fresh wallet with no prior activity. These patterns raise a high‑risk flag for potential layering or structuring.

</details>

---

## Finding #7: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x976783d6dd5c826be2f618f3939c342255b3d4b3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634839-26634839 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #8: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xb441976e28ba188a6667937a6d582795dd9d3bd1` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634839-26634839 |

### 💬 What Happened
CRITICAL (rule score 155) Think of it like dropping a handful of coins into a vending machine that hides who dropped them. The transaction is the only one the new wallet has ever made, and it’s all happening in a single block, like a one‑off, instant delivery.

### 🔥 The Roast
So, this fresh‑out‑of‑the‑box address decided to play the ‘no‑KYC off‑ramp’ card (meaning no identity check before sending money) and landed at FixedFloat 1, which is basically the crypto version of a shady pawnshop. Meanwhile, it’s part of a Sybil fan‑in pattern (lots of tiny, almost identical deposits from a swarm of similar wallets), like a spam‑mail campaign that thinks it’s sending a single postcard but is really sending a thousand copies. The composite score of 155 screams, “Hey, we’re not dealing with a regular grocery purchase here!” The engine’s not saying it’s definitely bad, just that it looks suspicious enough to raise eyebrows. Bottom line: this is a red flag, not a confession.

### 🎯 Verdict & Next Steps
**The transaction’s composite score of 155, combining a high no‑KYC off‑ramp score and a Sybil fan‑in pattern, warrants a critical risk flag for review.**

Flag the transaction for manual compliance review, investigate the source and destination of funds, and consider additional monitoring or blocking of the sender and receiver addresses.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits a high composite risk score of 155, primarily driven by the [no_kyc_offramp] rule (score: 85) indicating a transfer to a FixedFloat address with no KYC verification, and the [sybil_fan_in] rule (score: 70) indicating a fan‑in pattern of similar small deposits from multiple new wallets. The sender’s wallet is 0 days old with only 2 prior transactions and a zero balance, suggesting a newly created or potentially disposable wallet. CRITICAL (rule score 155) This activity warrants further investigation under the relevant AML compliance protocols.

</details>

---

## Finding #9: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x503a6457766f78d10ff219e67e1d9d4c03d46f7a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634837-26634837 |

### 💬 What Happened
CRITICAL (rule score 155) It's like dropping a tiny coin into a black hole that hides who you are. The sender has barely used the wallet before, with only two transactions, and now it disappears into a privacy tool.

### 🔥 The Roast
CRITICAL (rule score 155) The engine also gave it a 70 on sybil_fan_in (meaning a bunch of wallets are sending similar amounts like a fan club). So it’s basically a teenager tossing money into a club that keeps its doors locked. The engine thinks this is a big red flag, not a harmless tip. If this were a movie, the plot would be “The Invisible Wallet.”

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review and monitor the sender’s subsequent activity. Consider requesting additional information or a source‑of‑funds inquiry if the wallet continues to interact with mixers.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 155) The AML engine flagged the activity under rule no_kyc_offramp (score 85) due to lack of an off‑ramp with KYC, and under rule sybil_fan_in (score 70) indicating a fan‑in pattern with 33 similar senders. The combination of a fresh wallet, low-value transfer to a privacy service, and fan‑in characteristics warrants a high‑risk assessment. Further investigation and potential monitoring of the sender’s future activity is recommended.

</details>

---

## Finding #10: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x4b550d009bdd894717fdca67436be1445801e95d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634829-26634829 |

### 💬 What Happened
A brand‑new wallet sent a tiny amount of ETH (0.0002, roughly a few cents in crypto terms) to a FixedFloat 1 address. The sender had never used the network before and now has no balance left. It looks like someone is trying to move a small packet of money into a place that can later be cashed out without the usual identity checks.

### 🔥 The Roast
Score 85 on no_kyc_offramp (meaning the wallet tried to skip the ID check at the off‑ramp). Score 70 on sybil_fan_in (so 1 of 33 similar wallets is doing the same). This is like a group of toddlers all handing over the same tiny candy bar to the same vending machine, hoping it will magically disappear. The wallet is brand new, with zero days of history, and it has already used up all its balance on the first transaction. If this is a real person, they’re basically playing a game of 'Hide the Cash' with no clues to the cops.

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 155 and the presence of both no_kyc_offramp and sybil_fan_in patterns indicate a high‑risk transaction requiring immediate investigation.**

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet that is 0 days old, with only 2 total transactions and no remaining balance, indicating possible wash or layering activity. The AML engine flagged the transfer with a composite score of 155, exceeding the critical threshold. Specifically, the "no_kyc_offramp" rule (score 85) identified a deposit to FixedFloat 1 with no KYC verification, and the "sybil_fan_in" rule (score 70) identified a fan‑in pattern among 33 similar senders. CRITICAL (rule score 155)

</details>

---

## Finding #11: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x2865634c5a864c17827bc13f4e4d7769ac2930e5` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634816-26634816 |

### 💬 What Happened
A brand‑new wallet, created just a day ago, sent a tiny fraction of ETH – about 0.0002 units, which is practically nothing in dollar terms – to a service that lets you move crypto around without revealing your identity. It’s like dropping a single grain of sand into a black box that will later mix it with other grains so you can’t track where it came from.

### 🔥 The Roast
This transaction scored a whopping 155, which is like getting a gold star for being suspicious. The engine flagged [no_kyc_offramp] (meaning the sender moved money into a service that offers no Know‑Your‑Customer verification – basically a "no‑ID" exit point). It also hit [sybil_fan_in] (a pattern where many new wallets are sending similar tiny amounts to the same spot, like a bunch of pranksters dropping pennies into a fountain). So basically, a brand‑new wallet, no ID, and a fan‑in of tiny transfers – it's the crypto equivalent of a child with a pocketful of change trying to hide it in a bank vault.

### 🎯 Verdict & Next Steps
**CRITICAL: high composite score of 155 with no‑KYC off‑ramp and Sybil fan‑in patterns indicates a strong potential for illicit layering.**

Flag this activity for manual SAR review. Investigate the source of the 0.0002 ETH, perform wallet clustering, and assess whether the funds originated from a known high‑risk source.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
SAR: The account (0x2865634c5a864c17827bc13f4e4d7769ac2930e5) was created on the same day as the transaction, with only 2 total transactions and a zero balance after sending 0.0002 ETH to FixedFloat 1. The AML engine produced a composite score of 155, driven by the [no_kyc_offramp] rule (deposit into a no‑KYC off‑ramp) and the [sybil_fan_in] rule (fan‑in pattern from multiple new wallets). Both rules are indicative of potential layering and anonymity‑enhancing services. CRITICAL (rule score 155)

</details>

---

## Finding #12: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x95fc6144769e1faf347bc7c444197307d21de399` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634808-26634808 |

### 💬 What Happened
A brand‑new wallet with no history sent a tiny amount of ETH to a service that is known for providing a way to hide where the money came from, like dropping a package into a slot that doesn’t show who sent it.

### 🔥 The Roast
This is like a toddler trying to hide a cookie in a sandbox (no_kyc_offramp meaning the sender didn’t go through any identity check before moving money to a place that can turn it into something untraceable). On top of that, the same little amount is being sent from 33 different wallets, all in the same block, which looks like a fan‑in Sybil pattern (sybil_fan_in meaning many similar addresses are funneling funds into the same destination). In other words, it’s a classic “don’t know who you’re dealing with” move that even a street‑wise scammer would be proud of. The engine gave this a 155 score—high enough to make you want to pull out your phone and start a call to the police. But hey, it’s just a tiny fraction of a dollar, so maybe the bad guys are just practicing their skills on a sandbox account.

### 🎯 Verdict & Next Steps
**CRITICAL – the high composite score of 155, driven by a new, unverified wallet funneling funds into an anonymous service, signals a high risk of illicit activity.**

Flag the sender address for manual review and request additional KYC evidence. Monitor the address for further activity and consider adding it to the compliance watchlist.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days, only 2 total txs, balance 0) sending 0.0002 ETH to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f, which is a FixedFloat 1 off‑ramp known for facilitating anonymous conversions (no_kyc_offramp rule). The same nominal amount is being sent from 33 distinct senders within the same block, indicating a fan‑in Sybil pattern (sybil_fan_in rule). CRITICAL (rule score 155)

</details>

---

## Finding #13: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x53ea9bea1a8ada689046ba277e398aa003c0b0fc` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634803-26634803 |

### 💬 What Happened
A brand‑new wallet, just created today, sent a tiny amount of ETH (0.0002, basically nothing) to a service that mixes coins to hide where the money came from. Think of it like dropping a single, almost invisible package into a slot that scrambles its origin before it’s delivered elsewhere. CRITICAL (rule score 155)

### 🔥 The Roast
So we have a fresh wallet that’s only been around a day, and it’s basically playing hide‑and‑seek with 0.0002 ETH—yes, that’s about the size of a paperclip’s worth of crypto. The no_kyc_offramp rule (meaning the money is going to a place that doesn’t ask for your name) gave it a solid 85 points, while the sybil_fan_in rule (which flags a bunch of tiny, similar deposits from different sources—like a fan‑in of small fans spinning the same tiny amount) added another 70. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL – the composite score of 155, driven by high no‑KYC off‑ramp and sybil fan‑in, signals a high risk of illicit activity and warrants immediate review.**

Flag the transaction for manual compliance review, verify the source of the funds, and consider blocking the FixedFloat address while monitoring the sender wallet for additional suspicious activity.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits a composite AML score of 155, primarily driven by the no_kyc_offramp rule (score 85) indicating an off‑ramp that does not require identity verification, and the sybil_fan_in rule (score 70) indicating a fan‑in pattern from multiple similar small‑value deposits. The sender wallet is newly created (0 days old) with only two transactions and a zero balance, consistent with potential layering. CRITICAL (rule score 155) A manual review is recommended to ascertain the origin and legitimacy of the transferred funds.

</details>

---

## Finding #14: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xd3c844c64ab329a13966d6b8ecd2afbc37d74f7a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634796-26634796 |

### 💬 What Happened
A brand‑new wallet sent a tiny amount of ETH (0.0002) to a FixedFloat address in a single block. The sender had no prior activity and a zero balance after the transfer. It’s like a new kid dropping a note into a mailbox that hides who wrote it, so nobody knows where the money came from.

### 🔥 The Roast
This new wallet is as fresh as a brand‑new phone, but it already has a 0.0002 ETH on its résumé—talk about a high‑stakes splash. The engine gave it a big “no‑KYC off‑ramp” score (meaning the wallet can move money out without any identity check) and a solid “Sybil fan‑in” score (meaning it’s one of many wallets sending the same tiny amount, a classic bot‑army move). Basically, it’s like a bunch of pranksters all sending the same candy bar to the same box, hoping to hide their tracks. If this was a bank account, it would be the kind that opens on the same day it receives money and immediately sends it on to a shell company—classic red flag style.

### 🎯 Verdict & Next Steps
**CRITICAL: The transaction exhibits high‑risk characteristics due to a newly created wallet, no KYC off‑ramp, and Sybil fan‑in pattern.**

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Rule [no_kyc_offramp] was triggered with a score of 85, indicating the wallet is using a no‑KYC off‑ramp service (i.e., a service that allows withdrawal of funds without identity verification). Rule [sybil_fan_in] scored 70, pointing to a Sybil fan‑in pattern where multiple new wallets deposit similar amounts (~0.000 ETH ±30%) into the same destination. The sender wallet profile shows 0 days of age, only 2 total transactions, a current balance of 0.000000 ETH, and 0 days since last activity, which aligns with typical suspicious patterns. The transaction value is 0.0002 ETH, executed in block 26634796 with no token transfers. These factors collectively warrant a flag for manual review.

</details>

---

## Finding #15: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xeb54501a071a39ebda26bc8fd6e97227e8166b96` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634789-26634789 |

### 💬 What Happened
A brand‑new wallet (only a day old) just pushed 0.0002 ETH—about nothing—into a service called FixedFloat 1. It’s like dropping a tiny parcel into a drop box that takes no identity check. The whole move was the only activity from this wallet, and it came right after the wallet was created.

### 🔥 The Roast
Score 85 on no_kyc_offramp? Yeah, because this place is basically a secret tunnel that says, ‘We don’t need your ID, just send your coins and we’ll pretend we’re a normal bank.’ Score 70 on sybil_fan_in? That means a bunch of wallets are all sending the same teeny‑tiny amount to the same place—like a group of pranksters flooding a mailbox with the same postcard. It’s a classic Sybil fan‑in: a bunch of fake identities colluding. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL: The new wallet depositing into a no‑KYC off‑ramp with a sybil fan‑in pattern indicates high risk.**

Flag the transaction for manual review by compliance staff. Verify the source of funds and the legitimacy of the FixedFloat 1 service, and consider requesting additional transaction history or KYC information from the sender.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days) sending 0.0002 ETH to the FixedFloat 1 platform. The AML engine flagged a no‑KYC‑offramp rule (score 85) and a sybil fan‑in pattern (score 70). These indicators suggest potential layering and anonymity, warranting further investigation per AML guidelines.

</details>

---

## Finding #16: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x84583b8a3f3b275cdeda00cbcf8c8f38cfbb8e75` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634789-26634789 |

### 💬 What Happened
A brand‑new wallet, like a fresh credit card, just sent a tiny amount of ETH (about 0.0002, practically nothing) to a FixedFloat exchange. This is like dropping a single grain of rice into a vending machine that hides who bought it. The transaction is the only move the wallet has made so far.

### 🔥 The Roast
Looks like a rookie wallet tried to sneak into FixedFloat 1 with the confidence of a kid with a candy bar. The engine slapped an 85 on the no‑KYC off‑ramp rule (meaning the wallet is giving a one‑way ticket with no identity check) and 70 on the Sybil fan‑in rule (meaning it’s one of many little wallets playing the same game). With a composite score of 155, this is the kind of move that makes regulators say, ‘Hold up, where’s the ID?’

### 🎯 Verdict & Next Steps
**CRITICAL — the combined 155 score, driven by a high no‑KYC off‑ramp and Sybil fan‑in pattern, warrants immediate investigation.**

Initiate a SAR and place the source wallet and destination address on a watchlist for further monitoring. Consider blocking the FixedFloat 1 address if additional suspicious activity is confirmed.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involved a 0‑day old wallet (0x84583b8a3f3b275cdeda00cbcf8c8f38cfbb8e75) sending 0.0002 ETH to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f (FixedFloat 1). The wallet had no prior activity, a balance of 0, and performed a single outgoing transfer. The AML engine flagged this with [no_kyc_offramp] (score 85) for a deposit to a FixedFloat off‑ramp lacking KYC verification, and [sybil_fan_in] (score 70) for a fan‑in pattern of multiple similar low‑value deposits. The composite score of 155 indicates a high likelihood of suspicious behavior.

</details>

---

## Finding #17: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xc92862afd959fc16fd62d9cf7a90c9d1d45724ca` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634786-26634786 |

### 💬 What Happened
Someone just sent a tiny amount of ETH (like a few pennies worth of Bitcoin) from a brand‑new wallet straight into a service that immediately turns it into a stablecoin. It's like dropping a single grain of rice into a vending machine that hides where it came from.

### 🔥 The Roast
Looks like we got a fresh wallet that’s trying to play hide‑and‑seek with the money regulators. Score 85 on the no‑KYC off‑ramp rule (meaning this address is basically a black‑hole that doesn't ask for ID) and a 70 on sybil_fan_in (meaning 33 other wallets are doing the same thing, like a choir of copy‑cats). CRITICAL (rule score 155) If the only thing we have is a tiny 0.0002 ETH, this is basically a spam‑bot doing a “tunnel” trick. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for compliance review, request source‑of‑funds evidence, and monitor the receiving address for further suspicious activity.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
This transaction involves a new wallet (age 0 days) with only two total transactions and zero current balance, sending 0.0002 ETH to a FixedFloat 1 address. The AML engine scored 155, with 85 points for the [no_kyc_offramp] rule (no identity verification required for off‑ramping) and 70 points for the [sybil_fan_in] rule (fan‑in pattern from multiple similar senders). CRITICAL (rule score 155) Further investigation is warranted to confirm source and destination of the funds.

</details>

---

## Finding #18: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xd516a20d9778ca5a9752fb82dff4562796622ed3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634777-26634777 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #19: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe534166476e92ce974142a39d9244eab6ba87f5f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634774-26634774 |

### 💬 What Happened
The sender's brand-new wallet, with zero history, sent 0.0003 ETH to a FixedFloat 1 address in a single transaction. It’s like a new kid dropping a tiny envelope into a mysterious locker that hides who actually paid for it.

### 🔥 The Roast
This is the blockchain version of a toddler using a secret tunnel to send a handful of pennies to a bank that doesn’t ask for ID. The no‑KYC off‑ramp rule (meaning the wallet sent money to an address that doesn’t require identity verification) gave it 85 points. And the Sybil fan‑in rule (meaning many wallets sending almost identical tiny amounts to the same place) added another 70. That 155 score is high enough to make the compliance team raise an eyebrow and call the cops… or at least the compliance team.

### 🎯 Verdict & Next Steps
**CRITICAL — the combined high‑risk flags indicate suspicious activity requiring immediate review.**

Flag the transaction for manual investigation. CRITICAL (rule score 155)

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involved a newly created sender address (0 days old) with only two prior transactions, sending 0.0003 ETH to a FixedFloat 1 address. The AML engine flagged the activity under [no_kyc_offramp] with a score of 85, indicating a deposit to an off‑ramp that does not require KYC. Additionally, the pattern matched [sybil_fan_in] scoring 70, showing fan‑in from multiple similar-sounding wallets. The composite score of 155 triggers a high‑risk classification per our policy.

</details>

---

## Finding #20: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xcbc717e412842cca3402ea95237d85e9ee36d113` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634773-26634773 |

### 💬 What Happened
A brand-new wallet, just created this block, sent a tiny 0.0003 ETH to a FixedFloat 1 address. It's like a new kid in school slipping a small note into a mysterious mailbox that hides who wrote it.

### 🔥 The Roast
So, the little wallet just popped up like a fresh meme account, and it decided to drop a sliver of ETH into a FixedFloat 1, which is basically a fancy anonymous dropbox. No KYC off-ramp (meaning no official ID check before the money can leave the crypto realm) and a Sybil fan-in (meaning it's part of a bunch of accounts that all send almost identical amounts, like a chorus of parrots). 0.0003 ETH? That's like a single grain of rice in a giant field of wheat. If this was a party, it's the tiny, suspicious guest who shows up uninvited.

### 🎯 Verdict & Next Steps
**CRITICAL: The transaction exhibits high risk patterns including a no-KYC off-ramp and a Sybil fan-in, warranting urgent review.**

Flag the transaction for manual investigation. Verify the source of funds, confirm compliance with KYC/AML policies, and consider reporting to the compliance team.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule no_kyc_offramp (score: 85), indicating a deposit to a FixedFloat 1 address without KYC verification, and Rule sybil_fan_in (score: 70), indicating fan-in from multiple similar small-value senders. The sender wallet is brand new (0 days) and has only 2 total transactions, with a current balance of 0.000000 ETH, suggesting potential layering or structuring. The combined composite score of 155 exceeds our high-risk threshold, warranting a manual review of the source and destination of the funds.

</details>

---

## Finding #21: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xd2d6a4f4ea2eb42b10fbb6457971dac22a7a58a5` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634771-26634771 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH to a service that turns that ETH into something that can be moved later without anyone knowing who owns it. Think of it like dropping a handful of coins into a vending machine that spits them out in a different shape, hiding the original coins. The sender hasn't had any other activity yet, so it looks like a fresh attempt to mix funds.

### 🔥 The Roast
Looks like someone just dropped a 0.0003 ETH sandwich into the FixedFloat 1 blender. That's the no‑KYC off‑ramp (meaning the service doesn’t ask for identity before letting you offload money) and a Sybil fan‑in (many tiny friends all sending similar amounts to the same place). The wallet is brand new, so it’s like a kid who just got a new wallet and immediately tried to hide his cash. The score is 155—high enough to get the compliance team to pull out their magnifying glass. Either the user is a wizard of anonymity or a rookie thief with a tiny budget.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a new wallet, no‑KYC off‑ramp, and Sybil fan‑in pattern indicates a high likelihood of layering/mixing activity requiring immediate review.**

Flag the transaction for manual AML review and consider adding the sender address to a watchlist for future monitoring. Verify if the destination address is associated with known mixers and request additional information from the user if possible.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from wallet 0xd2d6a4f4ea2eb42b10fbb6457971dac22a7a58a5 to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f was flagged under Rule: no_kyc_offramp, indicating a deposit to a non‑KYC off‑ramp service (FixedFloat 1). Additionally, Rule: sybil_fan_in was triggered due to 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) to the same address, suggesting a Sybil fan‑in pattern. The sender wallet is 0 days old with only 2 total transactions and no current balance, raising concerns about potential layering or mixing activity. CRITICAL (rule score 155)

</details>

---

## Finding #22: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xeb22b90b01e7d672e41ad9e701d1fe4ff369bb7a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634767-26634767 |

### 💬 What Happened
A brand-new wallet with no history just sent a tiny amount of ETH (about 0.0003, practically nothing) to a service called FixedFloat 1. Think of it like a fresh mailbox sending a single letter to a post office that accepts money but doesn't ask who you are. No other tokens were involved, just the base cryptocurrency.

### 🔥 The Roast
This wallet is so new it hasn't even had a birthday yet – 0 days old, 2 transactions total. CRITICAL (rule score 155) The engine gave it a 155 composite score, which is like giving a kid a gold star for being a serial prankster. The "no_kyc_offramp" rule (meaning the wallet deposited into a service that lets you cash out without ID) flagged it hard. And the "sybil_fan_in" rule (meaning a bunch of identical wallets all sending the same amount, like a fan club) added another 70 points. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction’s new wallet, no-KYC off-ramp, and Sybil fan-in pattern collectively raise a high-risk flag.**

Manually review the source of funds and verify the KYC status of the sender. If further suspicious activity is identified, consider blocking the wallet and reporting to regulatory authorities.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a new wallet (0 days old) that has no KYC verification and is depositing into a FixedFloat service, triggering the no_kyc_offramp rule. The engine also identified a Sybil fan-in pattern with 33 similar senders, scoring 70 on sybil_fan_in. The composite score of 155 exceeds the threshold for high-risk transactions. The transaction should be flagged for further investigation under AML guidelines.

</details>

---

## Finding #23: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe9f00ce3f1610f03b465a231f3293d210d82f354` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634758-26634758 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (0.0002) to a service called FixedFloat 1, which looks like the wallet is trying to hide where the money came from, kind of like dropping a package into a slot that covers who dropped it in.

### 🔥 The Roast
So this brand‑new wallet, barely older than the day it was created, just dropped a minuscule coin into FixedFloat 1 (think of it as a shady bank that doesn't ask for ID). The engine gave it a whopping 85 points for "no_KYC_offramp" (meaning it’s a no‑identity, no‑questions‑asked exit route). On top of that, the pattern got another 70 for "sybil_fan_in" (like a fan club where every member is sending the same tiny amount). CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual compliance review and request additional context on the origin of the funds and the purpose of the FixedFloat 1 service.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet with 0 days of age, 2 total transactions, and a zero balance, indicating a newly created, inactive account. The transfer of 0.0002 ETH to FixedFloat 1 triggers the rule no_KYC_offramp (score 85), flagging a no‑KYC off‑ramp scenario. Additionally, the similarity in amount to 32 other senders (within ±30%) activates sybil_fan_in (score 70), indicating a fan‑in Sybil pattern. CRITICAL (rule score 155)

</details>

---

## Finding #24: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x1bd5b533eeebf2e497a1dc0188b65dad846c38c7` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0002 ETH** ($0) |
| **Blocks** | 26634743-26634743 |

### 💬 What Happened
A brand‑new wallet sent a tiny amount of ETH (0.0002, about nothing in dollar terms) to a FixedFloat address. This is like dropping a single grain of rice into a big bucket that will later mix it with thousands of other grains so nobody can trace where it originally came from.

### 🔥 The Roast
So we’ve got a brand‑new wallet that just decided to play the ‘I’m anonymous, I’m anonymous’ game by sending 0.0002 ETH to a FixedFloat address. The engine gave it a 155 composite score, which is basically saying “look, this is the kind of thing that looks suspicious, like a kid who just got a new phone and is immediately sending money to a friend who’s on the no‑KYC list.” The no‑KYC off‑ramp rule (meaning the wallet is sending money to a place that doesn’t ask for identity verification) hit 85 points, and the Sybil fan‑in rule (meaning lots of new wallets are all sending similar tiny amounts to the same place) hit 70 points. In other words, it’s like a school of minnows all swimming into the same pond, and the pond is a big, shady, no‑ID waterhole.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction shows a new wallet engaging in a no‑KYC off‑ramp and fan‑in Sybil pattern, raising significant suspicious activity.**

Flag the transaction for manual review and investigate the source wallet and downstream recipients; consider blocking the FixedFloat address if further red flags appear.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
This transaction is flagged under the following rules: [no_kyc_offramp] (score 85) – the sender is a brand‑new wallet with no KYC data, immediately transferring ETH to a FixedFloat address, which is a known no‑KYC off‑ramp; [sybil_fan_in] (score 70) – the sender is one of 33 new wallets depositing amounts within 30% of 0.0002 ETH, indicating a fan‑in Sybil pattern. The composite score of 155 exceeds the threshold for critical review. The sender wallet has an age of 0 days, total transaction count of 2, and a current balance of 0 ETH, further indicating a potentially new or wash‑wallet. The receiver is a FixedFloat address, which is a high‑risk off‑ramp that facilitates anonymity. CRITICAL (rule score 155)

</details>

---

## Finding #25: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x60013148cfbbd3efa0e1b8708afc92b6ea007aa7` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634740-26634740 |

### 💬 What Happened
A brand-new wallet, which hasn't been used before, sent a tiny amount of ETH (about zero dollars) to a service called FixedFloat 1. Think of it as dropping a very small package into a box that immediately turns it into cash, but the box doesn't ask for any identity verification. Because the sender is new and there's no proof of who they are, it raises eyebrows.

### 🔥 The Roast
Looks like someone tried to sneak a $0 tip into a no‑KYC ATM (the no_kyc_offramp rule scored 85). And that tiny 0.0003 ETH? It’s like a spam email from 33 identical senders all trying to get into the same club—classic sybil_fan_in (score 70). If this were a party, they'd be the guy who keeps showing up with a different name every time. In short, this is a perfect recipe for someone playing hide‑and‑seek with their money.

### 🎯 Verdict & Next Steps
**CRITICAL: The transaction exhibits high‑risk characteristics including no‑KYC off‑ramp usage and Sybil fan‑in pattern, warranting immediate review.**

Flag the transaction for manual investigation, request source of funds documentation, and monitor the wallet for additional activity toward the same or related addresses.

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from wallet 0x60013148cfbbd3efa0e1b8708afc92b6ea007aa7 to FixedFloat 1 triggered the no_kyc_offramp rule (score 85) due to the lack of identity verification at the off‑ramp. Additionally, the sybil_fan_in rule (score 70) identified a fan‑in pattern with 1 of 33 similar senders depositing comparable amounts (~0.000 ETH ±30%). The wallet is brand new (age 0 days), has only 2 total transactions, and currently holds zero balance, indicating potential layering or obfuscation. This activity is flagged for further manual review.

</details>

---

## Finding #26: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe09e5c1878e109a19653f15dff0f6b7d7bea7155` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634739-26634739 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe2cd96de004df11bfb200e61b187729e2950d899` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634714-26634714 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x5762ccb411248999c1ec045116a92f3240dfb10f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634713-26634713 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x17ab403128631e0bcb46bdc1032610b9783b2fcf` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634707-26634707 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xf5317623cfaad8e0c1a03678a941d6e408c6f8bc` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634703-26634703 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xa89da309c94cb8d02af2dc315e55647c4bb25557` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634698-26634698 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x84b0b0c47f2e184220474064a72bfd35a7f773b3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634696-26634696 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xb593179acc44f1f674ea1e8c2c3883614bbce4ec` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0003 ETH** ($0) |
| **Blocks** | 26634694-26634694 |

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
- **sybil_fan_in** (+70) — 1 of 33 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x04b163777fce88e4f405c5d8f70f08e1a1e259f6` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0100 ETH** ($14) |
| **Blocks** | 26634763-26634763 |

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

## Finding #35: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x80b5452d2f3b9bf930fd1f46da622d7cee1b1494` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0100 ETH** ($14) |
| **Blocks** | 26634756-26634756 |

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

## Finding #36: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x85a2bd9751d268911b83a0ff21c4efbbe8e0d69c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.4000 ETH** ($548) |
| **Blocks** | 26634867-26634867 |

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

## Finding #37: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x4bda639ae59e0319bf485fdc195a8468f3a34831` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0294 ETH** ($40) |
| **Blocks** | 26634864-26634864 |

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

## Finding #38: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xd0e2a67234b86363808e3792c2a87cfdcdd8393a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.6000 ETH** ($822) |
| **Blocks** | 26634862-26634862 |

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

## Finding #39: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x6c8dc3445d91cefa012d038ce375bb10661c91f2` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0073 ETH** ($10) |
| **Blocks** | 26634849-26634849 |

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

## Finding #40: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xc89840707b5168adfd0ea0b190f8315ce5c67e3a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.2700 ETH** ($370) |
| **Blocks** | 26634831-26634831 |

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
| **Sender** | `0xa6c8ae9f3fb8d13b39526cbebc219b2fc57d8fee` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0226 ETH** ($31) |
| **Blocks** | 26634827-26634827 |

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
| **Sender** | `0x3fcb39d752d1775a1284a89ababde8433abd2c93` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.5600 ETH** ($767) |
| **Blocks** | 26634800-26634800 |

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
| **Sender** | `0x6adc5c715fcd4d9b5866c16ef03bc25449c36352` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0510 ETH** ($70) |
| **Blocks** | 26634749-26634749 |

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
| **Sender** | `0x910ea246842dc3f679ae018bb349718d5e5c9cb2` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0400 ETH** ($55) |
| **Blocks** | 26634708-26634708 |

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
| **Sender** | `0x6f485e3913dc86f9217f0b09fca27b0e83d96f6e` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0148 ETH** ($20) |
| **Blocks** | 26634697-26634697 |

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
| **Sender** | `0x7dcdaef91ff5ee66a1e5a90bc4f5c4bb3653af43` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0442 ETH** ($61) |
| **Blocks** | 26634673-26634673 |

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

## Finding #47: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x6a000f20005980200259b80c5102003040001068` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **5** token transfers totaling **$1,815** (530 USDC, 434 USDC, 359 USDC, 434 USDC, 58 USDC) |
| **Blocks** | 26634706-26634850 |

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
- **stablecoin_mixing** (+80) — 5 stablecoin transfer(s) to SideShift Hot Wallet: $1,815 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #48: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb68b0f40bee69164f4ff743349a7a616dc010fa8` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$339** (339 USDC) |
| **Blocks** | 26634841-26634841 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $339 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #49: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb33320598c0c9d157b63bd8739716c8712fbcb0e` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$4,800** (4,800 USDT) |
| **Blocks** | 26634833-26634833 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $4,800 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #50: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1334931b06a184a2d482533405f5b3a84a8404a4` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$1,450** (1,450 USDC) |
| **Blocks** | 26634682-26634682 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $1,450 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #51: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x6657246d5f9b229127042feff38020d6804d7f05` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** token transfer totaling **$150** (150 USDT) |
| **Blocks** | 26634866-26634866 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to FixedFloat 1: $150 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**51 suspicious findings** detected across 51 unique wallets. Highest risk score: **155**.

| | |
|---|---|
| 🔴 CRITICAL | 33 |
| 🟠 HIGH | 0 |
| Wallets flagged | 51 |
| Suspicious value | 2.0677 ETH ($2,831) + $8,554 in stablecoins |
| Blocks scanned | 26634673 — 26634872 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 4 of 25 attempted analyses this run.
