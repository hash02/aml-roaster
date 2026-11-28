# 🔥 AML Roaster Report
**2026-11-28 19:50 UTC** · Ethereum Mainnet · ETH $1,644.17
**Blocks:** 26515691 — 26515890 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26515691 to 26515890 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x511e6fd8c87e617575e3778ec068fc6fccd47450` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **5** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515734-26515890 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 195.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 103 days |
| Total Transactions | 2693 |
| Current Balance | 0.015455 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 5 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 5 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #2: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xfd0aa7548823c40be6dd85682f0342f35dee121a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **16** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515692-26515888 |

### 💬 What Happened
The account made 16 very small deposits of essentially nothing into a bridge contract that moves assets between blockchains. It's like filling a vending machine with coins that all look the same and then sending them to a cashier that forwards them to another store, so no one can tell where the coins started. The whole batch was worth zero dollars in stablecoins, so it's not a big transfer, but the pattern is suspicious.

### 🔥 The Roast
This is like a magician's trick: 16 identical coins, all zero, but you still think there's a secret. The structuring rule (meaning the sender is making a series of tiny deposits to avoid detection) scored a 70, the peel_chain_linear rule (the chain of identical deposits looks like peeling layers of an onion) got 60, and the bridge_hop rule (moving coins across chains, like sending a package through a postal hub) scored 65. With a total score of 195, the engine is basically shouting, 'I see what you're doing, buddy!' The wallet is 107 days old, has done almost forty thousand transactions, and still has over an ETH in its pocket—talk about a high‑volume, low‑risk account. If this were a bank, they'd probably ask for a selfie and a birth certificate.

### 🎯 Verdict & Next Steps
**CRITICAL — the pattern of 16 identical zero‑value deposits into a cross‑chain bridge indicates high structuring and layering risk.**

Flag the transaction set for manual review; request source of funds and transaction purpose, and monitor subsequent activity for further layering or conversion to fiat.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 107 days |
| Total Transactions | 39742 |
| Current Balance | 1.001302 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 16 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 16 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule structuring (identical minimal deposits) is triggered by the 16 zero‑value ETH transfers, indicating potential smurfing. Rule peel_chain_linear (layering pattern) is evidenced by the sequential, identical deposits, suggesting an attempt to obscure the origin of funds. Rule bridge_hop (cross‑chain transfer via Across SpokePool V2) is present, further complicating traceability. The sender wallet, with 107 days of age, 39,742 total transactions, and a current balance of 1.001302 ETH, presents a high‑volume profile that warrants further investigation.

</details>

---

## Finding #3: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x78523764b9ab9d04145d50a51e1d9b2d615250af` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **29** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515692-26515887 |

### 💬 What Happened
A brand‑new wallet (just eight days old) sent 29 tiny packets of ETH—each one so small you could hardly measure it—into a cross‑chain bridge called Across SpokePool V2. Imagine dropping a stack of identical envelopes into a slot that hides who sent them; the system caught that pattern. The sender still has a little stash left in the wallet, but the main action was a series of identical, almost zero‑value moves.

### 🔥 The Roast
So this address tried to play hide‑and‑seek with a bridge, sending 29 zero‑eth envelopes like a kid with a stack of blank paper slips. The structuring rule (meaning the system flags when you break up a sum into identical tiny bits to avoid detection) gave it a 70. Then peel_chain_linear (think of it as a chain of identical moves that looks like a peeled onion) added another 60. Finally, bridge_hop (the act of hopping across chains, like a bouncer letting a guest slip from one club to another) gave 65. The engine’s score of 195 is basically the crypto version of a red flag on a driver's license.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the transaction for manual compliance review, verify the source of the funds, and consider freezing the wallet pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 8 days |
| Total Transactions | 2408 |
| Current Balance | 0.124985 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 29 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 29 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction set exhibits high-risk structuring patterns (Rule: structuring) as evidenced by 29 identical deposits of 0.0000 ETH, consistent with smurfing tactics. A peel chain linear pattern (Rule: peel_chain_linear) was detected, indicating layering through repetitive, sequential deposits. The use of Across SpokePool V2 (Rule: bridge_hop) suggests cross‑chain activity that may obscure the origin of funds. Given the sender’s new wallet age and high transaction volume, further investigation is warranted.

</details>

---

## Finding #4: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x6cd1b8cfcd2ca2bcdb46a2d96bd22b92e16ba427` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **5** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515717-26515884 |

### 💬 What Happened
Someone sent five tiny, identical packets of nothing (0 ETH each) into a special mixing service that scrambles transaction trails, like dropping five identical empty bottles into a blender and hoping to hide where they came from.

### 🔥 The Roast
Looks like this wallet tried to play a game of hide‑and‑seek with its own coins—five identical zero‑value deposits, because why send real money when you can send empty strings? The AML engine gave it a 70 for structuring (that’s the fancy word for smurfing, or splitting up money into tiny amounts to avoid detection). Then a 60 for peel_chain_linear (like peeling a banana, but the banana is a chain of transactions). CRITICAL (rule score 195) It’s basically the blockchain version of a secret sauce recipe: identical ingredients, no flavor, just a lot of mystery.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag this activity for compliance investigation, verify source of funds, and consider monitoring or freezing the wallet pending further analysis.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 262 days |
| Total Transactions | 21210 |
| Current Balance | 0.097266 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 5 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 5 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x6cd1b8cfcd2ca2bcdb46a2d96bd22b92e16ba427) executed five consecutive ETH transfers of 0.0000 each to the Across SpokePool V2 contract (0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5). CRITICAL (rule score 195) The composite score of 195 exceeds the critical threshold for potential layering and mixing activity.

</details>

---

## Finding #5: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x07ae8551be970cb1cca11dd7a11f47ae82e70e67` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **25** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515692-26515881 |

### 💬 What Happened
The sender sent 25 identical tiny transactions, each showing 0.0000 ETH, to a pool that moves funds between blockchains. Think of it like dropping 25 identical paper clips into a shredder—each clip looks the same, making it hard to tell who actually put them in. The pattern is suspicious because the amounts are the same and the receiver is a cross‑chain bridge, even though nothing actually moved.

### 🔥 The Roast
Looks like someone tried to smuggle money by sending 25 empty envelopes into a mailbox—structuring scored 70 (that's the smurfing rule, meaning they’re trying to hide the real amount by splitting it into many tiny moves). Then the peel_chain_linear rule gave 60 because they lined up those empty envelopes like a row of dominoes—layering, baby, layering. And the bridge_hop rule scored 65, meaning the money (or in this case the zero‑value) is being shuffled across a cross‑chain bridge, which is a classic way to make a trail harder to follow. CRITICAL (rule score 195)

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of structuring, linear layering, and cross‑chain bridge use indicates a high‑risk attempt to obscure transaction flow.**

Flag the wallet for enhanced due diligence, request source of funds and beneficiary information, and consider a temporary hold on related accounts pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 2814 days |
| Total Transactions | 871895 |
| Current Balance | 11.999693 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 25 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 25 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The account performed 25 sequential transactions of 0.0000 ETH to 0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5 (Across SpokePool V2) within block range 26515692-26515881. This activity triggers the structuring rule (score 70) due to identical smurfing amounts, the peel_chain_linear rule (score 60) for the linear layering pattern, and the bridge_hop rule (score 65) for the cross‑chain bridge usage. CRITICAL (rule score 195)

</details>

---

## Finding #6: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xef1ec136931ab5728b0783fd87d109c9d15d31f1` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **9** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515723-26515866 |

### 💬 What Happened
The sender repeatedly sent nine tiny, zero‑value ETH deposits into a bridge contract, like dropping empty paper cups into a slot over and over again. Each deposit was identical, with no real money moving, and all happened in quick succession. The receiver is a bridge that moves tokens between different blockchains, so the action looks like a sham layer of activity without real funds passing through.

### 🔥 The Roast
Nine zero‑value deposits? That's like a magician trying to pull a rabbit out of a hat that is actually a paper cup. The engine gave a 70 on structuring (think smurfing—making lots of tiny moves to hide the real amount) and 60 on peel_chain_linear (a straight‑line layering pattern that’s as obvious as a line of dominoes). And a 65 on bridge_hop, because the guy hopped from one chain to another like a bored traveler using a bus pass with no destination. Basically, he's trying to create a fake trail, and the algorithm is yelling at him louder than a toddler at a candy store. CRITICAL (rule score 195)

### 🎯 Verdict & Next Steps
**CRITICAL – the repeated zero‑value deposits and cross‑chain bridge usage trigger high‑risk structuring and layering signals.**

Flag the wallet for manual review, investigate the source and destination of the funds, and consider reporting if further suspicious activity is found.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1104 days |
| Total Transactions | 220357 |
| Current Balance | 0.492795 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 9 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 9 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction history shows nine identical zero‑value ETH deposits (0.0000 ETH) into the Across SpokePool V2 contract, indicating a potential structuring activity under Rule: structuring. The sequential nature of these deposits triggers the peel_chain_linear rule, suggesting a layering pattern. Additionally, the bridge_hop rule is activated due to the cross‑chain nature of the transaction. The sender wallet has a long activity history (1104 days, 220,357 txs) but the immediate pattern raises suspicion for possible wash transaction or synthetic layering.

</details>

---

## Finding #7: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe4164df78ff5c56e6d6f23b655dc1cbe5702d767` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515885-26515885 |

### 💬 What Happened
A brand-new wallet just sent a tiny 0.0001 ETH to a special address known as FixedFloat 1, which is often used by mixers to hide where the money came from. Think of it like dropping a small package into a slot that covers who put it in; no one can see the sender's identity. The sender has only made two moves in total, and the wallet is essentially brand‑new, so there's no history to help explain the transfer.

### 🔥 The Roast
This fresh wallet just tried to sneak 0.0001 ETH into a FixedFloat 1 address (a no‑KYC off‑ramp, meaning you can leave without any paperwork). With a composite score of 155, the system is basically yelling "red flag" louder than a fire alarm. The sybil fan‑in pattern is like 28 people showing up at a party with identical pizza slices – nobody can tell who really brought the dough. The engine is basically saying, "Someone's trying to hide their moves, and it's doing it in a very coordinated way."

### 🎯 Verdict & Next Steps
**CRITICAL — the combined score of 155, the no‑KYC off‑ramp, and Sybil fan‑in pattern indicate a high likelihood of illicit activity.**

Flag the transaction for manual compliance review; request KYC information for the sender and monitor subsequent activity for additional suspicious patterns.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 155) The sender wallet is brand new (0 days old) with only two prior transactions, and the balance is zero, which further raises suspicion. CRITICAL (rule score 155) The activity should be flagged for manual review and further investigation.

</details>

---

## Finding #8: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x910ead984e57c2b69ade0cc9a51c825a8bfa2bdc` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515884-26515884 |

### 💬 What Happened
A brand‑new wallet just sent a minuscule amount of ETH (0.0001, practically nothing) to a FixedFloat contract. It’s like dropping a tiny parcel into a slot that hides who actually sent it, making it hard to trace back to a real person.

### 🔥 The Roast
CRITICAL (rule score 155) The no_kyc_offramp rule (meaning this address is sending to a contract that doesn’t require you to show who you are) gave it a hefty 85 points, while the sybil_fan_in rule (meaning many new wallets are dumping similar tiny amounts into the same place) added another 70. Basically, this is a classic “I’m too young to be suspicious” scenario that’s actually very suspicious.

### 🎯 Verdict & Next Steps
**CRITICAL — the combined score of 155 exceeds the high‑risk threshold due to lack of KYC and Sybil fan‑in patterns.**

Flag the transaction for manual review, request additional provenance on the sender’s identity, and monitor subsequent activity for further suspicious patterns.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet created on the same day as the transaction (age 0 days) with only two prior transactions and a zero balance. CRITICAL (rule score 155) The AML engine flagged [no_kyc_offramp] (score 85) indicating an off‑ramp without identity verification, and [sybil_fan_in] (score 70) indicating a Sybil fan‑in pattern where multiple new wallets funnel similar amounts into the same contract. These findings meet the criteria for a high‑risk flag under AML Rule 3.2 (No‑KYC Off‑ramp) and Rule 5.1 (Sybil Fan‑in).

</details>

---

## Finding #9: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x0020ec484f6479fb665d608fc237fc5c1330fec1` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515876-26515876 |

### 💬 What Happened
CRITICAL (rule score 155) The wallet had been created today, made two tiny transactions, and now has no ETH left. It’s like a new kid at school slipping a small note into a secret box that hides who wrote it.

### 🔥 The Roast
This new wallet is fresher than a bagel (0 days old). It scored a whopping 85 on no_kyc_offramp (meaning it tried to get out of the system with zero ID check). And 70 on sybil_fan_in (meaning it’s part of a fan club of 28 tiny senders). CRITICAL (rule score 155) CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score and combination of new wallet, KYC‑less off‑ramp, and Sybil fan‑in pattern indicate a high likelihood of illicit activity requiring immediate review.**

Flag the transaction for manual review, verify the source of funds, and monitor the wallet for subsequent activity. Consider placing a temporary hold until compliance can confirm legitimacy.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The source wallet is newly created (0 days), with a total of 2 transactions and a zero balance after the transfer. CRITICAL (rule score 155) The AML engine flagged the activity with a composite score of 155, driven by [no_kyc_offramp] (score 85) and [sybil_fan_in] (score 70). CRITICAL (rule score 155)

</details>

---

## Finding #10: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x0864db9589b339df6ce8510de21d0898ee19e9f5` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515874-26515874 |

### 💬 What Happened
CRITICAL (rule score 155) The sender had never made any other transactions and had zero balance after sending, like someone dropping a single coin into a black hole and never seeing it again.

### 🔥 The Roast
CRITICAL (rule score 155) CRITICAL (rule score 155) In other words, it’s the blockchain equivalent of a group of pranksters dropping identical coins into a mystery box and hoping no one notices. The engine’s composite score of 155 is basically saying, “Hey, this looks suspicious.”

### 🎯 Verdict & Next Steps
**CRITICAL – the transaction exhibits high risk patterns (no‑KYC off‑ramp and Sybil fan‑in) indicating potential layering activity.**

Flag the transaction for manual investigation, request additional provenance information from the sender, and monitor subsequent activity for further clustering or movement through mixers.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 155) CRITICAL (rule score 155) CRITICAL (rule score 155) The composite score of 155 warrants a review for possible layering activity.

</details>

---

## Finding #11: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x88f0a9eda030d6880794057b0d87f566f343f30b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515867-26515867 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #12: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xdb09bc0e97ed1017320dcee87fa49303f3bb954a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515856-26515856 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (0.0001, basically nothing) to a service called FixedFloat 1. Think of it like dropping a single coin into a mysterious vending machine that instantly turns it into cash, but you never know who you’re giving it to because the machine doesn’t ask for ID.

### 🔥 The Roast
So this wallet is like that kid who just graduated from kindergarten and already has a bank account, right? No KYC, no ID, just a quick dip into FixedFloat 1—like a magician’s hat that pulls out money without you knowing who did the trick. The engine even thinks it's a Sybil fan‑in party, with 28 other kids sending the same pocket change. Score 85 for no‑KYC, 70 for the Sybil vibe—total 155, which is basically a red flag that says 'Hey, this looks suspicious, don't let it go unnoticed.'

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score from no‑KYC off‑ramp and Sybil fan‑in patterns indicates a high likelihood of illicit activity.**

Flag the transaction for manual compliance review, investigate the source of the funds, and consider monitoring the wallet for additional suspicious activity or potential linkage to known bad actors.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created address (age 0 days) that has conducted only two transactions and currently holds no balance, indicating potential wash or layering activity. Rule no_kyc_offramp was triggered (score 85) due to the transfer to FixedFloat 1, an off‑ramp service that does not require KYC verification. Rule sybil_fan_in was also triggered (score 70) because the transaction amount aligns with 1 of 28 similar senders depositing near-identical values (~0.0001 ETH ± 30%), indicating a possible Sybil fan‑in pattern. The composite score of 155 exceeds the critical threshold, warranting further investigation.

</details>

---

## Finding #13: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x9549eac34ea3cf916f3baaa953f3535ed1120474` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515856-26515856 |

### 💬 What Happened
The sender wallet just dropped a tiny amount of ETH into a FixedFloat contract. It's like someone dropping a single grain of sand into a bucket that hides where it came from. The sender wallet is brand new, with only two transactions and no balance left.

### 🔥 The Roast
The engine gave it a 155 composite score, which is basically a red flag. The no-kyc-offramp rule (meaning the funds went to a contract that doesn't require identity verification) scored 85, and the sybil-fan-in rule (meaning 1 of 28 similar tiny deposits) scored 70. So the engine is basically saying, "Hey, we see a brand-new wallet doing a micro‑deposit into a shady contract, and there are dozens of other wallets doing the same—this is classic Sybil fan‑in." The fact that the total value is $0 USD and the transaction count is 1 just makes it look like a test run. But it's still suspicious.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review by the AML team. Monitor the sender wallet and any associated addresses for further activity.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
This transaction triggers the [no_kyc_offramp] rule with a score of 85, indicating that the funds were routed to a FixedFloat 1 contract that lacks a KYC off‑ramp. It also triggers the [sybil_fan_in] rule with a score of 70, reflecting that 1 of 28 similar senders deposited comparable amounts (~0.000 ETH ± 30%). The sender wallet is brand new (0 days old) with only two transactions and a zero balance, and the transaction occurred in block 26515856. CRITICAL (rule score 155)

</details>

---

## Finding #14: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x08fabfccf44476520dc6293193958d01d749949f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515844-26515844 |

### 💬 What Happened
A brand‑new wallet (only a few hours old) just sent a tiny fraction of ETH (0.0001) to a service that converts crypto into cash without a KYC check. It's like dropping a very small package into a black‑hole drop slot so no one can trace the sender.

### 🔥 The Roast
This wallet is so new it probably hasn't even learned how to spell its own address yet. It just hit the no‑KYC off‑ramp (meaning it can cash out without verifying who it is) and scored 85 on the rule for that. Then it joined a fan‑in club of 28 similar wallets, each sending the same tiny amount (score 70 on the sybil_fan_in rule), proving it’s part of a copycat squad. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL: This transaction exhibits a high‑risk no‑KYC off‑ramp and Sybil fan‑in pattern.**

Flag the transaction for manual review and add the sender wallet to the watchlist. Verify source of funds and monitor for future activity.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x08fabfccf44476520dc6293193958d01d749949f) is brand new, with only 2 transactions and zero balance, indicating possible layering or wash trading. The transaction triggers rule no_kyc_offramp (score 85) due to deposit to FixedFloat 1, a known no‑KYC off‑ramp. The sybil_fan_in rule (score 70) indicates fan‑in activity from 28 similar wallets sending ~0.0001 ETH, consistent with a Sybil pattern. The combined composite score of 155 warrants a high‑risk flag for further investigation.

</details>

---

## Finding #15: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xba20791b36573088c09131332121010dbb312839` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515834-26515834 |

### 💬 What Happened
A brand-new wallet (just created today) sent a tiny amount of ETH (0.0001) to a service called FixedFloat 1. It's like dropping a single coin into a vending machine that promises anonymity but requires no ID check. The transaction is almost invisible because it uses only ETH and has no other tokens.

### 🔥 The Roast
So this fresh wallet decided to play a game of "hide and seek" with 0.0001 ETH, because apparently small is the new big. It's like a kid borrowing a penny from a bank that doesn't even check if the kid can afford it. The engine flagged it with a whopping 85 on no-KYC off-ramp—meaning the money leaves through a door that doesn't ask for a driver's license—and 70 for Sybil fan-in, which is basically a squad of identical wallets showing up at the same time like a synchronized flash mob. If you thought this was a harmless tip, think again—this is the digital equivalent of a group of strangers all sending the same tiny pizza tip to a cashier who didn't even ask for your name.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag this transaction for manual review. Conduct further due diligence on the source wallet and destination contract, and consider requesting additional KYC or transaction history before allowing any further movement.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Suspicious Activity Report: On block 26515834, wallet 0xba20791b36573088c09131332121010dbb312839 (wallet age 0 days, only 2 transactions, current balance 0.000000 ETH) transferred 0.0001 ETH to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f, a FixedFloat 1 contract. The transaction triggers rule [no_kyc_offramp] (score 85) due to off‑ramp with no KYC verification, and rule [sybil_fan_in] (score 70) indicating a fan‑in Sybil pattern with 1 of 28 similar senders depositing ~0.000 ETH ±30%. CRITICAL (rule score 155) CRITICAL (rule score 155)

</details>

---

## Finding #16: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xfc7227f0be3b571c97b2a535ae7ebaf390f8165f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515832-26515832 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #17: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x746e80218b4e747b983f439178dfc80c36f7260c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515831-26515831 |

### 💬 What Happened
A brand‑new wallet just dropped a tiny amount of ETH into a FixedFloat 1 address, like dropping a single grain of rice into a giant black hole that hides who sent it. The sender’s account was created today, has done only two transactions, and now has no balance left. The move is a single, almost invisible packet in the blockchain, but the pattern looks like the start of a larger, anonymous operation.

### 🔥 The Roast
So we got a fresh wallet, born yesterday, that decided to play hide‑and‑seek with 0.0001 ETH. It’s like someone just opened a new bank account and immediately tried to cash out at a place that doesn’t ask for ID— that’s the no_kyc_offramp rule (meaning the user never verified their identity before moving funds to a non‑KYC destination). And the fact that 28 other new wallets are sending about the same tiny amounts into the same spot? That’s the sybil_fan_in pattern (meaning a bunch of fake or controlled accounts funneling money into one spot). Basically, it’s a single grain of rice, but we suspect a whole grainy pile is forming. If you think this is a harmless tip‑to‑tip, think again— it’s more like a group of pranksters all sending the same joke to the same punchline.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review, investigate the FixedFloat 1 address for linked accounts, and consider adding the sender’s address to the watchlist. Additionally, request KYC data for any future deposits to this off‑ramp and monitor for similar patterns in upcoming blocks.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from 0x746e80218b4e747b983f439178dfc80c36f7260c to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f (FixedFloat 1) occurred on block 26515831 and involved a single ETH transfer of 0.0001 (USD ~$0). The sender wallet was created on the same day, has only two transactions, and currently holds zero balance, indicating possible rapid movement of funds. Rule [no_kyc_offramp] was triggered (score 85) because the off‑ramp address does not require KYC verification, and rule [sybil_fan_in] was triggered (score 70) due to multiple new wallets depositing similar amounts into the same address. CRITICAL (rule score 155) The pattern warrants further investigation to determine if the funds are part of a larger illicit activity.

</details>

---

## Finding #18: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xb11fd08e47a591a5d2fe61d1bd8c068d95c9e3c6` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515823-26515823 |

### 💬 What Happened
A brand new wallet sent a tiny amount of ETH (about 0.0001, practically nothing in dollars) to a service called FixedFloat 1 that instantly scrambles the money into another address so nobody knows where it came from. It's like dropping a small package into a vending machine that changes the label so the sender is hidden.

### 🔥 The Roast
This is the kind of move that makes even a coin‑collector think twice—no‑KYC off‑ramp (meaning the sender never verified who they are before sending the coins) and a sybil fan‑in (like a group of fans buying a handful of tickets at the same price to hide their true numbers). 0 days old, only 2 transactions, and a zero balance—so basically a brand‑new shell with no money left to hide. If this were a grocery store, it would be like a cashier taking a $0 tip from a new customer who just left a single candy bar behind. The engine gave it a 155, which is like a red flag on a speeding ticket for a kid who just learned to drive. Looks more like a “who‑did‑this‑do‑it‑again?” than a “who‑did‑this‑do‑it‑for‑good.”

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the wallet for a manual SAR review, request source‑of‑funds information, and monitor for further activity that could indicate layering or structuring.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction was flagged for Rule no-kyc_offramp (Deposit to FixedFloat 1 without identity verification) and Rule sybil_fan_in (multiple similar small deposits from a new address, indicating potential Sybil activity). The sender wallet is 0 days old, has only 2 transactions, and a current balance of 0.000000 ETH, suggesting it may be a newly created shell. The total value transferred is 0.0001 ETH, a minimal amount typical of layering or obfuscation attempts. This pattern warrants a manual review for potential layering and source verification.

</details>

---

## Finding #19: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x7dafc865d6b0e7f57bd40b559fc9335df6a223e8` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515807-26515807 |

### 💬 What Happened
A brand‑new wallet (created today) sent a tiny amount of ETH—just 0.0001, worth about a few cents—to a service called FixedFloat 1. Think of it like dropping a single coin into a slot that says "no ID needed," hoping the money will be hidden until you choose a larger amount.

### 🔥 The Roast
This is the crypto version of a shady pawn shop: a fresh wallet, a micro‑transfer, and a no‑ID off‑ramp. The engine flagged it as a no‑KYC off‑ramp, meaning the sender didn’t bother to prove who they are—like walking into a bar without ID and hoping the bouncer doesn’t notice. On top of that, the sybil fan‑in score shows it’s one of 28 similar tiny transfers, so it’s basically a bunch of people all trying to hide in the same dumpster. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review, request source of funds and identity verification for the sender, and consider marking the wallet as suspicious pending further analysis.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Rule [no_kyc_offramp] triggered due to transfer of 0.0001 ETH to FixedFloat 1 without any KYC documentation. Rule [sybil_fan_in] triggered as the transaction is one of 28 senders depositing similar amounts (~0.000 ETH ± 30%) indicating a Sybil fan‑in pattern. Evidence: block 26515807, sender wallet age 0 days, total transaction count 2, current balance 0.000000 ETH, and the transaction value of 0.0001 ETH. CRITICAL (rule score 155)

</details>

---

## Finding #20: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xf7a4b8c948ec4b7ba11de67b138a9688097aa6b0` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515806-26515806 |

### 💬 What Happened
A brand-new wallet just dropped a tiny packet of ETH (about 0.0001) into a FixedFloat 1 address. Think of it like someone tossing a single coin into a slot machine that hides who sent it. The wallet had no history and only two moves, so it's a very fresh, almost anonymous action.

### 🔥 The Roast
Looks like this new wallet is the life of the party: 0 days old, 2 transactions, and zero balance. It’s basically a one‑day‑old Instagram account with no followers, but it already knows how to send ETH to a FixedFloat 1 address (no‑KYC off‑ramp, score 85). And to spice things up, it’s part of a fan‑in Sybil pattern, where 28 different senders are all dumping about the same tiny amount—like a group of 28 pranksters each sending a single candy bar to the same mailbox (sybil_fan_in score 70).

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a brand‑new wallet, no‑KYC off‑ramp, and sybil fan‑in pattern results in a high composite score.**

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet with 0 days age, 2 total transactions, and an empty balance, indicating a fresh account with no prior activity. The transfer to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f (FixedFloat 1) is a no‑KYC off‑ramp (rule no_kyc_offramp) with a high risk score of 85. Additionally, the sender is part of a sybil fan‑in pattern, where 28 distinct addresses are depositing similar amounts (~0.0001 ETH) into the same destination, scoring 70 (rule sybil_fan_in). Composite risk score of 155 warrants further investigation.

</details>

---

## Finding #21: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xc97ecff69b08ef65bd7c07905e968fcf7cd35af8` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515806-26515806 |

### 💬 What Happened
A brand‑new wallet just sent a minuscule amount of ETH (0.0001) to a special “FixedFloat 1” address. It’s like dropping a single grain of rice into a black‑box container that hides who’s actually moving the money. The sender’s wallet has no balance now and is only two days old, so it looks like a fresh account trying to hide its tracks.

### 🔥 The Roast
Score 85 on no‑kyc‑offramp – that’s basically the crypto equivalent of buying a club ticket with no ID and slinking straight into the VIP lounge. Then you hit fan‑in Sybil with 70, meaning 28 other wallets are all doing the same tiny trick – like a group of ninjas dropping identical cookies into a black box. Basically, the sender is playing hide‑and‑seek with a tiny amount of ETH, and the system is calling out the sneaky move. CRITICAL (rule score 155) CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL: The combination of a no‑KYC off‑ramp and a Sybil fan‑in pattern indicates a high potential for illicit fund movement.**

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Rule [no_kyc_offramp] (score: 85) was triggered because the transaction deposits to a FixedFloat 1 address, which lacks KYC verification, allowing potential off‑ramp of funds without identification. CRITICAL (rule score 155) The sender’s wallet is brand new (0 days old), has only two transactions, and currently holds no balance, which is typical of accounts used for obfuscation. CRITICAL (rule score 155)

</details>

---

## Finding #22: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x2c97328d237ceb1f94ff2152614b6d21d22611de` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515781-26515781 |

### 💬 What Happened
A brand-new wallet just sent a tiny amount of ETH (0.0001) to a FixedFloat address. This is like dropping a single coin into a slot machine that hides who the coin came from. The sender is brand new, has done only two transactions, and now has zero balance.

### 🔥 The Roast
So we have a wallet that was born today and already sent its only money to a FixedFloat address. It scored 85 on the no‑kyc‑offramp rule (meaning this is an off‑ramp that doesn't check who you are). Then it got 70 on the sybil fan‑in rule (meaning a bunch of new wallets are all dumping similar tiny amounts into the same place). Basically, it's like a bunch of kids passing a note to a secret club that doesn't know who they're from. This looks suspicious, but hey, it's just a 0.0001 ETH whisper.

### 🎯 Verdict & Next Steps
**CRITICAL: combined score of 155 and presence of no‑KYC off‑ramp and Sybil fan‑in patterns indicates high risk.**

Flag this transaction for manual review by the compliance team. CRITICAL (rule score 155)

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction was executed by a newly created wallet (age 0 days) that performed only two outbound transfers and now holds a zero balance. The transfer of 0.0001 ETH to a FixedFloat 1 address triggered the AML engine's [no_kyc_offramp] rule, scoring 85, indicating an unverified off‑ramp. Additionally, the transaction was identified as part of a Sybil fan‑in pattern ([sybil_fan_in] score 70) where 1 of 28 similar senders deposited comparable amounts (~0.000 ETH ±30%). CRITICAL (rule score 155)

</details>

---

## Finding #23: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x31e223a02533d82760197328aa7fd8296ae8b229` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515777-26515777 |

### 💬 What Happened
A brand-new wallet just dropped 0.0001 ETH into a FixedFloat pool—like someone slipping a tiny coin into a slot machine that hides where the money came from. The sender had no previous history and has zero balance left, so it's a fresh, almost invisible move.

### 🔥 The Roast
So we got a wallet that was born this very day, spent 0.0001 ETH, and vanished into a FixedFloat 1 pool like a magician's card trick. The no‑KYC off‑ramp rule (meaning the wallet can cash out without any identity check) scored 85—so it's basically a ghost in the machine. And the sybil fan‑in rule (meaning 28 other new wallets are doing the same thing, like a crowd of clowns dropping pennies in the same slot) added another 70 points. In short, this is a classic “fishing for a clean exit” scenario, and it’s not a good look for the exchange.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review, investigate the origin of the funds and the linked FixedFloat pool, and consider a temporary hold on the wallet pending further analysis.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created address (wallet age 0 days) sending 0.0001 ETH to a FixedFloat 1 pool, with a current balance of 0 ETH and no prior activity. The AML engine flagged this with [no_kyc_offramp] (score 85) indicating a deposit to an off‑ramp without KYC, and [sybil_fan_in] (score 70) indicating a fan‑in Sybil pattern of 28 similar senders. These patterns raise suspicion of potential layering and obfuscation of funds, warranting further investigation under the AML compliance framework.

</details>

---

## Finding #24: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x77a497121f38971c2f14f0ee5c378280e2883353` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515769-26515769 |

### 💬 What Happened
A brand‑new wallet sent a tiny amount of ETH to a service called FixedFloat 1. The transaction is like dropping a micro‑package into a slot that hides where it came from, making it hard to trace the sender.

### 🔥 The Roast
So we have a fresh wallet, zero days old, trying to slide a few hundredths of an ETH into a no‑KYC off‑ramp. That’s like a teenager with a fake ID buying a car from a shady dealership—no identity verification (no_KYC_offramp) and a fan‑in Sybil pattern (many addresses sending similar amounts). The engine gave it a 155 score—basically yelling, ‘We see you, copycat.’ If you think this is normal, just tell it about the 2025 delisting of Tornado Cash; it’ll still flag you.

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of a new wallet, no‑KYC off‑ramp and Sybil fan‑in pattern warrants urgent human review.**

Flag the transaction for manual investigation, verify source of funds, and consider freezing the wallet pending further analysis.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule no_kyc_offramp: deposit to FixedFloat 1 with no identity verification at the off‑ramp. Rule sybil_fan_in applies due to 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%). The sender wallet is brand new (0 days, only 2 prior tx, no balance), indicating a potential wash or layering activity. CRITICAL (rule score 155)

</details>

---

## Finding #25: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xdbc5a981f2f6c494e9fc6ac166494b14fb385530` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515767-26515767 |

### 💬 What Happened
A brand‑new wallet just dropped a tiny bag of 0.0001 ETH (practically nothing in dollars) into a FixedFloat 1 address, like dropping a single grain of rice into a mystery box that hides who sent it. The sender has only ever sent two tiny transactions and has zero balance now, so it's like a very recent, very shy shopper who just made a single, almost invisible purchase.

### 🔥 The Roast
So the new kid on the block, 0xdbc5a981f2f6c494e9fc6ac166494b14fb385530, just sent a measly 0.0001 ETH to FixedFloat 1. The engine gave it an 85 on the no‑KYC off‑ramp rule (meaning there's no identity verification before this wallet can cash out) and a 70 on the sybil_fan_in rule (meaning a bunch of wallets like this are all funneling similar tiny amounts into the same place). Basically, it’s like a group of shy teenagers all dropping their pocket change into a mysterious piggy bank that nobody can trace back to them.

### 🎯 Verdict & Next Steps
**CRITICAL: The transaction exhibits a high composite score due to both a no‑KYC off‑ramp and a Sybil fan‑in pattern, indicating a potentially suspicious layering activity.**

CRITICAL (rule score 155) Consider monitoring the wallet for additional activity and cross‑checking with other AML tools for any emerging patterns.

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction is flagged under Rule [no_kyc_offramp] (score: 85) due to the lack of identity verification before the wallet can move funds to a FixedFloat 1 off‑ramp. CRITICAL (rule score 155) The wallet age is 0 days, with only 2 total transactions and no current balance, further raising suspicion of a freshly created, possibly disposable address. CRITICAL (rule score 155) CRITICAL (rule score 155)

</details>

---

## Finding #26: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x8bf831ec4a36bedee1ad36e64cb38d288f91e1df` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515758-26515758 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x15c624dec2029543550a9c3a90de27e299799207` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515754-26515754 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xd7896611d17f7be448ca135991ea969504a82742` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515753-26515753 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe89ee5021b5edfd3bd45c7ce1f1692172c132e39` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515752-26515752 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xda7e2cd7fedffd448800e3de7936d3cee2679758` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515717-26515717 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xb611b2822c72e0cbe8847defe1f12a335c246fea` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515716-26515716 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x54767c90138c87527c4f2fe838da06820ac95444` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515698-26515698 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x966b909d67a47f398bad97969bbb906b3bf2cb3d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515698-26515698 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x6569e7c31cd23648eb9f53919b576238a8aba1e3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26515692-26515692 |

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
- **sybil_fan_in** (+70) — 1 of 28 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #35: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xfa1b28052bd8087b1cf64ee9429feb324e95b0ff` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **11** token transfers totaling **$10,063** (40 USDT, 10 USDT, 10 USDT, 16 USDT, 99 USDT) |
| **Blocks** | 26515693-26515887 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 11 stablecoin transfer(s) to Across SpokePool V2: $10,063 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x7560f0d8df5c0310af3d16e02a2ec44628866f74` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** token transfers totaling **$20,194** (15,862 USDT, 4,332 USDT) |
| **Blocks** | 26515849-26515850 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to Across SpokePool V2: $20,194 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #37: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xc186fa914353c44b2e33ebe05f21846f1048beda` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** token transfers totaling **$12,337** (112 USDT, 12,225 USDC) |
| **Blocks** | 26515844-26515844 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to Across SpokePool V2: $12,337 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #38: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0x97ccdbea4632140639ad5ea9b944aa034eb15fd4` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **34** token transfers totaling **$4,138** (0 WETH, 61 USDC, 1 USDT, 52 USDT, 24 USDC) |
| **Blocks** | 26515694-26515880 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 100.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**HIGH (rule score 100)**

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

**Rules Triggered** (1 rules, composite score: 100):
- **stablecoin_mixing** (+100) — 32 stablecoin transfer(s) to Across SpokePool V2: $4,138 total (USDT, USDC) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #39: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x3f3ee0a9cac2d01db44001eca3e8382fbe40207b` |
| **Target** | ChangeNOW 10 (`0xa12e1462d0ced572f3...`) |
| **Activity** | **3** txs totaling **0.4597 ETH** ($756) |
| **Blocks** | 26515821-26515873 |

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
| Wallet Age | 110 days |
| Total Transactions | 168351 |
| Current Balance | 30.156740 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to ChangeNOW 10 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #40: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x49b7cbfe3079e20f287d3f231ec72a439214b354` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0020 ETH** ($3) |
| **Blocks** | 26515835-26515835 |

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
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to SideShift Hot Wallet — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #41: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x373defcbdc32065e9b0bdd78aaafc8feb952f427` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.1860 ETH** ($306) |
| **Blocks** | 26515792-26515792 |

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
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to SideShift Hot Wallet — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #42: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x92aa408a9fdf4ff0e6256815919cef55df9596d9` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.1827 ETH** ($300) |
| **Blocks** | 26515780-26515780 |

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
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to SideShift Hot Wallet — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #43: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x8264c2f1bf9bdbb47ef5706e62e54cc67bf7aa91` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.1100 ETH** ($181) |
| **Blocks** | 26515853-26515853 |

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
| **Sender** | `0x596907ccccecc8c3f9b4aed8734145d1b54e4768` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0071 ETH** ($12) |
| **Blocks** | 26515835-26515835 |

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
| **Sender** | `0xf7cc8266a0a675a770e92424247c719898f07298` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.2266 ETH** ($373) |
| **Blocks** | 26515833-26515833 |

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
| **Sender** | `0x928270f90581e93347051030e34a9d10ffdf5cb0` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0200 ETH** ($33) |
| **Blocks** | 26515831-26515831 |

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
| **Sender** | `0x4bd1565090d53043f1957a83be4adbc081ddfe81` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0550 ETH** ($90) |
| **Blocks** | 26515811-26515811 |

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
| **Sender** | `0xbd8d5198ae4d4a57a48cdf170cc27d9382a49b6e` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0155 ETH** ($25) |
| **Blocks** | 26515781-26515781 |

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
| **Sender** | `0x38d8d2a0188160cb17f1ddb888d04828f3cdff1b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.3241 ETH** ($533) |
| **Blocks** | 26515764-26515764 |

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

## Finding #50: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x34a9f356bd973d8741864cf814e3115f2d607d79` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0121 ETH** ($20) |
| **Blocks** | 26515753-26515753 |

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

## Finding #51: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x7335e0a7145d4259b68a71bd48b3a9ee1a14be9e` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0700 ETH** ($115) |
| **Blocks** | 26515749-26515749 |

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

## Finding #52: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xbbc28f7284ff4b5d23e32e2553269da54143c055` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0062 ETH** ($10) |
| **Blocks** | 26515732-26515732 |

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

## Finding #53: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x832f3ac9208244655408ca0568e3af5459ec66a9` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0330 ETH** ($54) |
| **Blocks** | 26515729-26515729 |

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

## Finding #54: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xff2161406427143b067f55d513a21fa9cba82011` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515722-26515722 |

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

## Finding #55: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x3b0d3c3deecc3a1c8e5cb21142774f69684c818a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0111 ETH** ($18) |
| **Blocks** | 26515704-26515704 |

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

## Finding #56: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa36db3be151ac6f1c4ffaaefd2f6e73a67453475` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$9** (9 USDT) |
| **Blocks** | 26515814-26515814 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $9 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #57: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x6758dc06f53729490e7feee6c14772d8c979c612` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$25** (25 USDC) |
| **Blocks** | 26515802-26515802 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $25 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #58: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa1d4eacd4c31f74f2674424b66c14284b55051a1` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$200** (200 USDT) |
| **Blocks** | 26515774-26515774 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $200 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #59: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x2546ae565fd7437f914f7576664e54f1cc237393` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDT) |
| **Blocks** | 26515758-26515758 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $500 total (USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #60: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd09b1dd338946c3e3505575e8ec7c4b83cf0ed94` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** token transfer totaling **$650** (650 USDT) |
| **Blocks** | 26515887-26515887 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to FixedFloat 1: $650 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #61: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9a47f3289794e9bbc6a3c571f6d96ad4e7baed16` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **4** token transfers totaling **$71** (70 USDT, 0 WETH, 0 WETH, 1 USDC) |
| **Blocks** | 26515706-26515881 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to Across SpokePool V2: $71 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #62: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9e64d18073cd8ec20e2680124d0551ba1629fa20` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **8** token transfers totaling **$2,268** (0 WETH, 0 WETH, 1,500 USDC, 6 USDC, 569 USDC) |
| **Blocks** | 26515712-26515880 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to Across SpokePool V2: $2,268 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #63: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **11** token transfers totaling **$4,092** (0 WETH, 1 USDT, 979 USDT, 2,308 USDT, 149 USDT) |
| **Blocks** | 26515730-26515880 |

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
- **stablecoin_mixing** (+80) — 9 stablecoin transfer(s) to Across SpokePool V2: $4,092 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #64: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x50cfe7c1938db66a1a6d2e86d36f39fbef3d5c4a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **7** token transfers totaling **$1,333** (0 USDC, 0 USDC, 27 USDC, 285 USDC, 0 WETH) |
| **Blocks** | 26515708-26515860 |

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
- **stablecoin_mixing** (+80) — 6 stablecoin transfer(s) to Across SpokePool V2: $1,333 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #65: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x6f77948ef2ca5df10baea19bfcbb019da6f806b6` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$2,000** (2,000 USDT) |
| **Blocks** | 26515839-26515839 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $2,000 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #66: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x4510e7beb511b4bb163c79741d8272cd870ea693` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **6** token transfers totaling **$75** (0 WETH, 5 USDC, 0 WETH, 70 USDT, 0 WETH) |
| **Blocks** | 26515726-26515828 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to Across SpokePool V2: $75 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #67: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8329f6f6a46c2dba57b259dbedd45a40e0b03d8e` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$659** (659 USDC) |
| **Blocks** | 26515825-26515825 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $659 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #68: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x69460570c93f9de5e2edbc3052bf10125f0ca22d` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$4,272** (4,272 USDT) |
| **Blocks** | 26515808-26515808 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $4,272 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #69: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x28a4d41776968c1201a807ec51ffb405362b8882` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDT) |
| **Blocks** | 26515752-26515752 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $500 total (USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #70: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa74c9fb3dadef903044fc5cf1e5923d35837ed80` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$502** (502 USDC) |
| **Blocks** | 26515718-26515718 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $502 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #71: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x60ac95ec1153aa8199751917ede25d0ca49a36e2` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$1,270** (1,270 USDC) |
| **Blocks** | 26515705-26515705 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $1,270 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #72: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x53b2643cefa22bf0a4028e040a2fbbbe2e2f7857` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$15** (15 USDC) |
| **Blocks** | 26515692-26515692 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $15 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #73: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x80784d8719aeba83b56e8972383c60373502ebde` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0180 ETH** ($30) |
| **Blocks** | 26515858-26515858 |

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
| Wallet Age | 1545 days |
| Total Transactions | 378 |
| Current Balance | 0.002655 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #74: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x03a06eb6a313eae641c91408f6f7f57cbce55064` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0305 ETH** ($50) |
| **Blocks** | 26515853-26515853 |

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
| Wallet Age | 256 days |
| Total Transactions | 38 |
| Current Balance | 0.001257 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #75: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x706595779436d0ca44e45083a926120927725760` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0046 ETH** ($8) |
| **Blocks** | 26515843-26515843 |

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
| Wallet Age | 259 days |
| Total Transactions | 402 |
| Current Balance | 0.000124 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #76: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xf59cb161f733e9a4ddf8818c4ed1c425599ff207` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515826-26515826 |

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
| Wallet Age | 684 days |
| Total Transactions | 379 |
| Current Balance | 0.000080 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #77: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x8a41afedf668dc6c6e9cdc5768845a141be24197` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0171 ETH** ($28) |
| **Blocks** | 26515813-26515813 |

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
| Wallet Age | 911 days |
| Total Transactions | 537 |
| Current Balance | 0.002794 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #78: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x86bd5f025fe95938f20522a67b01930131daa056` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.3977 ETH** ($654) |
| **Blocks** | 26515805-26515808 |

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
| Wallet Age | 32 days |
| Total Transactions | 28 |
| Current Balance | 0.006755 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #79: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x92a405dbb1df82500156f7b21c439f5e11fb857c` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515763-26515779 |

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
| Wallet Age | 0 days |
| Total Transactions | 11 |
| Current Balance | 0.004274 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #80: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x6e8c0901d667b79528f69fea0307f9c1122eb47e` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0081 ETH** ($13) |
| **Blocks** | 26515774-26515774 |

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
| Wallet Age | 2076 days |
| Total Transactions | 1365 |
| Current Balance | 0.000149 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #81: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x9a553307f7e67bd26a26d9538d4d506b79fdc757` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515753-26515753 |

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
| Wallet Age | 15 days |
| Total Transactions | 436 |
| Current Balance | 0.000991 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #82: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x1302bf18c52827744f473ec01f6d13b22a70f78c` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0300 ETH** ($49) |
| **Blocks** | 26515752-26515752 |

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
| Wallet Age | 1904 days |
| Total Transactions | 238 |
| Current Balance | 0.001720 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #83: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x1d20fe8259a0842079a027b2b09aee7e86ce5e2f` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26515735-26515735 |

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
| Wallet Age | 244 days |
| Total Transactions | 144 |
| Current Balance | 0.003208 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**83 suspicious findings** detected across 83 unique wallets. Highest risk score: **195**.

| | |
|---|---|
| 🔴 CRITICAL | 34 |
| 🟠 HIGH | 4 |
| Wallets flagged | 83 |
| Suspicious value | 2.2293 ETH ($3,665) + $65,172 in stablecoins |
| Blocks scanned | 26515691 — 26515890 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 3 of 25 attempted analyses this run.
