# 🔥 AML Roaster Report
**2026-12-17 21:53 UTC** · Ethereum Mainnet · ETH $1,490.88
**Blocks:** 26652673 — 26652872 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26652673 to 26652872 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 205

| | |
|---|---|
| **Sender** | `0xec15c20015e72748f03065ed80c41cb882e3fb66` |
| **Target** | Privacy Pools (0xbow) Entrypoint (`0x6818809eefce719e48...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26652711-26652853 |

### 💬 What Happened
The sender put three tiny, identical amounts of ETH—each worth nothing—into a privacy pool, basically trying to hide the fact that they moved money at all. It’s like dropping three identical empty envelopes into a mystery box, hoping anyone looking will see no trace of what went in. The whole thing happened in a single block range, so the timing was very tight.

### 🔥 The Roast
So the sender decided to play hide‑and‑seek with ETH, dropping zero‑value envelopes into a privacy pool. That’s the kind of move that makes the AML engine shout, ‘structuring!’ (meaning the sender is smurfing, or making a bunch of tiny deposits to avoid detection) and ‘peel_chain_linear!’ (a layer of identical moves that look like a peel chain). And because they used a privacy protocol (not even the famous Tornado Cash, but still a privacy pool), the engine gave it a 75/100. Bottom line: this is the crypto equivalent of a magician who keeps pulling zero‑candy bags from a hat and hoping no one sees the trick.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 205)**

Flag the sender’s wallet for manual compliance review, trace the source of the 0.432492 ETH balance, and monitor subsequent transactions for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 525 days |
| Total Transactions | 8740 |
| Current Balance | 0.432492 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 205):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **privacy_protocol** (+75) — Deposit to Privacy Pools (0xbow) Entrypoint — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule: structuring – 3 identical zero‑ETH deposits observed, indicating smurfing behavior. Rule: peel_chain_linear – sequential identical deposits detected, forming a peel chain layering pattern. Rule: privacy_protocol – deposit into a non‑Tornado privacy pool (0xbow Entrypoint) used for obfuscation. Evidence: 3 transactions (26652711‑26652853) of 0.0000 ETH each, all directed to the same privacy pool address. CRITICAL (rule score 205)

</details>

---

## Finding #2: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x934b689ec753b4c926a27bbf8acad99fde7f392c` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0295 ETH** ($44) |
| **Blocks** | 26652816-26652816 |

### 💬 What Happened
A brand‑new wallet (zero days old) sent 0.0295 ETH (about $44) to a SideShift hot wallet. It's like dropping a small package into a drop‑box that automatically shuffles it into a different address without revealing the sender. There's no record of any previous activity, so the only evidence is this single deposit.

### 🔥 The Roast
This transaction scored a solid 85 on the no_kyc_offramp radar—meaning it hit a hot wallet that doesn't ask for your ID, perfect for the crypto version of a "no ID" convenience store. The sender's wallet is brand‑new, like a freshly printed check that never got used. With only one tiny transfer, it's basically a "I just want to hide a few bucks" scenario. If this were a real person, they'd probably be the kind who thinks mixing money is like mixing paint colors—just to make the art look less suspicious. Bottom line: this is a classic "I don't want to be found" move.

### 🎯 Verdict & Next Steps
**MEDIUM risk due to high composite score and lack of KYC on a newly created wallet.**

MEDIUM (rule score 85)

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
The transaction involves a newly created address (age 0 days) transferring 0.0295 ETH ($44) to a SideShift hot wallet, which is flagged under rule no_kyc_offramp for lack of identity verification. The sender wallet has a single outgoing transaction and no prior activity, indicating a potential attempt to move funds through a non‑regulated off‑ramp. MEDIUM (rule score 85) The composite score of 85 suggests a medium‑to‑high risk level requiring further investigation.

</details>

---

## Finding #3: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x828671056ad677930fa0a51e152bca3f7eb1b92c` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0157 ETH** ($23) |
| **Blocks** | 26652805-26652805 |

### 💬 What Happened
A brand‑new wallet sent 0.0157 ETH (about $23) straight into a SideShift hot wallet, which is like dropping a cash envelope into a slot that hides who gave it to you. MEDIUM (rule score 85)

### 🔥 The Roast
This is the classic ‘no_kyc_offramp’ scenario (meaning the sender sent money to a service that lets you pull it out without any identity check) and it scored a whopping 85 on the engine. Think of it as a guy showing up at a casino with a fresh chip stack, never having played there before, and immediately betting it all on a slot machine that never asks who he is. The fact that the wallet is brand new and the only move it made was a single ETH deposit into a hot wallet is basically the crypto equivalent of a suspicious one‑time trip to the cash‑only ATM in the middle of the night. MEDIUM (rule score 85)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review, investigate the source of the sender’s funds, and monitor for any subsequent activity involving the same addresses.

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
Rule no_kyc_offramp triggered with a composite score of 85 due to the transaction from a newly created address (age 0 days, 1 tx total) to a SideShift hot wallet, a known off‑ramp service that does not perform KYC checks. Evidence includes the sender’s single ETH transfer of 0.0157 to the hot wallet, the absence of any token transfers, and the wallet’s negligible balance post‑transaction. The transaction’s timing and lack of prior activity raise suspicion of layering or obfuscation techniques. MEDIUM (rule score 85)

</details>

---

## Finding #4: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x1f9f9c788e635d80073b22668a490e4ec33476f1` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0046 ETH** ($7) |
| **Blocks** | 26652758-26652758 |

### 💬 What Happened
A brand‑new wallet just created on the blockchain sent a tiny amount of ETH (about $7) to a SideShift hot wallet. Think of it like dropping a small cash envelope into a mailbox that doesn't ask for your ID. The sender had no previous activity and the transaction is the only one from that address.

### 🔥 The Roast
Well, look at that, a fresh‑out wallet doing the classic ‘no‑KYC off‑ramp’ trick. MEDIUM (rule score 85) It’s like sending your money through a door that has no lock, hoping the guard never looks. The amount is tiny, but the pattern screams: ‘I’m new, I don’t care about paperwork.’

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review and request source‑of‑funds information. Monitor the wallet for additional activity or linkage to other high‑risk entities.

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
MEDIUM (rule score 85) MEDIUM (rule score 85) MEDIUM (rule score 85) This activity should be reported under AML guidelines for further investigation.

</details>

---

## Finding #5: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xabdc11b3fb65497fcaca7f999ea813defea51d0f` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** tx totaling **0.0084 ETH** ($12) |
| **Blocks** | 26652673-26652673 |

### 💬 What Happened
MEDIUM (rule score 85) It’s like dropping a small cash tip into a slot that hides who sent it, hoping the money will disappear into the ether of anonymity.

### 🔥 The Roast
Looks like someone just opened a brand‑new wallet and tried to sneak 12 bucks into a SideShift Hot Wallet. That’s a classic "no_kyc_offramp" move (meaning the wallet sent funds to a hot wallet that doesn’t require identity verification). If this were a real person, they'd be like, "I found this wallet on a forum and thought I’d play hide‑and‑seek with my money." The engine gave it an 85, which is basically a gold star for "you’re doing it right, buddy."

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual compliance review; monitor the address for future activity and consider linking to other suspicious patterns. If additional suspicious behavior emerges, consider reporting to relevant authorities.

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
MEDIUM (rule score 85) This triggers Rule no_kyc_offramp due to the lack of KYC verification and the use of an off‑ramp. The composite score of 85 indicates medium‑to‑high suspicion. MEDIUM (rule score 85) Manual review is recommended.

</details>

---

## Finding #6: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb419c2867ab3cbc78921660cb95150d95a94ce86` |
| **Target** | Privacy Pools (0xbow) Entrypoint (`0x6818809eefce719e48...`) |
| **Activity** | **2** token transfers totaling **$690** (540 USDC, 150 USDC) |
| **Blocks** | 26652711-26652737 |

### 💬 What Happened
A single wallet sent about $690 worth of USDC (a stablecoin that tracks the US dollar) in two separate chunks to a privacy pool service. Think of it as dropping two packages of cash into a box that then redistributes the money so no one knows who started it.

### 🔥 The Roast
Looks like someone decided to play hide‑and‑seek with their money, sending 539.8 and 150 USDC into a privacy pool – basically a ‘Where’s my money?’ club. The engine slapped it an 80 because it matched the [stablecoin_mixing] rule (meaning it tried to hide the trail). It’s like buying a ticket to the ‘Anonymous Anonymous’ show and hoping the audience never learns your name. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the wallet for manual review by the compliance team; consider tracing downstream transactions for potential layering or structuring patterns.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to Privacy Pools (0xbow) Entrypoint: $690 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction profile shows two USDC transfers totaling $690 to the Privacy Pools (0xbow) entry point, matching the [stablecoin_mixing] rule. The sender is a single wallet with no known activity record, and the transfers occurred within a narrow block range (26652711-26652737), consistent with a single mixing operation. MEDIUM (rule score 80) MEDIUM (rule score 80)

</details>

---

## Finding #7: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x5120afc8e257a25ee06aa41b7ffff1a240f914c2` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$600** (600 USDT) |
| **Blocks** | 26652867-26652867 |

### 💬 What Happened
A user sent $600 worth of USDT (a stablecoin that tracks the US dollar) to a hot wallet that belongs to SideShift, which is a service that mixes coins to hide their origin. Think of it like dropping a package into a slot that hides who sent it and then re‑sending it from a new address. MEDIUM (rule score 80)

### 🔥 The Roast
Looks like someone just sent $600 of USDT straight into the SideShift Hot Wallet—like dropping a pizza order into the wrong oven and hoping it still tastes good. MEDIUM (rule score 80) No SDN match here, so it's not a black‑list hit—just a plain old 'mix it up' move. MEDIUM (rule score 80) Congrats, you just turned a simple transfer into a detective mystery!

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

MEDIUM (rule score 80) Document findings and consider placing a watchlist alert on the sender address.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $600 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction involved a single transfer of 600 USDT from address 0x5120afc8e257a25ee06aa41b7ffff1a240f914c2 to the SideShift Hot Wallet (0xcdd37ada79f589c15bd4f8fd2083dc88e34a2af2). MEDIUM (rule score 80) MEDIUM (rule score 80) The transaction volume and pattern warrant further review under the AML monitoring framework.

</details>

---

## Finding #8: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x03bb48a117a495aed15d46467d3112c1a433980c` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$200** (200 USDT) |
| **Blocks** | 26652824-26652824 |

### 💬 What Happened
MEDIUM (rule score 80) This is like dropping a package into a slot that hides who sent it, making it harder to trace the origin. The sender's wallet has no obvious activity history, so it's a blank slate.

### 🔥 The Roast
So, you sent 200 USDT to SideShift, the crypto equivalent of a secret Santa gift to a mysterious elf. The engine gave it a stablecoin_mixing score of 80—like a 4.5-star rating for 'I don't know where this came from' service. MEDIUM (rule score 80) The rule flagged it because mixing is like a smelly casserole that everyone warns against. If this was a pizza place, you'd get a warning about undercooked dough.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Initiate a detailed review of the sender and receiver addresses, trace subsequent transactions for layering, and consider flagging the transaction for additional AML scrutiny. If the wallet remains unverified after investigation, request additional source of funds documentation.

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
MEDIUM (rule score 80) The transaction triggered the stablecoin_mixing rule (Rule ID: stablecoin_mixing) with a composite score of 80, indicating high likelihood of mixing activity. MEDIUM (rule score 80) The transaction should be reviewed for potential layering or structuring patterns.

</details>

---

## Finding #9: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc814bc80d971f90da76dd0350cf65d4a25ea77c4` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$185** (185 USDT) |
| **Blocks** | 26652802-26652802 |

### 💬 What Happened
A single USDT payment of $185 was sent from an unknown wallet to a hot wallet that belongs to a service that mixes coins (SideShift). This is like someone dropping a cash envelope into a black‑box machine that scrambles the origin before sending it to a new address.

### 🔥 The Roast
MEDIUM (rule score 80) MEDIUM (rule score 80) The sender wallet has zero ETH and no recorded history, so it’s basically a ghost account. Bottom line: you’ve got a suspicious transaction, but no black‑list hits yet.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for manual review, investigate the sender's history, and monitor for additional activity to the same hot wallet or related addresses.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $185 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction involved 185.4377 USDT sent from 0xc814bc80d971f90da76dd0350cf65d4a25ea77c4 to 0xcdd37ada79f589c15bd4f8fd2083dc88e34a2af2 (SideShift Hot Wallet). Rule "stablecoin_mixing" triggered with a score of 80, indicating a single stablecoin transfer to a hot wallet used for mixing. The sender wallet has no balance in ETH and no prior activity, raising concerns about possible layering or obfuscation. MEDIUM (rule score 80)

</details>

---

## Finding #10: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8f10b468b06c6fd214b65f87778827f7d113f996` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$8** (8 USDC) |
| **Blocks** | 26652736-26652736 |

### 💬 What Happened
A person sent about $8 worth of USDC to a service called SideShift, which is known for mixing crypto to hide the source. It's like dropping a small pizza into a food truck’s cash register that then sells it as if it came from a different kitchen.

### 🔥 The Roast
MEDIUM (rule score 80) SideShift is basically the "laundry service" of crypto— it takes your socks (your coins) and returns them anonymous. The transfer was only about a cup of coffee in value, but the engine thinks it’s a suspicious deposit because it’s a single, clean move to a hot wallet. The sender’s wallet has no history or balance, so it’s like a mystery novel with no author. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction triggers a high score on the stablecoin_mixing rule but is low-value and lacks additional red flags, warranting review.**

Flag the transaction for manual compliance review. Verify the sender’s source of funds and cross‑reference with internal records; if no legitimate source is identified, consider reporting to the AML team.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $8 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction from address 0x8f10b468b06c6fd214b65f87778827f7d113f996 to address 0xcdd37ada79f589c15bd4f8fd2083dc88e34a2af2 involved 8.4952 USDC in block 26652736, a single transfer to a SideShift Hot Wallet. MEDIUM (rule score 80) The sender wallet has no recorded transaction history or balance, and its age is unknown, raising additional concerns about anonymity. This pattern warrants further investigation to determine the origin and legitimacy of the funds.

</details>

---

## Finding #11: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0000000000bbf5c5fd284e657f01bd000933c96d` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$27** (27 USDC) |
| **Blocks** | 26652724-26652724 |

### 💬 What Happened
A wallet was caught interacting with SideShift Hot Wallet. Our engine flagged it at score 80.

### 🔥 The Roast
Even our AI refused to look at this transaction.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $27 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**11 suspicious findings** detected across 11 unique wallets. Highest risk score: **205**.

| | |
|---|---|
| 🔴 CRITICAL | 1 |
| 🟠 HIGH | 0 |
| Wallets flagged | 11 |
| Suspicious value | 0.0580 ETH ($87) + $1,710 in stablecoins |
| Blocks scanned | 26652673 — 26652872 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 1 of 11 attempted analyses this run.
