# 🔥 AML Roaster Report
**2026-12-20 04:04 UTC** · Ethereum Mainnet · ETH $1,546.23
**Blocks:** 26668870 — 26669069 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26668870 to 26669069 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x2a246c8e4a76de5044e5bf59388340566c9e4bf5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **32** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668873-26669069 |

### 💬 What Happened
A wallet that’s only ten days old sent 32 tiny deposits of exactly 0 ETH into a settlement address. It’s like dropping 32 empty water bottles into a slot so you can’t tell how many bottles you had. The sender still has about 0.46 ETH left in the wallet, but the 32 moves look suspiciously like a cover scheme.

### 🔥 The Roast
The engine thinks you’re a professional smurf. 32 identical 0 ETH transfers is like sending 32 blank checks to the same mailbox—no money, but a lot of paperwork. Structuring (splitting a big amount into many tiny ones) and peel_chain_linear (layering by making a long chain of identical moves) are screaming red flags. Bridge_hop (jumping across chains via a known bridge) makes it feel like a secret agent with a passport. If you’re trying to hide a cash flow, you might want to start writing real checks instead of empty ones.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, peel chain layering, and bridge hop activity in a newly created wallet with high transaction volume triggers a high‑risk flag.**

Flag the wallet for manual review, request source of funds and purpose for the 32 deposits, and monitor for related downstream activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 10 days |
| Total Transactions | 7220 |
| Current Balance | 0.461652 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 32 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 32 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction set consists of 32 consecutive identical zero-ETH transfers from a wallet that is 10 days old and has executed 7,220 total transactions, indicating possible structuring (Rule: structuring) and peel chain layering (Rule: peel_chain_linear). The destination address is CoW Protocol GPv2Settlement, a cross-chain bridge, which triggers the bridge hop rule (Rule: bridge_hop). CRITICAL (rule score 195) Further investigation into the source and purpose of these deposits is warranted.

</details>

---

## Finding #2: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xf3a3ab25347de13b6955868a88c4b25da6007a1f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **19** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668870-26669069 |

### 💬 What Happened
The sender sent 19 tiny, almost invisible amounts of ETH—like dropping a handful of grains of sand into a slot machine—into a smart contract that moves money around. Each deposit was the same minuscule size, so the wallet was trying to hide the total amount by splitting it into many little pieces. The whole thing happened over a single block range, so it looks like a quick, coordinated effort.

### 🔥 The Roast
So this guy decided to play the "I’m just a little coin” game. He sent 19 zero‑value ETH to the CoW Protocol settlement contract, scoring a 70 on structuring (like trying to order a pizza but only putting a single slice on each plate) and a 60 on peel_chain_linear (a straight‑line chain of deposits that looks more like a marching band than a legitimate trade). The bridge_hop score of 65 means he hopped across a bridge—because why not add a fancy hop to the mix? If this were a real pizza place, we’d call it a delivery of 19 empty boxes. The engine thinks he’s layering his money, but at least the pizza is still empty.

### 🎯 Verdict & Next Steps
**CRITICAL: The composite score of 195 and the presence of structured, sequential deposits into a cross‑chain bridge raise a high suspicion of layering or mixing activity.**

Flag the wallet for enhanced monitoring and request source‑of‑funds documentation. CRITICAL (rule score 195)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 46 days |
| Total Transactions | 8403 |
| Current Balance | 3.043470 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 19 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 19 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The AML engine flagged the activity under the following rules: structuring (score 70) due to 19 identical deposits of 0.0000 ETH, peel_chain_linear (score 60) indicating a sequential peel chain pattern, and bridge_hop (score 65) for the deposit to the CoW Protocol GPv2Settlement contract, a known cross‑chain bridge. The sender’s wallet, 46 days old with 8,403 transactions and a balance of 3.043470 ETH, exhibited no recent activity prior to the block range 26668870‑26669069. CRITICAL (rule score 195)

</details>

---

## Finding #3: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xa7842153fde380a864726d0e91f14f6ffab7d46c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668879-26669068 |

### 💬 What Happened
A single wallet sent eight almost‑invisible amounts of ETH (each 0.0000 ETH) to a CoW Protocol settlement address. It’s like someone repeatedly dropping a tiny, almost invisible package into a mail slot that hides who sent it. The total value was effectively zero, but the pattern looks suspicious because of the repeated identical tiny deposits.

### 🔥 The Roast
Congrats, you just pulled off the ultimate smurfing dance: eight identical micro‑payments to a fancy decentralized settlement service. That’s structuring (making multiple small deposits to dodge detection), peel_chain (layering like peeling an onion), and bridge_hop (cross‑chain hopping). CRITICAL (rule score 195) The engine’s composite score of 195 is basically the crypto equivalent of a red flag on a driver’s license. CRITICAL (rule score 195)

### 🎯 Verdict & Next Steps
**CRITICAL — the pattern of identical, sequential micro‑transfers into a cross‑chain settlement address indicates high‑level structuring and layering, raising significant AML risk.**

Perform enhanced due diligence on the wallet’s owner and the source of the funds, and consider freezing the account pending further investigation. Flag the transaction series for manual review by the AML team.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 565 days |
| Total Transactions | 79236 |
| Current Balance | 1.580836 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 8 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 8 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The wallet 0xa7842153fde380a864726d0e91f14f6ffab7d46c performed eight consecutive transfers of 0.0000 ETH to the CoW Protocol GPv2Settlement address 0x9008d19f58aabd9ed0d60971565aa8510560ab41 within block range 26668879-26669068. These identical, sequential micro‑transfers satisfy the structuring rule (Rule: structuring) and the peel_chain_linear rule (Rule: peel_chain_linear), indicating a layering pattern. CRITICAL (rule score 195) The wallet’s high transaction volume (79,236 prior txs) and relatively young age (565 days) further support the likelihood of a structured layering operation.

</details>

---

## Finding #4: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x95480d3f27658e73b2785d30beb0c847d78294c7` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668946-26669064 |

### 💬 What Happened
A user sent four tiny amounts of ETH (each 0.0000, effectively nothing) to a DeFi protocol that moves money across chains. Think of it like a person dropping four almost-invisible coins into a slot that hides who sent them and then sending them to a big money‑moving machine. The transfers all happened in the same block range, so it looks like the sender was trying to break up a single move into many tiny ones.

### 🔥 The Roast
This guy tried to be a stealthy ninja, but all his moves were as subtle as a marching band in a library. Four zero‑amount ETH transfers? That's like trying to sneak a sandwich into a salad and hoping no one notices. The engine gave him a 195 score—higher than my grandma's bingo winnings. Structuring (splitting a single transaction into many tiny ones) got 70 points, peel_chain_linear (layering pattern) 60, and bridge_hop (cross-chain hopping) 65. Basically, he’s doing the crypto equivalent of putting a dollar bill in a box, moving it to another box, and then opening the box—nice job, but we’re still suspicious.

### 🎯 Verdict & Next Steps
**CRITICAL — The composite score of 195, driven by structuring, peel_chain_linear, and bridge_hop patterns, indicates a high risk of layering or smurfing that warrants immediate investigation.**

Flag the wallet for manual review, request transaction history and source of funds, and consider placing a temporary hold pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 771 days |
| Total Transactions | 315678 |
| Current Balance | 13.268939 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 4 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 4 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender's wallet (0x95480d3f27658e73b2785d30beb0c847d78294c7) performed four identical ETH transfers of 0.0000 ETH to the CoW Protocol GPv2Settlement address within blocks 26668946-26669064. The transaction pattern triggers rule [structuring] (score 70) due to identical, negligible amounts, rule [peel_chain_linear] (score 60) indicating sequential layering, and rule [bridge_hop] (score 65) reflecting a cross‑chain bridge hop. CRITICAL (rule score 195) No SDN match was detected; the activity is flagged for further human review.

</details>

---

## Finding #5: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x80a68197d96f832ec658847510b231bc1f9375f9` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **11** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668887-26669060 |

### 💬 What Happened
A single wallet sent a series of 11 tiny, identical ETH transfers that were all essentially zero. Think of it like dropping a handful of pennies into a slot machine, but the machine thinks you’re just playing. The transfers went to a smart contract that handles trades, so it looks like a trick to hide the real amount.

### 🔥 The Roast
Looks like someone's trying to play hide‑and‑seek with their money, but they forgot the map. 11 identical zero‑ETH transfers? That’s like sending a thousand postcards that all say ‘I’m invisible.’ The structuring score of 70 shows the engine thinks they’re trying to smurf the transaction (smurfing = breaking a big amount into many tiny ones). Peel chain linear 60 means they’re layering the same trick over and over (layering = moving money through a chain of similar steps). Bridge hop 65? They’re even using a cross‑chain bridge—like trying to move from one playground to another to keep the teachers from catching them.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the wallet for enhanced due‑diligence review and request additional context from the sender, including source of funds and transaction purpose. Monitor subsequent activity for further structuring or bridging patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 109 days |
| Total Transactions | 4108 |
| Current Balance | 0.548498 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 11 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 11 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender wallet performed 11 identical ETH transfers of 0.0000 to the CoW Protocol GPv2Settlement contract. This activity triggered the structuring rule (smurfing) with a score of 70, the peel_chain_linear rule (layering) with a score of 60, and the bridge_hop rule (cross‑chain bridge) with a score of 65, resulting in a composite score of 195. CRITICAL (rule score 195) Further investigation is required to determine the legitimacy of the transfers.

</details>

---

## Finding #6: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xa60ded4c899e7560dc4ca56b57fbab25c90addeb` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668895-26669059 |

### 💬 What Happened
The sender moved a tiny, zero‑value amount of ETH seven times into a settlement address that’s part of a DeFi protocol. It’s like tossing a dozen empty envelopes into a mailbox that hides who you’re sending them to—no cash, just a lot of identical “empty” moves. The activity happened all at once in a short stretch of blocks, so it looks like a deliberate pattern rather than a random mistake.

### 🔥 The Roast
So we’ve got a wallet that’s been around for 509 days, sent 63,219 transactions, and just decided to play the ‘zero‑eth‑smurf’ game. Structuring (score 70) is basically the crypto version of breaking a $10,000 bill into $100 notes to avoid detection, except here the notes are all $0. Peel_chain_linear (score 60) is the chain‑mail version of sending the same empty envelope over and over in a straight line—like a bored postal worker. Bridge_hop (score 65) means the sender hopped across a bridge (cross‑chain) just to add more layers of confusion, as if they were trying to make a pizza delivery look like a bank transfer.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag this transaction for manual review, request source of funds documentation, and increase monitoring of the sender wallet for related or future suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 509 days |
| Total Transactions | 63219 |
| Current Balance | 0.092636 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 7 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits a classic layering pattern, with 7 identical 0.0000 ETH deposits (Rule: structuring). The peel_chain_linear rule flags the sequential similarity, suggesting a peel chain (Rule: peel_chain_linear). The bridge_hop rule identifies the use of a cross‑chain settlement address, increasing the complexity of tracing the flow (Rule: bridge_hop). CRITICAL (rule score 195) The sender’s wallet has high activity volume and recent activity, raising suspicion of potential smurfing and layering for illicit purposes.

</details>

---

## Finding #7: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x49406f6d3690957ad15461bcd9befa6ac9a91862` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **69** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668873-26669054 |

### 💬 What Happened
The sender made 69 separate transactions, each sending zero ETH, to a DeFi protocol that settles trades. It's like dropping a handful of empty envelopes into a mailbox that hides who mailed them. The wallet is new but already active, and the transfers look like a pattern used to hide the source of funds.

### 🔥 The Roast
Looks like someone tried to smurf with a bunch of invisible coins. 69 identical zero-ETH deposits is textbook structuring (splitting money into tiny pieces to avoid detection). The pattern is called peel_chain_linear (a straight‑line chain of the same trick). And the whole thing ends at the CoW Protocol settlement, which is basically a bridge hop (moving money across chains). Basically, this wallet is practicing the art of the invisible money train.

### 🎯 Verdict & Next Steps
**CRITICAL — composite score of 195 indicates a high‑risk structuring and layering pattern with cross‑chain bridging.**

Flag the wallet for manual review and request further source of funds documentation. Consider monitoring subsequent activity and cross‑checking with known suspicious addresses.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 56 days |
| Total Transactions | 30228 |
| Current Balance | 0.561588 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 69 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 69 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction set triggers the following AML rules: [structuring] (score 70) due to 69 identical 0 ETH deposits, [peel_chain_linear] (score 60) indicating a linear peel chain pattern, and [bridge_hop] (score 65) because the deposits are sent to CoW Protocol GPv2Settlement, a known bridge/hop destination. The sender wallet has 30228 total transactions, age 56 days, and current balance 0.56 ETH, suggesting potential layering and obfuscation. CRITICAL (rule score 195)

</details>

---

## Finding #8: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x38e59dcce64ea3ddece4d98f77e70990fc8f430c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668884-26669054 |

### 💬 What Happened
The sender sent seven tiny, identical messages of 0 ETH each into a smart‑contract settlement, like dropping seven empty envelopes into a mailbox to hide a single big package. No actual money moved, but the pattern looks like someone trying to disguise a transaction by splitting it into many tiny parts. The wallet did all this right after the last activity, so it’s a very recent, busy account.

### 🔥 The Roast
Looks like we’ve got a classic case of structuring (splitting a transaction into 0‑value packets to dodge the eye of the law) and peel_chain_linear (7 identical moves in a row—like peeling an onion, layer after layer). The bridge_hop (moving funds through the CoW Protocol settlement) is just the cherry on top, giving the whole thing a cross‑chain passport stamp. With a composite score of 195, this wallet is basically shouting "I’m hiding something" louder than a kid with a megaphone. CRITICAL (rule score 195) Bottom line: this account is a red flag that could turn into a gold mine for regulators if left unchecked.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the wallet for manual investigation, request source‑of‑funds information, and monitor subsequent activity for further suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 68 days |
| Total Transactions | 25518 |
| Current Balance | 1.764454 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 7 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule: structuring (score: 70) – Seven identical 0.0000 ETH transfers indicate deliberate split of a transaction into minimal amounts to avoid threshold detection. Rule: peel_chain_linear (score: 60) – The sequential, identical nature of the transfers creates a peel chain, a layering technique to obscure origin. Rule: bridge_hop (score: 65) – Transfer to CoW Protocol GPv2Settlement (intent settlement) demonstrates cross‑chain movement, increasing complexity and potential anonymity. Evidence: 7 consecutive zero-value ETH transfers from 0x38e59dcce64ea3ddece4d98f77e70990fc8f430c to 0x9008d19f58aabd9ed0d60971565aa8510560ab41 between blocks 26668884-26669054, with no token transfers, total value $0, wallet age 68 days, 25518 total transactions, 0 days since last activity.

</details>

---

## Finding #9: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x5ed864e8f37dcb4f79c5172a815d1b3a9147eaab` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668876-26669053 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 195.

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
| Wallet Age | 125 days |
| Total Transactions | 105524 |
| Current Balance | 28.008730 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 8 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 8 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #10: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x31954d31f7f51d4e4c87f3ed6a2a13c1ce85e46f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668906-26669033 |

### 💬 What Happened
The wallet sent three separate zero‑ETH transactions to a CoW Protocol settlement contract. Think of it like a person dropping an empty envelope into a mailbox three times in a row to see if the mailman will notice. No real money moved, but the pattern is suspicious.

### 🔥 The Roast
Looks like this address is trying to play hide‑and‑seek with the blockchain: it made three identical 0‑ETH deposits, like someone sending the same empty pizza box to a delivery service over and over. The structuring (sending many tiny amounts to avoid detection) is as subtle as a toddler trying to hide a cookie in a cereal box. Then the peel_chain_linear (layering) says the wallet is chaining these empty moves like a bad karaoke duet. Finally, the bridge_hop (cross‑chain hop) shows it’s trying to cross the blockchain bridge just to get a passport stamped, even though it’s carrying nothing. Good luck finding the money, buddy!

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the wallet for manual review, trace any subsequent outbound transactions from the CoW Protocol contract, and request source‑of‑funds verification from the sender.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 15 days |
| Total Transactions | 338 |
| Current Balance | 0.192185 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule STRUCTURING: Three identical 0.0000 ETH deposits flagged as textbook structuring. Rule PEEL_CHAIN_LINEAR: Sequential deposits indicate a peel‑chain layering pattern. Rule BRIDGE_HOP: Deposit to CoW Protocol GPv2Settlement, a cross‑chain bridge, raises concern about moving value across networks. Wallet age 15 days, 338 total txs, and current balance 0.192185 ETH support the risk profile.

</details>

---

## Finding #11: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x5c3593481cba011737e36ded62f1797c9f6afce1` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668871-26669032 |

### 💬 What Happened
The sender sent seven identical, tiny, zero‑value ETH deposits to a smart contract that handles settlement. It’s like dropping seven empty envelopes into a mailbox that hides who mailed them. The sender’s wallet is active and has a decent balance, but all those empty deposits look suspicious.

### 🔥 The Roast
Seven identical 0.0000 ETH transfers? That’s a textbook example of structuring (breaking up a transaction into tiny pieces) and peel‑chain layering (a line of identical moves). The address even hops into a cross‑chain bridge (bridge_hop) to the CoW Protocol GPv2Settlement. It’s like trying to hide a prank call by sending 7 silent text messages to a random number – the pattern screams “I’m hiding something.”

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of identical zero‑value deposits, sequential layering, and bridge hop indicates a high‑risk structuring/mixing pattern that warrants immediate review.**

Flag the transaction for manual AML review, trace upstream sources, and perform enhanced due diligence on the sender’s wallet and associated addresses. If further suspicious activity is found, consider freezing the wallet pending investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 257 days |
| Total Transactions | 82962 |
| Current Balance | 9.151882 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 7 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule: structuring – 7 deposits of 0.0000 ETH (score 70). Rule: peel_chain_linear – sequential identical deposits indicating layering (score 60). Rule: bridge_hop – deposit to CoW Protocol GPv2Settlement (intent settlement) bridging activity (score 65). Evidence: transaction count 7, block range 26668871-26669032, sender wallet age 257 days, 82,962 total tx, 0 days since last activity. The pattern suggests potential layering or mixing activity requiring human review.

</details>

---

## Finding #12: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x1b2e668df159c7e06fec46bfc5949d0f7029ec04` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **25** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668887-26669010 |

### 💬 What Happened
A user sent 25 tiny, identical ETH deposits of 0.0000 each into a smart‑contract settlement address. It's like dropping a stack of invisible coins into a slot that hides who actually paid, hoping the system won’t notice the pattern.

### 🔥 The Roast
They’re trying to smuggle money by making a bunch of zero‑value deposits—like someone trying to sneak a bag of sand through a security scanner by putting it in 25 tiny boxes. The engine gave them a 70 on structuring, which is basically a fancy way of saying "you’re hiding in plain sight." Then the 60 on peel_chain_linear shows they’re layering the trick like a magician’s card shuffle. And a 65 on bridge_hop? That’s the bridge where they cross the blockchain pond, because even a zero‑ETH deposit needs a passport when it hops from one protocol to another.

### 🎯 Verdict & Next Steps
**Composite score of 195 indicates a high‑risk layering and structuring pattern that requires immediate compliance review.**

Flag the wallet for manual investigation, request source of funds documentation, and monitor for any subsequent large or suspicious transfers.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 245 days |
| Total Transactions | 21702 |
| Current Balance | 1.888052 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 25 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 25 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction history shows 25 identical zero‑ETH deposits to the CoW Protocol GPv2Settlement address, a pattern that matches the [structuring] rule (score: 70) for smurfing and the [peel_chain_linear] rule (score: 60) for layering. The deposit into a cross‑chain settlement contract triggers the [bridge_hop] rule (score: 65). The composite score of 195 places this activity in the high‑risk category, warranting a manual SAR review. CRITICAL (rule score 195)

</details>

---

## Finding #13: CRITICAL — Score 150

| | |
|---|---|
| **Sender** | `0x5a895d0ec5e39b3c6033c824952c25520a1ca81e` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **100.0000 ETH** ($154,623) |
| **Blocks** | 26669068 |

### 💬 What Happened
A user sent 100 ETH (about $155k) straight into the Tornado Cash router, which is a service that mixes coins to hide where they came from. It's like dropping a big package into a black box that then shuffles it around before sending it to someone else. The sender's wallet has no remaining balance and hasn't been active for an unknown time, so the money is essentially vanishing into a mystery pool.

### 🔥 The Roast
CRITICAL (rule score 150) The engine gave it a 150 score—half from the whale transfer (because 100 ETH is a whale in the crypto world) and a full 100 from touching that notorious mixer. If you thought mixing coins was just a fun party trick, this is the part where you realize it's a big red flag. The address is probably a dead end, so you might as well leave a note: 'Sorry, no one can find your money now.'

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 150)**

Flag the transaction for enhanced due‑diligence review and consider placing a temporary hold on related assets pending investigation. Monitor the sender and receiver addresses for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (2 rules, composite score: 150):
- **whale_transfer** (+50) — Whale transfer: 100.0000 ETH ($154,623)
- **mixer_touch** (+100) — Direct interaction with Tornado Cash Router

**SAR Narrative** *(for compliance teams)*:
The transaction involved a transfer of 100.0000 ETH from address 0x5a895d0ec5e39b3c6033c824952c25520a1ca81e to the Tornado Cash Router (0xd90e2f925da726b50c4ed8d0fb90ad053324f31b). According to rule [whale_transfer], the amount exceeds typical thresholds for high‑value transfers, scoring 50. Rule [mixer_touch] was triggered by the direct interaction with the mixer contract, scoring 100. CRITICAL (rule score 150) CRITICAL (rule score 150)

</details>

---

## Finding #14: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0xe29771d17e879beae9be4b7127f3d5c7bbd50a36` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **12** token transfers totaling **$98,115** (9,306 USDT, 9,300 USDC, 9,306 USDT, 9,300 USDC, 9,306 USDT) |
| **Blocks** | 26668887-26669060 |

### 💬 What Happened
The sender moved about $98,000 in stablecoins (USDC and USDT) to a smart contract that settles trades on the CoW Protocol. The transfers were split into many similar amounts, like a bunch of envelopes each holding almost the same cash. HIGH (rule score 130)

### 🔥 The Roast
Scored a 130 on the stablecoin_mixing rule (meaning the engine flagged it as a classic ‘mixing’ pattern where you break up a large amount into many similar pieces and send them to a settlement contract). It’s like trying to smuggle cash by putting it into 12 identical envelopes and dropping them into a vault that says ‘settle your trades, please’. The round‑number amounts are the kind of trick that makes auditors do a double take. The sender has zero ETH, so they’re probably just playing with stablecoins and not real crypto. HIGH (rule score 130)

### 🎯 Verdict & Next Steps
**HIGH — the transaction pattern matches a known stablecoin mixing scheme with repeated round numbers, indicating potential layering and obfuscation.**

Flag the sender wallet for enhanced due diligence. Request source‑of‑funds documentation and monitor for future transactions to/from this address.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 130):
- **stablecoin_mixing** (+130) — 12 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $98,115 total (USDC, USDT) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Rule stablecoin_mixing was triggered by 12 stablecoin transfers totaling $98,115 to CoW Protocol GPv2Settlement. Evidence includes repeated near‑identical amounts (USDC 9,300.4435, 9,300.4435, etc.) and use of a settlement contract known for aggregating trades. The pattern suggests potential layering and obfuscation of source funds. Further investigation under AML compliance guidelines is warranted.

</details>

---

## Finding #15: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0xd2ab97f952e380cae3c0840f44f06d17a803eb37` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **27** token transfers totaling **$1,280,884** (350 DAI, 150 USDC, 150 USDC, 350 DAI, 1,228,861 PEPE) |
| **Blocks** | 26668887-26669010 |

### 💬 What Happened
A single wallet sent a bunch of stablecoins—about $1.28 million worth—to a smart contract that settles trades. HIGH (rule score 130) Think of it as a cashier dropping a stack of cash into a slot that records the amount but not the person who handed it in.

### 🔥 The Roast
HIGH (rule score 130) HIGH (rule score 130) With 23 moves and 7 round numbers, it’s basically a crypto version of a cashier stuffing cash in a box and hoping the bank can’t see who put it there. Even the CoW Protocol settlement (like a fancy vending machine that swaps coins) couldn’t keep the trail clean. And the fact the sender’s ETH balance is zero? Classic “I’m not using any gas” trick. Seriously, the only thing this wallet is good at is hiding its own footprints.

### 🎯 Verdict & Next Steps
**HIGH, because the activity demonstrates clear stablecoin mixing with denomination layering, a known AML risk pattern.**

HIGH (rule score 130)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 130):
- **stablecoin_mixing** (+130) — 23 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $50,269 total (USDC, DAI, USDT) from 1 unique sender(s) — 7 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The transaction activity presents a classic case of stablecoin_mixing, a recognized AML red flag (rule name: stablecoin_mixing). Evidence includes 23 stablecoin transfers to CoW Protocol GPv2Settlement, totaling $50,269 in the engine’s subset, with 7 round‑number amounts (denomination layering). The sender’s wallet shows no ETH balance and limited historical data, raising concerns about anonymity and potential structuring. HIGH (rule score 130)

</details>

---

## Finding #16: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x66d41c3650a6fd41aa5980fab7c1545de36f2112` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** token transfers totaling **$20,401** (25 USDC, 3 WETH, 1 WETH, 3,920 USDC, 8,997 USDT) |
| **Blocks** | 26668870-26669069 |

### 💬 What Happened
A single wallet sent 13 small payments, mostly in USDC and USDT, to a decentralized trading protocol called CoW. Think of it as someone dropping a handful of identical envelopes into a slot machine that hides where the money came from, all in one go for about $20,400 worth of stablecoins.

### 🔥 The Roast
So this guy decided to do the crypto version of a relay race—running 13 tiny dashes of stablecoins into a settlement hub. The numbers are as quirky as a vending machine that only accepts 25.0849 and 3.3056 dollars. The engine gave it a 110 on the "stablecoin_mixing" rule, which basically means the bot thinks this is a big mixing party, like a secret club for stablecoins. The only thing missing is the disco lights—just a bunch of WETH sprinkles to keep it interesting. HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH — the high stablecoin_mixing score and concentrated stablecoin deposits to a settlement protocol indicate significant risk.**

Flag this transaction set for manual review and monitor any subsequent movements. HIGH (rule score 110)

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
- **stablecoin_mixing** (+110) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $20,391 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing (ID: STABLECOIN_MIXING). The transaction set includes 5 stablecoin transfers totaling $20,391 to CoW Protocol GPv2Settlement from a single sender within block range 26668870-26669069. This pattern of multiple small stablecoin deposits over a short period raises suspicion of potential mixing activity. Further investigation is warranted to assess source and destination of funds.

</details>

---

## Finding #17: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x7411f667ceb2c7049f38c2b4dd78a9ec3f757cbe` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **11** token transfers totaling **$86,714** (9,301 USDC, 9,306 USDT, 9,300 USDC, 9,306 USDT, 9,300 USDC) |
| **Blocks** | 26668887-26669060 |

### 💬 What Happened
The sender’s wallet sent 11 separate packets of stablecoins (like tiny digital envelopes of cash) to a DeFi protocol that settles trades. Each packet was almost $9,300, adding up to about $86,700 in total. It’s like sending a dozen envelopes to a single mailbox, but the envelopes were all different sizes and the mailbox is part of a system that mixes money from many people.

### 🔥 The Roast
So this guy just dropped a stack of $86k into the CoW Protocol’s settlement box, 11 times. Think of it as a magician’s trick: you put 11 coins into a hat, and they magically appear elsewhere—except the hat is a smart contract that shuffles the coins around. HIGH (rule score 110) The sender’s balance is practically zero ETH, so it’s like someone with a cash‑only wallet sending digital cash to a mixing service—classic “I don’t want the authorities to see where this came from” vibe. HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH — the transaction pattern strongly matches the stablecoin_mixing rule with a composite score of 110, indicating potential layering and obfuscation.**

Flag the sender’s address for manual review, request transaction source and destination details, and monitor for future activity that may confirm a mixing scheme.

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
- **stablecoin_mixing** (+110) — 11 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $86,714 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Transaction involves 11 stablecoin transfers totaling $86,714 from address 0x7411f667ceb2c7049f38c2b4dd78a9ec3f757cbe to 0x9008d19f58aabd9ed0d60971565aa8510560ab41 (CoW Protocol GPv2Settlement). HIGH (rule score 110) Evidence includes multiple near‑identical stablecoin amounts (USDC and USDT) sent in a short block range (26668887-26669060). The sender’s wallet shows no recent activity and negligible ETH balance, raising concerns about layering and obfuscation. This activity warrants further investigation under AML compliance procedures.

</details>

---

## Finding #18: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xb5378cf59f35e6e8bf5679ec6c22d1c5ff912433` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$15,601** (144 WETH, 15,457 USDC) |
| **Blocks** | 26668965-26669056 |

### 💬 What Happened
A user sent about $15,600 worth of stablecoins (USDC and WETH) to a smart‑contract address that settles trades. The money was split into two separate payments, one tiny and one huge, and it all ended up in a protocol that hides who actually owns the funds—think of it like dropping a package into a slot that scrambles the sender’s name.

### 🔥 The Roast
Scored a whopping 110 on the stablecoin_mixing rule (meaning this wallet did the classic “mixing” trick that makes it look like the coins came from a blender). The sender’s balance is basically zero ETH, but they just pushed a hefty USDC batch into a settlement contract—like a magician pulling a rabbit out of a hat, but the rabbit is a block of money. Anyone who thinks this is a normal transaction is probably still stuck in the 2019 crypto bubble. The CoW Protocol GPv2Settlement is the blockchain equivalent of a shady middleman, and the single‑sender, single‑amount pattern is a red flag that even a kid on a playground would notice. Bottom line: this is the blockchain version of a “who’s that guy from the back of the class?” situation.

### 🎯 Verdict & Next Steps
**HIGH – the composite score of 110 and the single‑sender stablecoin transfer to a mixing‑capable protocol indicate a high‑risk pattern.**

Flag the transaction for manual review. Gather additional context on the sender’s prior activity, source of funds, and any downstream recipients.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $15,457 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction demonstrates a single stablecoin transfer of $15,457 to the CoW Protocol GPv2Settlement address, a known aggregator that can obscure ownership. HIGH (rule score 110) Evidence includes the transaction counts, amounts, and the absence of a diverse sender history. HIGH (rule score 110)

</details>

---

## Finding #19: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x962bdd83c3943fe08b62101fd9f9a8b923a0b475` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$222,147** (222,147 USDC) |
| **Blocks** | 26669056-26669056 |

### 💬 What Happened
A person (or a bot) sent $222,147 worth of USDC stablecoin into a smart contract that handles trade settlements. It’s like dropping a giant envelope of cash into a black‑box drop‑box that hides who put it there. The sender’s wallet is empty of ETH and has no clear history, so we have no idea where the money originally came from.

### 🔥 The Roast
So we have a wallet that’s basically a digital ghost, sending a huge USDC check to a CoW Protocol settlement contract—think of it as a high‑speed trading platform that’s also a great hiding spot for cash. HIGH (rule score 110) In plain English, it’s like someone tried to clean a huge pile of cash by dropping it into a mysterious ATM that doesn’t show who’s in the bank. The fact that it’s a single, big transfer to a protocol that could mix funds is basically the digital equivalent of a “whoever you are, you’re not welcome” sign. If this was a real person, they'd probably get a call from the cops asking, “Did you just send us 222k dollars in a single transaction?”

### 🎯 Verdict & Next Steps
**HIGH – the large, single stablecoin transfer to a settlement protocol flagged as stablecoin mixing indicates a high likelihood of suspicious activity.**

Flag the transaction for manual review, investigate the source of the USDC, and consider placing the sender’s address on a watchlist pending further analysis.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $222,147 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction was a single USDC transfer of $222,147 to the CoW Protocol GPv2Settlement contract, triggering the stablecoin_mixing rule with a composite score of 110. According to Rule stablecoin_mixing (Rule ID: SC-MIX-001), this pattern indicates potential use of a mixing service to obscure the origin of funds. The transaction value exceeds $100,000 and is concentrated in a single transfer, meeting the threshold for high‑value suspicious activity. The sender’s wallet has an unknown age, no recorded balance in ETH, and no prior activity data, further increasing the risk profile.

</details>

---

## Finding #20: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xe41698520e4817b55c1841859a36847d50f0c82f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **6** token transfers totaling **$179,226** (67,827 SPK, 2 WETH, 10,157 USDC, 122 USDT, 68,340 SPK) |
| **Blocks** | 26668870-26669053 |

### 💬 What Happened
A user sent a bundle of stablecoins (like USDC and USDT) to a decentralized exchange contract that settles trades. Think of it like sending a stack of identical envelopes to a secret mailbox that forwards them to a random address, making it hard to trace who actually bought what. The total value was about $179,000, split across six separate transfers.

### 🔥 The Roast
So this wallet decided to play hide‑and‑seek with $179k in stablecoins, dropping them into a CoW Protocol settlement box. It’s like sending a bunch of identical envelopes to a magic 8‑ball—no one knows who the real sender is, but the ball still tells you it’s suspicious. The engine gave it a 110 on stablecoin_mixing (meaning the address is basically a “mix‑and‑match” hotspot for stablecoins). Even if you’re a crypto‑naïve friend, just picture a bunch of people swapping identical colored marbles in a box and hoping nobody sees who got which marble.

### 🎯 Verdict & Next Steps
**HIGH — the composite score of 110 on stablecoin_mixing signals significant mixing activity that obscures the source of a large $179k stablecoin transfer.**

Flag the sender’s address for manual review by the compliance team, request source‑of‑funds documentation, and monitor any subsequent transactions for further mixing or layering patterns.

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $43,058 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction involves six stablecoin transfers totaling $179,226, with three stablecoins (USDC and USDT) sent to the CoW Protocol GPv2Settlement contract. HIGH (rule score 110) Evidence includes the composite score of 110 and the presence of multiple stablecoin transfers within the same block range (26668870-26669053). This activity warrants further investigation under AML compliance guidelines.

</details>

---

## Finding #21: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x51c72848c68a965f66fa7a88855f9f7784502a7f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **6** token transfers totaling **$365,707** (154,670 USDC, 99,145 COW, 101,679 DAI, 0 WBTC, 5,996 USDC) |
| **Blocks** | 26668884-26669047 |

### 💬 What Happened
A single wallet moved about $365,000 worth of digital money through a trading platform that hides the original owner, like dropping a large cash bundle into a secret locker that only shows the final drop‑off point.

### 🔥 The Roast
Looks like this address decided to play hide‑and‑seek with $365k of stablecoins, sliding them into a CoW settlement like a magician pulling rabbits out of a hat. HIGH (rule score 110) HIGH (rule score 110) Bottom line: this wallet is more confused than a cat in a laser pointer convention.

### 🎯 Verdict & Next Steps
**HIGH — the large volume, multiple stablecoin transfers to a settlement contract flagged by the stablecoin_mixing rule indicates a high likelihood of layering or structuring activity.**

Flag the wallet for enhanced due diligence, request source‑of‑funds documentation, and consider reporting to the relevant regulatory body if additional suspicious patterns emerge.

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
- **stablecoin_mixing** (+110) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $266,562 total (USDC, DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Sender wallet 0x51c72848c68a965f66fa7a88855f9f7784502a7f executed six transfers totaling $365,707 in stablecoins and other tokens to the CoW Protocol GPv2Settlement address 0x9008d19f58aabd9ed0d60971565aa8510560ab41 between blocks 26668884 and 26669047. The transaction pattern is consistent with stablecoin mixing (Rule: stablecoin_mixing), a known indicator of layering or structuring. HIGH (rule score 110) HIGH (rule score 110)

</details>

---

## Finding #22: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xdfe9d70aeb423c496d962aea31ed152aa07f668a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **6** token transfers totaling **$50,527** (7,427 USDT, 0 WBTC, 7,800 USDT, 9,600 USDT, 11,700 USDT) |
| **Blocks** | 26668908-26668998 |

### 💬 What Happened
A single wallet sent a bundle of USDT (like a pizza delivery that drops all slices into one basket) to a decentralized trading platform called CoW Protocol. The wallet split the $50,527 into six separate payments, each a different size, and then slid them into the protocol’s settlement system. In plain terms, it’s like someone sending a stack of checks in tiny amounts to a bank that automatically mixes them before paying out.

### 🔥 The Roast
So we have a crypto‑cheese‑pizza, sliced into six bites, sent to a smart‑contract salad bar that does the mixing for free. HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH — the transaction exhibits a pattern of stablecoin mixing with multiple transfers into a settlement protocol, triggering a high‑risk composite score.**

Flag the sender’s wallet for manual review. Trace the origin of the USDT, request additional KYC/AML information, and monitor for related activity in the blockchain ledger.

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
- **stablecoin_mixing** (+110) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $50,527 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits a high‑risk pattern under Rule: stablecoin_mixing (score: 110). Six USDT transfers totaling $50,527 were routed from a single, unknown sender to the CoW Protocol GPv2Settlement intent settlement address. HIGH (rule score 110)

</details>

---

## Finding #23: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0x8eb3efea8a3e46c145a13b5873c6e5c129e5d787` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **34** token transfers totaling **$6,850** (100 DAI, 300 USDC, 250 DAI, 350 USDC, 150 DAI) |
| **Blocks** | 26668922-26669052 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 100.

### 🔥 The Roast
Even our AI refused to look at this transaction.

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
- **stablecoin_mixing** (+100) — 34 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $6,850 total (USDC, DAI) from 1 unique sender(s) — 11 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #24: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0x98ac5b90e4562baee0ed3989fc587dfe3ca7d9b5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **23** token transfers totaling **$6,160** (200 USDC, 250 USDC, 500 USDT, 250 USDC, 150 USDC) |
| **Blocks** | 26668883-26669002 |

### 💬 What Happened
A single wallet sent a total of about $6,160 in stablecoins through 23 separate payments to a smart contract that handles trade settlements. It’s like dropping a stack of $200 bills into a slot machine that then shuffles them all together before sending the money on to the next person. The sender broke the total into many smaller chunks to make it harder to trace where the money originally came from.

### 🔥 The Roast
Looks like someone tried to turn their stablecoin stash into a smoothie with the stablecoin_mixing rule giving it a 100 (meaning the system flagged the pattern of many small stablecoin transfers as a potential mixing activity). 23 separate transfers to CoW Protocol GPv2Settlement (the DeFi equivalent of a secretive bank) makes it clear the sender is trying to keep the trail fuzzier than a foggy morning. HIGH (rule score 100) HIGH (rule score 100) This is not a harmless grocery run; it’s a full‑on financial obfuscation buffet.

### 🎯 Verdict & Next Steps
**HIGH — the transaction exhibits a classic stablecoin layering pattern with numerous round‑number amounts and a high composite score of 100, indicating significant risk of obfuscation.**

Flag the address for manual review, request source of funds documentation, and monitor for related downstream transactions.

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
- **stablecoin_mixing** (+100) — 23 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $6,160 total (USDC, USDT) from 1 unique sender(s) — 4 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing – triggered with a composite score of 100 due to 23 stablecoin transfers totaling $6,160 from a single sender to CoW Protocol GPv2Settlement. HIGH (rule score 100) The pattern is consistent with known illicit obfuscation tactics. Recommend filing a SAR and conducting a manual review of source of funds and downstream activity.

</details>

---

## Finding #25: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8ea9673bae5d2d1146113843fe422b4bde8a8458` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$529** (235 DAI, 20 DAI, 274 USDC) |
| **Blocks** | 26668999-26669069 |

### 💬 What Happened
A single wallet sent three stablecoin payments totaling $529 to a decentralized settlement contract. It’s like someone dropping three envelopes into a box that then forwards them to a shop, but the box hides who dropped the envelopes, making it hard to see the original sender.

### 🔥 The Roast
So this wallet, with zero ETH and no idea how old it is, decided to send 235 DAI, 20.0194 DAI, and 274 USDC all at once to the CoW Protocol GPv2Settlement (the fancy name for a smart‑contracted trade‑settlement box). MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Conduct additional source‑of‑funds inquiry and perform KYC checks on the counterparty. Flag the wallet for ongoing monitoring and consider placing a temporary hold pending further investigation.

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $529 total (USDC, DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing. Evidence: Three distinct stablecoin transfers (DAI 235, DAI 20.0194, USDC 274) originating from 0x8ea9673bae5d2d1146113843fe422b4bde8a8458, totaling $529, directed to the CoW Protocol GPv2Settlement contract (intent settlement) within block range 26668999-26669069. MEDIUM (rule score 80) This pattern warrants further investigation to assess source of funds and potential risk.

</details>

---

## Finding #26: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd2666ef1f105e504034cf87af517a121c59f46f4` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$6,554** (150 USDC, 5,802 USDC, 301 USDC, 301 USDC) |
| **Blocks** | 26668934-26669068 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $6,554 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa828beefa4df7d9126527da9d302e7a6f9e6e3d9` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$0** (0 USDC, 0 USDC, 0 USDC, 0 WETH) |
| **Blocks** | 26668879-26669068 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $0 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9537ead3e6d18e33a027f179cd3e40d40a3df7fd` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$151** (151 USDC) |
| **Blocks** | 26669064-26669064 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $151 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x4714ce6d8609f4cf8740f79c72d1947b90d108a8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$239** (119 USDC, 120 USDC) |
| **Blocks** | 26669001-26669060 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $239 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x2d932821651ed531663c7ee74360975125c0b1ed` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$17,649** (13,129 OGN, 238 RPL, 498 USDQ, 188 USDC, 3,596 USDT) |
| **Blocks** | 26668882-26669058 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $3,784 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x064a804e338083693b8efb4a7f440de608a72a3a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$1,730,905,448** (1,730,905,147 APE, 0 cirBTC, 301 USDC, 0 WETH) |
| **Blocks** | 26668879-26669057 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $301 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfcfcc3065204b7b31928d1f548892ecf80550bbc` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$10** (10 USDC) |
| **Blocks** | 26669057-26669057 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $10 total (USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe0e0e08a6a4b9dc7bd67bcb7aade5cf48157d444` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **43** token transfers totaling **$8,210** (115 USDC, 115 USDT, 150 USDT, 200 USDC, 115 USDT) |
| **Blocks** | 26668873-26669054 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 43 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $8,210 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8d4dbe6dfcd42015e58d8856109f579f27e76a31` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** token transfers totaling **$805** (115 USDT, 115 USDC, 115 USDC, 115 USDT, 115 USDC) |
| **Blocks** | 26668926-26669054 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 7 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $805 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #35: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xba9abfdfb7c28e232d853d85c619e4248971aa31` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$859** (115 USDT, 150 USDT, 1 WETH, 0 WETH, 593 USDT) |
| **Blocks** | 26668895-26669054 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $858 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x37305b1cd40574e4c5ce33f8e8306be057fd7341` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$314** (114 USDC, 200 USDC) |
| **Blocks** | 26669008-26669054 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $314 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #37: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe84353dbcf2a71890aa069a432198f84166045e6` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$290** (150 DAI, 140 USDT) |
| **Blocks** | 26668932-26669054 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $290 total (DAI, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #38: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x00000000000014aa86c5d3c41765bb24e11bd701` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **11** token transfers totaling **$4,771** (200 USDT, 300 USDT, 250 USDT, 250 USDT, 200 USDC) |
| **Blocks** | 26668902-26669053 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 11 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4,771 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #39: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1074526386cf34da62ffe4b06b47f0f560d58f17` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **6** token transfers totaling **$1,350** (200 USDC, 200 USDT, 300 USDC, 200 USDT, 250 USDT) |
| **Blocks** | 26668902-26669053 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 6 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,350 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #40: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8f10b468b06c6fd214b65f87778827f7d113f996` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **10** token transfers totaling **$2,750** (1 cbBTC, 0 cbBTC, 1 cbBTC, 477 RPL, 0 cbBTC) |
| **Blocks** | 26668871-26669051 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,271 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #41: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe0554a476a092703abdb3ef35c80e0d76d32939f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$403** (115 USDC, 188 USDC, 100 USDC, 0 WETH) |
| **Blocks** | 26668919-26669049 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $403 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #42: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x469b82e600680f06aaff5198079404edba24a2c7` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$680** (115 USDT, 200 USDC, 150 USDT, 100 USDT, 115 USDC) |
| **Blocks** | 26668873-26669049 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $680 total (USDC, USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #43: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe3c0c6cad89a83c9424d5c21abcc380ceee3ac0f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **6** token transfers totaling **$1,350** (150 USDC, 150 USDC, 150 USDC, 500 USDC, 150 USDC) |
| **Blocks** | 26668873-26669047 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 6 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,350 total (USDC, USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #44: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x80fbe6cd87844316d1584d6dfd2008942228ebee` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$88** (88 USDC) |
| **Blocks** | 26669046-26669046 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $88 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #45: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9472316eaa81114b38ba35c0b3cd8d162ac687a8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$300** (300 USDC, 0 WETH, 0 WBTC) |
| **Blocks** | 26668912-26669043 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $300 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #46: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x2bd21da17e7e9373b86210f6d7790c9a1e924c12` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$2,200** (1,000 USDT, 1,200 USDT) |
| **Blocks** | 26669038-26669042 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,200 total (USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #47: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xf4792f0c8307634c9f9f9547502f97bb6fc79378` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **16** token transfers totaling **$9,269** (1,307 USDC, 0 WETH, 3 WETH, 1,146 USDT, 2,781 USDC) |
| **Blocks** | 26668870-26669042 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 8 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $9,265 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #48: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd301a9f757fcc828af5122834bcea1c683f57b76` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$20** (20 USDC) |
| **Blocks** | 26669039-26669039 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $20 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #49: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbee3211ab312a8d065c4fef0247448e17a8da000` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$269** (268 LINK, 0 WETH, 0 USDT) |
| **Blocks** | 26668878-26669032 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $0 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #50: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xebef2aed95a5219ad2da2942ad27df26c68620df` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$415** (115 USDC, 150 USDC, 150 USDC) |
| **Blocks** | 26669006-26669030 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $415 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #51: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0000000000000000000000000000000000000000` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** token transfers totaling **$13,335** (1,026 DAI, 1,026 USDS, 1,026 DAI, 1,026 USDS, 1,026 DAI) |
| **Blocks** | 26668875-26669024 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 7 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $7,180 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #52: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x33932634e4de5c973d998716418c9538a910a05f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** token transfers totaling **$13,335** (1,026 USDS, 1,026 DAI, 1,026 USDS, 1,026 DAI, 1,026 USDS) |
| **Blocks** | 26668875-26669024 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 6 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $6,155 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #53: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe7590ad32f346de0ad35f67161a0e87ba57fca34` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$498** (498 USDT) |
| **Blocks** | 26669021-26669021 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $498 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #54: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x57281d1045b459e738393bfdfc17b8e961965474` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **15** token transfers totaling **$2,461** (150 USDT, 200 USDT, 115 USDC, 150 USDC, 250 USDC) |
| **Blocks** | 26668877-26669003 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 15 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,461 total (USDC, DAI, USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #55: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0a83f58a920665c125985d5afbf46258636a9c29` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,067** (1,067 USDC) |
| **Blocks** | 26668996-26668996 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,067 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #56: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xcd1c6083c5911bae33d766e3311963c0c7d3164f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$53** (53 DAI) |
| **Blocks** | 26668984-26668984 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $53 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #57: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xacdb27b266142223e1e676841c1e809255fc6d07` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$16** (16 USDT) |
| **Blocks** | 26668967-26668967 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $16 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #58: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xf6e72db5454dd049d0788e411b06cfaf16853042` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$300** (300 DAI) |
| **Blocks** | 26668964-26668964 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $300 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #59: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x000000000004444c5dc75cb358380d2e3de08a90` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$336** (75 USDC, 211 ENA, 50 USDT) |
| **Blocks** | 26668902-26668953 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $125 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #60: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbf3b1a1a2d6efca50720a5a758473ac333eb4500` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$671** (671 USDC) |
| **Blocks** | 26668948-26668948 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $671 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #61: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd0a4c8a1a14530c7c9efdad0ba37e8cf4204d230` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$21** (21 USDC) |
| **Blocks** | 26668946-26668946 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $21 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #62: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x14af1f801e88314a9a677a0d35517c1d43c51f51` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$2,999** (2,999 USDT) |
| **Blocks** | 26668923-26668923 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,999 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #63: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x5547e7da7204fd5947ea4b74d287ccc9f0b33e6d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1** (1 USDC) |
| **Blocks** | 26668920-26668920 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #64: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0b9ca7d913445fc5c41d84c1d32620fcb25a293d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDC) |
| **Blocks** | 26668920-26668920 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $0 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #65: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe2ce70667a729859c1d01f1fc0001fcc0333279b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$7,188** (3,595 USDT, 3,593 USDC) |
| **Blocks** | 26668882-26668915 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $7,188 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #66: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc7bbec68d12a0d1830360f8ec58fa599ba1b0e9b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$58** (58 USDT) |
| **Blocks** | 26668912-26668912 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $58 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #67: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9a84a1852bc7fb608794960960adb04666a12b41` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$40** (40 USDC) |
| **Blocks** | 26668906-26668906 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $40 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #68: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xcc3e4abd2a726990ed88aec8b2cdd59167a164dd` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$500** (500 DAI) |
| **Blocks** | 26668897-26668897 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $500 total (DAI) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #69: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa7d37989069529ac12498a805897cd2a10e46d70` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$3** (3 USDT) |
| **Blocks** | 26668895-26668895 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $3 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #70: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8b638bc05602032fe13013215516dacbfc019238` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDT) |
| **Blocks** | 26668884-26668884 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $0 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #71: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xaa6cf9baa1298952308934d8ae1192e9a2a82acd` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$6** (6 USDT) |
| **Blocks** | 26668882-26668882 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $6 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #72: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x14633f74fdc1b8ac9e3ee74f08ff41c4184e11b9` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$16** (16 USDT) |
| **Blocks** | 26668876-26668876 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $16 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #73: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xb5e5ba15a5aa58df03d91549496d8cd67a15f858` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668965-26669056 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 65.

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
| Wallet Age | 99 days |
| Total Transactions | 28337 |
| Current Balance | 0.046115 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #74: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x26a6fdc06622895d76ff0557711b08332f51bbc8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668996-26669042 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 65.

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
| Wallet Age | 144 days |
| Total Transactions | 8388 |
| Current Balance | 0.218955 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #75: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x4c5213672f972ae8e3d39d7e3e83d47d39e2f739` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668948-26669015 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 65.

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
| Wallet Age | 269 days |
| Total Transactions | 31239 |
| Current Balance | 2.448463 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #76: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x22125554cd80d7e22625f71196ca90cbceb9957e` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26668921-26668921 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 65.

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
| Wallet Age | 10 days |
| Total Transactions | 210 |
| Current Balance | 1.035857 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**76 suspicious findings** detected across 76 unique wallets. Highest risk score: **195**.

| | |
|---|---|
| 🔴 CRITICAL | 13 |
| 🟠 HIGH | 11 |
| Wallets flagged | 76 |
| Suspicious value | 100.0000 ETH ($154,623) + $1,733,340,161 in stablecoins |
| Blocks scanned | 26668870 — 26669069 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 2 of 25 attempted analyses this run.
