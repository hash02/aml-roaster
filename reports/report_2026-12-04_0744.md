# 🔥 AML Roaster Report
**2026-12-04 07:39 UTC** · Ethereum Mainnet · ETH $1,559.23
**Blocks:** 26555136 — 26555335 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26555136 to 26555335 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x62cef54503869413073b1999d69fb44883e042d5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555148-26555335 |

### 💬 What Happened
The wallet sent seven tiny, identical ETH transfers—each worth zero dollars—to a smart‑contract settlement address. It’s like dropping seven identical empty envelopes into the same slot, hoping the system will think it’s normal. The sender’s account is brand new and very active, so the activity looks suspicious.

### 🔥 The Roast
Seven identical zero‑value transfers? That's structuring, or smurfing, with a 70 score—like a kid trying to sneak 0‑dollar candies into a school lunch box. The peel_chain_linear score of 60 shows a layering pattern, as if the wallet is trying to hide its origin by stacking empty deposits one after another. CRITICAL (rule score 195) With a composite score of 195, this is the kind of activity that makes compliance teams do a double‑take.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of high structuring, peel chain layering, and cross‑chain bridging in a newly created, highly active wallet results in a composite score of 195, exceeding our threshold for immediate review.**

Flag the wallet for manual AML review, trace the source of the ETH, and verify if the funds are linked to known illicit activity. Consider freezing the wallet pending investigation and notify the compliance team for further analysis.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 7 days |
| Total Transactions | 5647 |
| Current Balance | 0.160334 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 7 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Under Rule 12: Structuring (smurfing), the pattern of seven identical zero‑value transfers raises red flags. Rule 15: Peel Chain Linear indicates a layering sequence designed to obscure origin. CRITICAL (rule score 195) Evidence includes transaction count 7, amounts 0.0000 ETH, block range 26555148‑26555335, wallet age 7 days, 5647 total tx, and a current balance of 0.160334 ETH.

</details>

---

## Finding #2: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xa7842153fde380a864726d0e91f14f6ffab7d46c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **38** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555150-26555333 |

### 💬 What Happened
The sender sent 38 identical tiny transfers of zero value to a settlement system, like dropping 38 empty envelopes into a mailbox to hide who sent them. No real money moved, just a pattern of small, identical deposits that can be used to obscure the source of funds.

### 🔥 The Roast
So this guy tried to play the 'zero-sum game' by sending 38 empty crypto packets to a settlement system. It's like trying to smuggle a bag of flour by sending 38 empty bags—pretty obvious. The structuring score hit 70, because they were all 0.0000 ETH, textbook smurfing. The peel_chain_linear score of 60 shows a straight‑line layering—like a line of dominoes all knocked over with the same push. And the bridge_hop score of 65 means they hopped across a bridge, like walking from one island to another with a tiny boat. It's a classic "I am a ghost" strategy.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, peel chain layering, and bridge hop patterns indicates a high‑risk attempt to obscure the source of funds.**

Flag the sender for manual review by compliance. Request transaction metadata and possible source of the zero‑value deposits, and monitor the wallet for subsequent activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 549 days |
| Total Transactions | 58481 |
| Current Balance | 2.640022 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 38 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 38 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The account (0xa7842153fde380a864726d0e91f14f6ffab7d46c) executed 38 identical zero‑value ETH transfers to the CoW Protocol GPv2Settlement contract over blocks 26555150‑26555333. This activity satisfies the structuring rule (score 70) due to the uniform transaction amounts, indicating potential smurfing. The peel_chain_linear rule (score 60) is triggered by the sequential, identical deposits, suggesting a layering attempt. The bridge_hop rule (score 65) is activated by the deposit to a cross‑chain settlement contract, indicating a bridge hop. The composite score of 195 indicates a high‑risk pattern warranting further investigation.

</details>

---

## Finding #3: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x38e59dcce64ea3ddece4d98f77e70990fc8f430c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **27** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555137-26555330 |

### 💬 What Happened
A user sent 27 very small, identical deposits of zero ETH to a smart contract that handles trade settlements. It's like dropping 27 empty envelopes into a mailbox that hides who sent them, but with no money inside.

### 🔥 The Roast
Looks like someone tried to play hide-and-seek with their ETH, but forgot the money. The engine gave a 70 on [structuring] (meaning they tried to hide the size by splitting it into many tiny pieces) and a 60 on [peel_chain_linear] (because the deposits were all lined up like a row of dominoes). The 65 on [bridge_hop] shows they hopped over a cross-chain bridge, probably just to make the trail longer. If you think this is just a quirky way to use a settlement contract, think again – it's a textbook smurfing attempt.

### 🎯 Verdict & Next Steps
**CRITICAL — the identical zero-value deposits, sequential layering, and cross-chain bridge use strongly suggest a structuring and layering scheme.**

Flag the account for manual review, request source-of-funds documentation, and monitor for any further activity or attempts to move funds to other addresses.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 52 days |
| Total Transactions | 15443 |
| Current Balance | 0.694843 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 27 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 27 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The account exhibited a high-frequency, identical zero-value transfer pattern to the CoW Protocol GPv2Settlement contract, triggering the following AML rules: [structuring] (score 70), [peel_chain_linear] (score 60), and [bridge_hop] (score 65). The transaction count of 27 and the lack of token transfers indicate a potential layering technique designed to obscure the origin of funds. The wallet, only 52 days old with 15,443 prior transactions and a current ETH balance of 0.694843, shows no recent activity after the deposits, raising suspicion of a possible wash or layering scheme. This pattern warrants escalation to compliance for further source-of-funds verification.

</details>

---

## Finding #4: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x664eeb033d68e13d2ad6933a496a62ce9a3060be` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **11** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555161-26555328 |

### 💬 What Happened
The sender sent 11 tiny, identical amounts of 0.0000 ETH to a smart contract that acts like a cross‑chain bridge. It’s like dropping 11 identical envelopes into a slot that hides who mailed them. No real money moved, but the pattern is fishy.

### 🔥 The Roast
Looks like someone tried to play a game of 'Hide the Money' with a 0.0000 ETH cheat code. The structuring (splitting funds into identical tiny pieces to dodge detection) score of 70 shows they’re practicing the art of smurfing. Peel_chain_linear (laying a chain of similar deposits) got a 60, meaning they’re just chaining the same trick. And the bridge_hop (sending through a cross‑chain bridge) score of 65 proves they’re trying to add a fancy hop to the mix. Bottom line: this is a classic case of a "tweeny" wallet doing the most boring thing possible.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the account for manual review, request source‑of‑funds documentation, and monitor for additional outbound activity from the same address.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 338 days |
| Total Transactions | 13552 |
| Current Balance | 0.137825 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 11 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 11 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule [structuring] triggered with 11 identical 0.0000 ETH transfers, indicating possible attempt to avoid detection by breaking a larger amount into smaller, uniform deposits. Rule [peel_chain_linear] identified a sequential pattern of these identical deposits, suggesting layering to obfuscate origin. Rule [bridge_hop] flagged the use of CoW Protocol GPv2Settlement, a cross‑chain bridge, which is commonly used to move assets between networks. Evidence includes 11 transactions within block range 26555161-26555328, zero token transfers, and a composite score of 195, warranting a high‑risk classification.

</details>

---

## Finding #5: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xb5e5ba15a5aa58df03d91549496d8cd67a15f858` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **9** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555150-26555327 |

### 💬 What Happened
The sender made nine separate payments of zero Ether to a special settlement contract on the CoW Protocol. It’s like someone dropping nine identical empty envelopes into a mailbox, all going to the same address, which makes it hard to tell who sent them or why. The wallet is relatively new, has done over 25,000 other transactions, and still holds a small amount of ETH.

### 🔥 The Roast
So we have a wallet that’s been around for 83 days (just under three months) but it’s sent 25,838 transactions – that’s a lot of clicks on the 'send' button. The engine gave it a 195 score, which is basically the gambling machine saying "you’re on fire". The pattern looks like a smurfing spree: nine identical zero‑ETH transfers, because who needs money if you’re just trying to look busy? The 'bridge hop' means they’re moving through a cross‑chain bridge, which is like taking a bus across a river to avoid the toll. If this was a real person, they’d probably be a professional prankster or a robot programmed to spam the network.

### 🎯 Verdict & Next Steps
**CRITICAL — the pattern of nine identical zero‑value deposits indicates potential structuring and layering, raising high suspicion.**

Flag the transaction for manual review and request source‑of‑funds documentation from the sender. Cross‑check the addresses against internal watchlists and monitor for related activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 83 days |
| Total Transactions | 25838 |
| Current Balance | 0.249491 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 9 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 9 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits a clear structuring pattern (Rule: structuring) with nine identical zero‑ETH deposits, indicating potential smurfing. CRITICAL (rule score 195) Additionally, the use of the CoW Protocol GPv2Settlement contract as a bridge hop (Rule: bridge_hop) indicates cross‑chain activity that may obscure the source of funds. These combined indicators warrant a high‑risk flag for further investigation.

</details>

---

## Finding #6: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x5ed864e8f37dcb4f79c5172a815d1b3a9147eaab` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **29** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555140-26555323 |

### 💬 What Happened
A wallet sent 29 tiny, identical transfers of zero Ethereum to a smart‑contract address that handles trade settlements. Think of it like someone dropping a stack of identical, empty envelopes into a mailbox—there’s no cash in the envelopes, but the pattern looks suspicious.

### 🔥 The Roast
So this guy just sent 29 packets of nothing to a fancy settlement bot. The AML engine gave it a 70 on structuring (which is basically saying, ‘you’re repeating the same move like a broken record’) and a 60 on peel_chain_linear (so we think it’s trying to peel layers off a cake that isn’t even there). And it even hit bridge_hop at 65—because sending zero ETH to a cross‑chain protocol is like taking a pizza to a pizza place that doesn’t serve pizza. All in all, the composite score is a solid 195, which is like the AML version of a red flag that screams, “Hey, we’re looking at you!”

### 🎯 Verdict & Next Steps
**CRITICAL — the repeated identical zero‑value transfers combined with cross‑chain bridge usage signal a high‑risk structuring and layering pattern.**

Flag the wallet for manual compliance review, request source of funds documentation, and monitor subsequent transactions for further layering or suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 110 days |
| Total Transactions | 96069 |
| Current Balance | 6.888225 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 29 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 29 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The source wallet (0x5ed864e8f37dcb4f79c5172a815d1b3a9147eaab) performed 29 identical zero‑value ETH transfers to the CoW Protocol GPv2Settlement address (0x9008d19f58aabd9ed0d60971565aa8510560ab41) within block range 26555140‑26555323. According to the AML engine, this activity triggered the following rules: [structuring] (score: 70) for repeating identical amounts, [peel_chain_linear] (score: 60) indicating a potential layering sequence, and [bridge_hop] (score: 65) for use of a cross‑chain bridge. The composite score of 195 signals a high‑risk pattern that warrants further investigation.

</details>

---

## Finding #7: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xf3a3ab25347de13b6955868a88c4b25da6007a1f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555158-26555318 |

### 💬 What Happened
Someone sent 13 tiny, identical, zero‑ETH deposits to a DeFi settlement address. Think of it like dropping an empty envelope into a mailbox 13 times, each time pretending it's a different letter but it's all blank. The sender's wallet is only 30 days old but has already made over 4,200 transactions, so it's a very active address.

### 🔥 The Roast
The engine gave it a 70 on structuring (like a kid playing hide‑and‑seek with a single $0 bill), a 60 on peel_chain_linear (peeling a banana in 13 steps, because why not?), and a 65 on bridge_hop (cross‑chain hop that only accepts empty shoes). With 13 identical zero‑ETH drops, it's basically a 'smurfing' party where everyone brings a blank check. The wallet's got more moves than a salsa dancer, but none of the moves actually move money. Bottom line: this is the blockchain version of a magician's trick—no magic, just a lot of empty tricks.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, peel chain, and bridge hop with a high‑volume, newly active wallet warrants immediate review.**

Flag the wallet for manual compliance review, investigate the source and purpose of the deposits, and monitor for any additional suspicious activity. Consider adding the address to a watchlist if the pattern continues.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 30 days |
| Total Transactions | 4220 |
| Current Balance | 1.277628 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 13 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 13 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The account demonstrates structuring (rule: structuring) with 13 identical zero‑ETH deposits, indicative of potential smurfing behavior. A peel chain linear pattern (rule: peel_chain_linear) is also detected, suggesting layering attempts. Additionally, a bridge hop (rule: bridge_hop) is noted due to the transfer to the CoW Protocol GPv2Settlement address, implying cross‑chain activity. CRITICAL (rule score 195)

</details>

---

## Finding #8: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x5c3593481cba011737e36ded62f1797c9f6afce1` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **17** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555147-26555310 |

### 💬 What Happened
A wallet sent 17 tiny, identical Ethereum amounts—each worth practically nothing—to a smart‑contract address that acts like a high‑speed relay for trades. Think of it as dropping 17 identical envelopes into a mailbox that instantly forwards them to another mailbox, but each envelope is so small you’d almost miss it. The sender’s account is pretty active, but the pattern looks suspicious because it’s a classic smurfing move: many tiny deposits instead of one big one.

### 🔥 The Roast
So this guy decided to play ‘The Great ETH Drop‑Off’ with 17 zero‑value coins, like a magician who keeps handing out invisible coins to avoid the taxman. The engine gave him a structuring score of 70 (meaning he’s trying to hide the source by splitting it up), a peel_chain_linear of 60 (because it’s a straight‑line chain of tiny deposits, like a row of dominoes falling), and a bridge_hop of 65 (since he’s moving his coins through a cross‑chain bridge, the smart‑contract equivalent of a secret tunnel). In short, he’s doing the blockchain equivalent of a “money‑laundry” dance, but with no actual money in the moves. The composite score of 195? That’s the kind of number that makes auditors do a double take.

### 🎯 Verdict & Next Steps
**The transaction pattern triggers a high‑risk flag due to structuring, layering, and cross‑chain bridge usage.**

Flag the sender’s address for enhanced due diligence, request source‑of‑funds documentation, and monitor any subsequent large‑value movements. If the wallet continues similar activity, consider a full transaction trace.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 241 days |
| Total Transactions | 74147 |
| Current Balance | 1.944038 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 17 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 17 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction history shows 17 consecutive deposits of 0.0000 ETH to 0x9008d19f58aabd9ed0d60971565aa8510560ab41 (CoW Protocol GPv2Settlement). This pattern satisfies Rule [structuring] due to identical minimal amounts, Rule [peel_chain_linear] because of the sequential nature, and Rule [bridge_hop] indicating cross‑chain movement. The composite risk score of 195 exceeds the internal threshold for high‑risk structuring and layering activities. CRITICAL (rule score 195)

</details>

---

## Finding #9: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x1b2e668df159c7e06fec46bfc5949d0f7029ec04` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **9** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555141-26555306 |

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
| Wallet Age | 229 days |
| Total Transactions | 14868 |
| Current Balance | 0.923810 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 9 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 9 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #10: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xb9332b6301e5983272c30dd5b48a4e3b1664511b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555179-26555292 |

### 💬 What Happened
A wallet sent three tiny, identical transactions of zero ETH to a decentralized settlement protocol. Think of it like dropping three identical empty envelopes into a mailbox that hides who sent them. The goal might be to trick automated checks into ignoring the activity.

### 🔥 The Roast
This wallet is on a roll, dropping three zero-ETH packages like a magician's trick—structuring (sending identical amounts to slip past detection). The peel chain (three in a row) shows it's trying to layer the money, like a bad soap opera plot. And it even hops over a bridge to a cross-chain protocol—bridge hopping, the fancy way of saying 'let's move this around so no one notices'. It's like a snail on a treadmill, but the treadmill is a blockchain.

### 🎯 Verdict & Next Steps
**CRITICAL: The transaction pattern shows high-risk structuring, peel-chain layering, and bridge hopping, necessitating immediate compliance review.**

Flag the transaction for manual compliance review. Request additional KYC information from the sender and monitor for related activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1240 days |
| Total Transactions | 84209 |
| Current Balance | 1.823225 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender performed three sequential transfers of 0 ETH to CoW Protocol GPv2Settlement, satisfying the structuring rule (identical deposits) and the peel_chain_linear rule (sequential similar deposits). This pattern aligns with known layering tactics, and the bridge_hop rule indicates cross-chain movement that could obscure source. CRITICAL (rule score 195) Further investigation is warranted under AML compliance guidelines.

</details>

---

## Finding #11: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xb1ca4a18aff443656f407fa8be3533ff27dde911` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555138-26555284 |

### 💬 What Happened
CRITICAL (rule score 195) Think of it as dropping a series of identical, almost empty envelopes into a box to trick anyone looking at the box into thinking nothing is really happening. No tokens were moved and the total value was zero, but the pattern raises red flags.

### 🔥 The Roast
Scored 70 on structuring (meaning the wallet is doing the classic smurfing trick, splitting up a big hit into tiny, undetectable bites). 60 on peel_chain_linear (so it’s layering the money like a bad pasta sauce, one bite after another). 65 on bridge_hop (the wallet hopped onto a cross‑chain bridge, like a secret tunnel that lets you sneak through the border). CRITICAL (rule score 195) If you think this is harmless, you’re probably still reading the fine print.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, layering, and cross‑chain bridging signals high risk of illicit activity.**

Flag the transaction for manual review by compliance. Request additional information on the source of the ETH and consider placing a temporary hold on the wallet’s balance until the investigation is complete.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 399 days |
| Total Transactions | 23277 |
| Current Balance | 0.745385 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 7 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The account exhibited behavior consistent with Rule: structuring (identical small deposits), Rule: peel_chain_linear (sequential similar deposits indicating layering), and Rule: bridge_hop (cross‑chain bridge usage). CRITICAL (rule score 195) The transaction count and pattern suggest an attempt to obscure the origin and destination of funds. This activity warrants further investigation under AML guidelines.

</details>

---

## Finding #12: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xa60ded4c899e7560dc4ca56b57fbab25c90addeb` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555182-26555270 |

### 💬 What Happened
A user sent four almost identical, tiny amounts of ETH (each basically zero dollars) straight into a smart‑contract wallet that’s used for moving funds between blockchains. Think of it like dropping four identical envelopes into a mailbox that’s actually a hidden tunnel, all at the same time—no big cash, but a suspicious pattern.

### 🔥 The Roast
Looks like this wallet is trying to play a game of "How many times can I send the same teeny‑tiny coin before someone notices?" (structuring = sending the same amount repeatedly to hide the total). The chain of tiny deposits is a classic peel‑chain (peel_chain_linear) – layering one small hit on top of another to confuse the trail. And to top it off, the last stop is a cross‑chain bridge (bridge_hop) – basically a fancy way to hop ETH from one world to another, like a blockchain version of a secret tunnel. If this was a bank, we’d say the guy is doing the crypto equivalent of smurfing and layering – no wonder the engine gave it a 195 score!

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of structuring, peel‑chain layering, and bridge hopping in a single transaction set exceeds the risk threshold.**

Flag the wallet for manual review, monitor any subsequent cross‑chain activity, and consider applying enhanced due diligence or KYC checks if the sender’s identity can be ascertained.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 493 days |
| Total Transactions | 58547 |
| Current Balance | 0.178650 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 4 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 4 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction sequence triggers multiple AML rules: [structuring] (score: 70) due to four identical zero‑value deposits, indicating possible smurfing; [peel_chain_linear] (score: 60) reflecting a peel‑chain layering pattern; and [bridge_hop] (score: 65) indicating cross‑chain transfer via CoW Protocol GPv2Settlement. CRITICAL (rule score 195) The composite score of 195 exceeds the critical threshold, warranting further investigation.

</details>

---

## Finding #13: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xa0b6ed69e191a820e53523301fbd13ffa3ff5b58` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **37** token transfers totaling **$24,957** (628 USDT, 723 USDT, 928 USDT, 590 USDT, 495 USDT) |
| **Blocks** | 26555158-26555335 |

### 💬 What Happened
The wallet sent almost 25,000 USDT in 37 separate chunks to a decentralized settlement contract on the CoW Protocol. Think of it like dropping a stack of envelopes into a mailbox that forwards the money without showing the sender’s name. The transfers were all to the same address, but the amounts varied, which can make it harder to trace the source.

### 🔥 The Roast
Scored 110 on the stablecoin_mixing rule (meaning this looks like a money smoothie that hides its ingredients). The sender had zero ETH balance, so it’s like a cashier with a credit card but no cash on hand. 37 transfers for $24,957? That’s more than a pizza party for a small town. HIGH (rule score 110) If you’re trying to play hide‑and‑seek with your funds, you’re winning.

### 🎯 Verdict & Next Steps
**HIGH — the high composite score and the pattern of many stablecoin transfers to a settlement contract indicate potential mixing activity.**

Flag the transaction for manual review, request source‑of‑funds information, and monitor subsequent activity for additional suspicious patterns.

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
- **stablecoin_mixing** (+110) — 37 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $24,957 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Rule: stablecoin_mixing (Composite Score: 110). 37 USDT transfers totaling $24,957 were sent from 0xa0b6ed69e191a820e53523301fbd13ffa3ff5b58 to the CoW Protocol GPv2Settlement contract (intent settlement). HIGH (rule score 110) This pattern aligns with known suspicious activity indicators and warrants further investigation.

</details>

---

## Finding #14: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x8f10b468b06c6fd214b65f87778827f7d113f996` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **20** token transfers totaling **$143,597** (7,745 USDC, 0 WBTC, 7,501 USDC, 0 WBTC, 0 WBTC) |
| **Blocks** | 26555156-26555333 |

### 💬 What Happened
A user moved a large amount of stablecoins ($143,597) through a settlement contract that acts like a black box for trades. They sent the money in many small chunks, which is similar to someone dropping a pizza into a vending machine and not knowing who ordered it. The pattern looks like an attempt to hide where the funds came from.

### 🔥 The Roast
HIGH (rule score 110) The AML engine gave it a 110, which is basically the AML equivalent of a red flag that says, "we see you, buddy, you look suspicious." If you wanted to hide your moves, maybe use a pizza box instead of a smart contract.

### 🎯 Verdict & Next Steps
**High risk due to a composite score of 110 and multiple small stablecoin transfers to a settlement contract indicating potential mixing activity.**

Flag the wallet for manual review, request source of funds documentation, and monitor subsequent activity for further structuring or layering patterns.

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $17,076 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction activity exhibits potential stablecoin mixing, triggered the stablecoin_mixing rule with a composite score of 110. Evidence includes 20 transactions totaling $143,597, with 3 USDC transfers to the CoW Protocol GPv2Settlement contract totaling $17,076 from a single sender. HIGH (rule score 110) The pattern is consistent with structuring and possible layering, warranting further investigation.

</details>

---

## Finding #15: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xf6eb44c94090b2b834ae588f37bef768bd757f8a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** token transfers totaling **$20,000** (2,500 USDT, 2,500 USDT, 2,500 USDT, 2,500 USDT, 2,500 USDT) |
| **Blocks** | 26555156-26555328 |

### 💬 What Happened
The sender shuffled $20,000 worth of USDT into a single settlement contract by making eight identical $2,500 deposits—think of it like dropping eight identical envelopes into the same mailbox to hide where each one came from.

### 🔥 The Roast
Eight $2,500 bills in a row, all ending up at the CoW Protocol GPv2Settlement (intent settlement) – which is basically a fancy escrow that takes a bunch of payments and pretends to mix them up. It’s like a magician’s trick where the audience never sees the original coins, just the final trick. The AML engine gave it a 110 score on the stablecoin_mixing rule (meaning the system flagged this as a classic layering pattern). HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH – the equal, consecutive transfers to a single settlement contract trigger the stablecoin_mixing rule, indicating potential layering activity that requires additional scrutiny.**

Flag the sender address for manual compliance review and request documentation of the source of the $20,000 USDT. Monitor the address for subsequent related activity and report findings to the AML team.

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
- **stablecoin_mixing** (+110) — 8 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $20,000 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The sender executed eight discrete USDT transfers of $2,500 each to the CoW Protocol GPv2Settlement address within a narrow block window (26555156-26555328), totaling $20,000. This activity matches Rule: stablecoin_mixing (scored 110) indicating potential layering/mixing of stablecoin funds. HIGH (rule score 110) HIGH (rule score 110)

</details>

---

## Finding #16: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x51c72848c68a965f66fa7a88855f9f7784502a7f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **21** token transfers totaling **$434,073** (12,464 LIT, 25 WETH, 11,704 USDC, 4 PAXG, 49,928 DAI) |
| **Blocks** | 26555165-26555328 |

### 💬 What Happened
A single wallet sent 21 different payments that all ended up at a smart‑contract address used for trading (think of it as a bank that lets people swap currencies). The payments were mostly in stablecoins—digital dollars that stay worth about $1—so it looked like a big pile of cash was being moved through a single point of settlement.

### 🔥 The Roast
So this guy decided to do a crypto version of the 'I dropped my wallet in the vending machine, now it's gone' trick, but instead of a vending machine, he used a smart contract that accepts all kinds of stablecoins. The engine gave him a 110 on the stablecoin_mixing rule (meaning he’s mixing a lot of stablecoins like a DJ mixing tracks). 21 transactions for $434k is a lot of money for a single slot that hides the sender—like stuffing a suitcase with cash and dropping it in a drop‑box. HIGH (rule score 110) Bottom line: this isn’t a simple transfer, it’s a smorgasbord of digital dollars trying to look clean.

### 🎯 Verdict & Next Steps
**HIGH — the high composite score and large volume of stablecoin transfers to a single settlement address indicate a strong mixing pattern, raising the likelihood of layering.**

Flag the wallet for manual investigation, verify the source of the funds and the legitimacy of the settlement address, and monitor subsequent activity for further suspicious patterns.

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
- **stablecoin_mixing** (+110) — 11 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $329,947 total (USDC, DAI, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The account 0x51c72848c68a965f66fa7a88855f9f7784502a7f performed 21 separate stablecoin transfers totaling $434,073 to the CoW Protocol GPv2Settlement address. This activity triggered the stablecoin_mixing rule, scoring 110, indicating a high‑risk pattern consistent with potential layering or smurfing. The transactions involved multiple stablecoins (USDC, DAI, USDT equivalents) from a single sender, which aligns with the rule’s threshold for significant mixing. HIGH (rule score 110)

</details>

---

## Finding #17: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xb5378cf59f35e6e8bf5679ec6c22d1c5ff912433` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **20** token transfers totaling **$85,245** (1 WETH, 30 WETH, 4,132 USDC, 200 USDC, 150 USDC) |
| **Blocks** | 26555159-26555327 |

### 💬 What Happened
The sender’s wallet sent about $85k worth of stablecoins and a few WETH tokens to a DeFi protocol that settles trades. HIGH (rule score 110) HIGH (rule score 110)

### 🔥 The Roast
So this guy just sent $85k into a smart‑contract vault that’s basically a crypto version of a bank heist hide‑and‑seek game. He’s got 14 separate stablecoin moves, like 14 little coins in a jar, all to the same “settlement” address – classic “I don’t want anyone to know I sent you this” vibe. The engine gave him a 110 on the stablecoin_mixing rule, meaning he’s basically shouting “Mix it up!” to the blockchain. If this was a pizza place, he’d be the guy who orders 14 different toppings and then says, “Just toss them all in the oven, I’m done!”

### 🎯 Verdict & Next Steps
**HIGH – the volume, number of transfers, and use of a settlement protocol consistent with stablecoin mixing present a high risk of layering and obfuscation.**

Flag this transaction set for manual review, trace the origin of the stablecoins, and verify the sender’s source of funds against KYC records. If the source cannot be satisfactorily explained, consider freezing the associated assets pending further investigation.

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
- **stablecoin_mixing** (+110) — 14 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $85,042 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction set involves 20 outbound transfers, totaling $85,245 in stablecoins (USDC and USDT) and WETH, directed to the CoW Protocol GPv2Settlement address. Evidence indicates 14 stablecoin transfers from a single sender, consistent with the AML engine’s stablecoin_mixing rule (score 110). The sender’s wallet has no recorded ETH balance or recent activity, raising concerns of potential layering or obfuscation. This activity satisfies the stablecoin_mixing pattern and warrants further investigation under AML compliance guidelines.

</details>

---

## Finding #18: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xc219bb44c3d5318d1f86f2854b12ed97d53ee225` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$47,555** (47,555 USDT) |
| **Blocks** | 26555326-26555326 |

### 💬 What Happened
A user sent almost $47,600 worth of a stablecoin called USDT to a smart contract that handles trades on a decentralized exchange. Think of it like someone putting a large cash bundle into a vending machine that then splits it into many smaller purchases, making it hard to see where the money originally came from. The transaction happened in a single block, so it was fast and clean.

### 🔥 The Roast
HIGH (rule score 110) The address 0xc219… just dumped the money straight into a CoW Protocol GPv2Settlement contract, which is like dropping a package into a slot that hides who sent it. No one can trace the origin after that, so it's a classic ‘mix and match’ move. The engine flagged it as a potential smurfing attempt—like a kid trying to sneak a handful of candies by splitting them into smaller bags. It's a red flag for compliance, not a green light.

### 🎯 Verdict & Next Steps
**HIGH – the transaction triggered a high‑risk mixing pattern with a score of 110, indicating potential obfuscation of funds.**

Flag the sender address for enhanced monitoring and request source‑of‑funds documentation from the account holder. Consider initiating a manual review of the transaction history for additional suspicious activity.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $47,555 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction was a single USDT transfer of $47,555 from wallet 0xc219bb44c3d5318d1f86f2854b12ed97d53ee225 to the CoW Protocol GPv2Settlement contract (rule: stablecoin_mixing). The engine assigned a composite score of 110, exceeding the threshold for potential mixing activity. The transaction size and pattern—single large stablecoin transfer to a settlement contract—are consistent with known mixing patterns. HIGH (rule score 110)

</details>

---

## Finding #19: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x000000000004444c5dc75cb358380d2e3de08a90` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **12** token transfers totaling **$36,352** (0 kBTC, 2,523 USDC, 21,428 USDT, 4 USDT, 0 kBTC) |
| **Blocks** | 26555169-26555325 |

### 💬 What Happened
A wallet sent a bundle of stablecoins—like a digital grocery list—to a smart contract that handles trade settlements. The money was split into many small and big chunks, which is a classic trick to hide where it came from. Think of it like dropping dozens of envelopes into a slot that hides who wrote the check.

### 🔥 The Roast
So this address decided to play hide‑and‑seek with $36,352 in stablecoins, sending 12 messages to the CoW Protocol GPv2Settlement (that’s just a fancy name for a DeFi settlement contract). HIGH (rule score 110) It’s like someone tried to disguise a pizza delivery as a grocery order—just to avoid the delivery guy noticing the tip. With five transfers to the same contract, the pattern screams ‘I’m hiding the money, not buying pizza.’

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag the wallet for manual review, request additional context on the sender’s source of funds, and consider filing a SAR if further evidence supports suspicious activity.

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
- **stablecoin_mixing** (+110) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $24,367 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction series exhibits characteristics consistent with the stablecoin_mixing rule, triggered by 12 separate stablecoin transfers totalling $36,352 to the CoW Protocol GPv2Settlement contract. HIGH (rule score 110) This activity warrants further investigation under the AML policy for potential mixing and obfuscation. Evidence includes the composite score of 110 and the five stablecoin transfers identified by the engine.

</details>

---

## Finding #20: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x98c23e9d8f34fefb1b7bd6a91b7ff122f4e16f5c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$20,000** (20,000 USDC) |
| **Blocks** | 26555314-26555314 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $20,000 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #21: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xee820192d9be0547a7bc55177757e8b28b95b682` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$30,206** (30,206 USDC) |
| **Blocks** | 26555298-26555298 |

### 💬 What Happened
A person (or entity) sent about $30,206 worth of USDC (a stablecoin that pretends to be dollar‑backed) to a smart‑contract address that handles trade settlements. It's like dropping a large cash envelope into a box that automatically shuffles it before sending it to someone else. The sender's wallet has no ETH and we don't know how old it is, so we can't tell if it’s a new or long‑standing user.

### 🔥 The Roast
So, we’ve got a wallet that looks like it was born on a random day, no ETH, and decided to play a big‑money game of hide‑and‑seek with 30K USDC. HIGH (rule score 110) The CoW Protocol GPv2Settlement is just a fancy name for a settlement bot that probably just shuffled the money. Basically, this is the crypto equivalent of someone buying a ticket to a secret club that promises anonymity. The only difference is the club is built in code and the ticket is a block.

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag the sender address for manual review, trace downstream activity, and consider requesting additional context from the CoW Protocol if available.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $30,206 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction (hash unknown, block 26555298) involves a single stablecoin (USDC) transfer of $30,206 from sender 0xee820192d9be0547a7bc55177757e8b28b95b682 to receiver 0x9008d19f58aabd9ed0d60971565aa8510560ab41, identified as CoW Protocol GPv2Settlement. This activity triggers rule stablecoin_mixing, indicating a high‑risk pattern consistent with potential mixing or layering of funds. HIGH (rule score 110) The wallet’s age, transaction count, and balance are unknown, further increasing uncertainty. This pattern warrants closer scrutiny under AML compliance guidelines.

</details>

---

## Finding #22: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x2e69797d37e888d62974a1ffa20816a5f55f898d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$33,806** (14,760 USDC, 9,530 USDT, 9,515 USDC) |
| **Blocks** | 26555156-26555284 |

### 💬 What Happened
A wallet sent about $33,800 worth of stablecoins (USDC and USDT) to a smart contract that settles trades for a protocol. The sender made three separate transfers that added up to the total. It’s like someone dropping three packages of money into a slot that hides who sent them, so the origin is obscured.

### 🔥 The Roast
So, 33 grand worth of USDC and USDT decided to play hide-and-seek with CoW Protocol’s GPv2Settlement. Imagine a fancy bouncer that takes cash from strangers and whispers, ‘We’ve got this,’ to the market. The AML engine gave it a 110 on the stablecoin_mixing rule (meaning the system saw a pattern of moving stablecoins to a settlement contract, which is a red flag for layering). HIGH (rule score 110) Good luck keeping this party under the radar, buddy!

### 🎯 Verdict & Next Steps
**HIGH — The composite score of 110, exceeding the high‑risk threshold, and the pattern of multiple stablecoin transfers to a settlement contract indicate significant layering risk.**

Flag the transaction for manual compliance review; request source‑of‑funds documentation and additional context from the sender. Monitor subsequent activity from the sender’s address for further suspicious patterns.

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $33,806 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction record shows a single sender executing three stablecoin transfers totaling $33,806 to the CoW Protocol GPv2Settlement contract. HIGH (rule score 110) The AML engine assigned a composite score of 110, well above the high‑risk threshold of 80. HIGH (rule score 110)

</details>

---

## Finding #23: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x4c33573a0ce3efd69b527b6326a59a05f7f79ea3` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$45,882** (14,480 USDC, 18,574 USDC, 12,828 USDC) |
| **Blocks** | 26555186-26555283 |

### 💬 What Happened
A single wallet sent almost $46,000 worth of USDC in three separate chunks to a smart‑contract settlement service called CoW Protocol. Think of it like dropping three identical packages into a box that scrambles the labels so no one can tell who sent them. The sender’s identity and wallet history are basically blank, so it’s hard to trace where the money originally came from.

### 🔥 The Roast
So we’ve got a crypto Houdini here. HIGH (rule score 110) The sender’s balance is literally zero ETH, like a dry‑cleaner’s bin after a bad wash. It’s like watching someone try to hide a pizza box in a dumpster: you know it’s there, but you can’t tell who left it. The CoW Protocol GPv2Settlement is just the perfect hide‑and‑seek playground for these shady moves. HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH — the composite score of 110 for stablecoin mixing indicates a significant risk of illicit activity, warranting immediate review.**

Flag the transaction for manual compliance review, request additional source‑of‑funds information from the sender, and monitor subsequent activity for any further suspicious patterns.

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $45,882 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction sequence involved 3 USDC transfers totaling $45,882 from a single sender to CoW Protocol GPv2Settlement (intent settlement). Rule: stablecoin_mixing (score: 110) was triggered due to multiple stablecoin movements to a settlement contract, indicating potential mixing activity. The sender’s wallet profile shows no prior activity data and a zero ETH balance, increasing uncertainty about the source of funds. HIGH (rule score 110)

</details>

---

## Finding #24: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xd8b88c185e06ebf8c58b7dc8b7aff18304cdd888` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **6** token transfers totaling **$88,422** (8,816 USDT, 23,508 USDT, 13,433 USDT, 9,714 USDT, 23,567 USDT) |
| **Blocks** | 26555159-26555278 |

### 💬 What Happened
A single address sent almost $90,000 worth of USDT (a stablecoin, like a digital dollar) to a DeFi protocol that settles trades. The funds were split into six separate transfers, each between about $8,000 and $23,000, all ending up in the same settlement contract. It's like dropping a stack of cash into a vending machine that forwards it to a hidden destination.

### 🔥 The Roast
So this wallet decided to send $88,422 in USDT to the CoW Protocol GPv2Settlement, which is basically a fancy way of saying "I want to trade, but I don't want to reveal who I am," and did it in six little packages, like a crypto version of a money drop at a laundromat. The engine gave it a solid 110 on the stablecoin_mixing score, which is the equivalent of a cashier saying "I don't know who this is, but you sure you want to deposit this?" and still taking the money. The fact that the sender has zero ETH and no visible activity makes it feel like a magician's prop—just a paper wallet holding a stack of USDT with no real owner. In short, the pattern screams "layering" louder than a karaoke night in a basement. HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH — the pattern of multiple stablecoin transfers to a settlement contract triggers a high suspicion of layering and source obfuscation.**

Flag the transaction for manual review, verify the source of funds and identity of the wallet owner, and consider filing a SAR if additional evidence of illicit activity emerges.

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
- **stablecoin_mixing** (+110) — 6 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $88,422 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction set triggers Rule stablecoin_mixing (score 110) due to six USDT transfers totalling $88,422 to the CoW Protocol GPv2Settlement contract. The sender wallet shows no ETH balance, no prior activity, and an unknown age, raising concerns of potential layering and obfuscation. Evidence includes the transaction count, total value, individual amounts, and the consistent use of a single sender address. This pattern warrants further investigation under AML compliance procedures.

</details>

---

## Finding #25: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x3731696c9b5098beacf8dd03ac00c30bba979806` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$22,695** (22,695 USDC) |
| **Blocks** | 26555274-26555274 |

### 💬 What Happened
A user sent $22,695 worth of USDC (a kind of digital dollar) into a smart contract that helps people settle trades on a decentralized exchange, but the money came from a wallet that’s been doing nothing else on the blockchain for an unknown amount of time. Think of it like someone dropping a large package into a mystery locker that’s part of a high‑speed trading club, without anyone knowing who actually packed it or why they’re using that locker.

### 🔥 The Roast
So this wallet decided to play hide‑and‑seek with a $22k bundle of USDC, slipping it into CoW Protocol’s GPv2Settlement (that’s basically a fancy vending machine that settles trades for you). HIGH (rule score 110) It’s like a secret club where the only rule is that no one ever sees where the money came from. And honestly, who needs a passport when you have a 0 ETH balance and a mysterious past?

### 🎯 Verdict & Next Steps
**HIGH – the transaction displays a high‑risk stablecoin mixing pattern with no verifiable source of funds and limited wallet activity, warranting further scrutiny.**

Flag the transaction for manual review, request additional source‑of‑funds documentation from the sender, and monitor the wallet for further suspicious activity.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $22,695 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction involves a single USDC transfer of $22,695 to CoW Protocol GPv2Settlement, flagged under rule stablecoin_mixing with a composite score of 110. Evidence includes the unique sender address, the large single transfer amount, and the absence of any recent activity or balance in the sender’s wallet. HIGH (rule score 110) HIGH (rule score 110)

</details>

---

## Finding #26: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x88aa3eac2e745396c065faa68267f614d9cf561f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$100,000** (50,000 USDT, 50,000 USDT) |
| **Blocks** | 26555259-26555271 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $100,000 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x1a142d9041376cbce2c8b755d5c6d19405f9243d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$21,774** (16,774 USDT, 5,000 USDT) |
| **Blocks** | 26555268-26555271 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $21,774 total (USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xda0c1131cbfea2194ae5a64c41cb990170094482` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$28,575** (9,530 USDT, 9,515 USDC, 9,529 USDT) |
| **Blocks** | 26555156-26555270 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $28,575 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x9472316eaa81114b38ba35c0b3cd8d162ac687a8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$73,705** (19 WETH, 9,309 USDT, 49,920 DAI, 10,980 USDC, 3,477 USDC) |
| **Blocks** | 26555182-26555270 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $73,686 total (USDC, DAI, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x51497124089abdec0d3749d6db082f66ca03750a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$91,583** (40,707 USDC, 50,876 USDC) |
| **Blocks** | 26555165-26555260 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $91,583 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x43f3c2464359f30025fa0374a0f080a7e24aafa8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$51,961** (51,961 USDC) |
| **Blocks** | 26555251-26555251 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $51,961 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xf2e7d75f392e7b65cdcda00c24650e5d4ab295e9` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$185,499** (185,499 USDC) |
| **Blocks** | 26555249-26555249 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $185,499 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x585d44727129b9c69791b10238ca605932938b4f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$221,451** (15,434 USDT, 54,101 USDT, 52,731 USDC, 47,667 USDT, 51,518 USDT) |
| **Blocks** | 26555169-26555241 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $221,451 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x29a7626d5101941ccce5c77b898fad693f989589` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$12,400** (6,200 USDT, 6,200 USDC) |
| **Blocks** | 26555172-26555225 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $12,400 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #35: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x37305b1cd40574e4c5ce33f8e8306be057fd7341` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$32,761** (23,778 USDC, 7,667 USDC, 1,316 USDC) |
| **Blocks** | 26555157-26555211 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $32,761 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xf78aa2b2755aafdd06a455573a0ab4709071b096` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$18,717** (18,717 USDC) |
| **Blocks** | 26555197-26555197 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $18,717 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #37: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x2d90ebffc87bbe29e4d78e7627adfe9d0f3d7978` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$105,474** (54,023 USDC, 51,451 USDC) |
| **Blocks** | 26555169-26555195 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $105,474 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #38: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x7bb6f683d6defd7d82c6f4198fed7073160ca848` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$14,862** (1 WETH, 14,861 USDT) |
| **Blocks** | 26555161-26555183 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $14,861 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #39: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x2a426b6b4589a3a44a053da440c45ff41e16f52c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$265,809** (130,786 USDC, 135,023 USDC) |
| **Blocks** | 26555159-26555172 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $265,809 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #40: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x707663bf144279ee7658dde4b17b55f1e0a4448b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$51,318** (51,318 USDC) |
| **Blocks** | 26555169-26555169 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 110.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $51,318 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #41: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0xebef2aed95a5219ad2da2942ad27df26c68620df` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **10** token transfers totaling **$901** (50 USDT, 150 USDT, 150 USDC, 50 USDT, 50 USDT) |
| **Blocks** | 26555202-26555323 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 100.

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
- **stablecoin_mixing** (+100) — 10 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $901 total (USDC, USDT) from 1 unique sender(s) — 5 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #42: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0x98ac5b90e4562baee0ed3989fc587dfe3ca7d9b5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **10** token transfers totaling **$1,495** (100 USDT, 200 USDT, 150 USDT, 100 USDT, 115 USDT) |
| **Blocks** | 26555254-26555285 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 100.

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
- **stablecoin_mixing** (+100) — 10 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,495 total (USDT) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #43: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0x8eb3efea8a3e46c145a13b5873c6e5c129e5d787` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$1,500** (500 DAI, 150 USDC, 200 USDC, 500 DAI, 150 USDC) |
| **Blocks** | 26555164-26555237 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 100.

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
- **stablecoin_mixing** (+100) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,500 total (USDC, DAI) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #44: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe0554a476a092703abdb3ef35c80e0d76d32939f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **6** token transfers totaling **$487** (0 WETH, 0 WETH, 0 WETH, 295 USDC, 0 WETH) |
| **Blocks** | 26555177-26555335 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $486 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #45: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1a6a47f4080eaa48ee66aaa8893c3ae9edd0553d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **15** token transfers totaling **$828** (355 USDC, 0 WETH, 0 WETH, 1 WETH, 0 WBTC) |
| **Blocks** | 26555163-26555333 |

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $825 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #46: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x543e24a3d7c52f14579199e2a8e806f48a87fe77` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$355** (355 USDT) |
| **Blocks** | 26555333-26555333 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $355 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #47: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xf7ff74d63a2ce2ad217be0b6bd529084875e88bf` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,720** (1,720 DAI) |
| **Blocks** | 26555330-26555330 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,720 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #48: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x562887d088649e2ab7eb4a6c8dc0301617596c89` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$4** (2 USDT, 2 USDT) |
| **Blocks** | 26555263-26555328 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #49: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x11b815efb8f581194ae79006d24e0d814b7697f6` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,561** (1,561 USDT) |
| **Blocks** | 26555327-26555327 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,561 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #50: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe521ba88837b2726e5343cca91ada6f19f356c45` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$2,049** (2,049 USDT) |
| **Blocks** | 26555326-26555326 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,049 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #51: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x030d997b65fbfa28c2dd7fee3c7c584292549a94` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$5** (5 USDC) |
| **Blocks** | 26555322-26555322 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $5 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #52: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x06fd4eb2f2def33c1820444981b81c96f45df0fb` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$3,907** (1,562 USDT, 2,345 USDT) |
| **Blocks** | 26555314-26555322 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $3,907 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #53: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xf4792f0c8307634c9f9f9547502f97bb6fc79378` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** token transfers totaling **$2,023** (483 USDT, 0 WETH, 486 USDT, 1,052 USDC, 0 WETH) |
| **Blocks** | 26555209-26555321 |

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,021 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #54: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x66d41c3650a6fd41aa5980fab7c1545de36f2112` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** token transfers totaling **$4,681** (0 WETH, 1 WETH, 0 WETH, 0 WETH, 4,675 USDT) |
| **Blocks** | 26555158-26555318 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4,675 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #55: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x67336cec42645f55059eff241cb02ea5cc52ff86` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **20** token transfers totaling **$1,685** (0 WBTC, 0 WBTC, 0 WBTC, 0 WETH, 0 WBTC) |
| **Blocks** | 26555157-26555314 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,680 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #56: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x57281d1045b459e738393bfdfc17b8e961965474` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** token transfers totaling **$1,365** (200 USDT, 100 USDT, 350 USDC, 250 USDT, 200 USDC) |
| **Blocks** | 26555187-26555310 |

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
- **stablecoin_mixing** (+80) — 7 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,365 total (USDC, USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #57: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x955146345288ea9e78e927bdc67306a7446f0a0c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$2,000** (2,000 USDC) |
| **Blocks** | 26555310-26555310 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,000 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #58: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe41c726421007e133a59365432fe886a73b45126` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** token transfers totaling **$61,626** (1,120 USDT, 0 cbBTC, 0 cbBTC, 0 cbBTC, 0 WETH) |
| **Blocks** | 26555157-26555310 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,369 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #59: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x064a804e338083693b8efb4a7f440de608a72a3a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **12** token transfers totaling **$106,421** (8,501 USDC, 699 USDC, 489 TGC, 0 WETH, 0 WETH) |
| **Blocks** | 26555184-26555309 |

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $9,235 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #60: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbee3211ab312a8d065c4fef0247448e17a8da000` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** token transfers totaling **$4,166** (21 LINK, 486 USDC, 0 WETH, 0 WETH, 1,163 USDC) |
| **Blocks** | 26555212-26555309 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4,145 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #61: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x316499b831cb8469bdacf714a68e5157c52d07b3` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$250** (250 USDC) |
| **Blocks** | 26555303-26555303 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $250 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #62: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9fd2398549ded499033bf068e805d139bee88ddc` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$25** (25 USDT) |
| **Blocks** | 26555301-26555301 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $25 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #63: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x52585979f9eabff97d818732cbce49d846ebd48e` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$700** (700 USDT) |
| **Blocks** | 26555300-26555300 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $700 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #64: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x48cf4b895a76ad030c56ec7f1759aa6433dc9677` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$50** (50 DAI) |
| **Blocks** | 26555295-26555295 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $50 total (DAI) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #65: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3416cf6c708da44db2624d63ea0aaef7113527c6` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$722** (722 USDC) |
| **Blocks** | 26555292-26555292 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $722 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #66: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa7b1d3a045fe9566513f3ecc858469640c88be29` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,250** (1,250 USDC) |
| **Blocks** | 26555292-26555292 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,250 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #67: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xba12222222228d8ba445958a75a0704d566bf2c8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** token transfers totaling **$175** (0 WETH, 93 DAI, 0 WETH, 0 WETH, 0 WETH) |
| **Blocks** | 26555164-26555289 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $175 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #68: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd2666ef1f105e504034cf87af517a121c59f46f4` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** token transfers totaling **$3,653** (0 WETH, 0 WETH, 101 USDC, 1 WETH, 3,001 USDT) |
| **Blocks** | 26555169-26555286 |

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $3,652 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #69: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xad53dc8c61bb6ab90b13305e178109620d36599f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$35** (35 USDC) |
| **Blocks** | 26555285-26555285 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $35 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #70: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x5bb0f8014904931cad0fc0960e0c9a61b45e1892` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$400** (400 USDT) |
| **Blocks** | 26555281-26555281 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $400 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #71: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1074526386cf34da62ffe4b06b47f0f560d58f17` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** token transfers totaling **$651** (300 USDC, 151 USDT, 200 USDT) |
| **Blocks** | 26555177-26555272 |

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $651 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #72: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa8947692426bbba2354328055c9bed7e00a05c21` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$770** (506 USDT, 264 USDC) |
| **Blocks** | 26555229-26555266 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $770 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #73: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x23878914efe38d27c4d67ab83ed1b93a74d4086a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDT) |
| **Blocks** | 26555260-26555260 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $500 total (USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #74: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3977f9b1f4912a783b44aba813da388ac73a1428` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$2,996** (2,996 USDC) |
| **Blocks** | 26555256-26555256 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,996 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #75: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xdcf7612fca2093a607e797238f47f804eca25728` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$199** (199 USDC) |
| **Blocks** | 26555253-26555253 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $199 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #76: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9787d931e3272c2535f7094d076ba1c07f54a9a8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$200** (200 USDT) |
| **Blocks** | 26555253-26555253 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $200 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #77: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xff8585a5e085900b8a087743d4b6eeb39a68ddc0` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$26** (26 USDC) |
| **Blocks** | 26555251-26555251 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $26 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #78: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd8f05679dc6cedd4f230afaa4b7ca7d7cde61e0e` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$327** (327 USDC) |
| **Blocks** | 26555251-26555251 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $327 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #79: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x2a2cac3886d7890c5a538d1cf86b517ab4f20a93` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$100** (100 USDC) |
| **Blocks** | 26555236-26555236 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $100 total (USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #80: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x37973560f9bc761296767931107541fa35eb0637` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,500** (1,500 USDT) |
| **Blocks** | 26555232-26555232 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,500 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #81: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9bd3befca3660d38f5125c48bb21bef3e8789787` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$4** (2 USDT, 2 USDT) |
| **Blocks** | 26555231-26555232 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #82: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x89a6e4ff417b1211f9ec5cad1821e96cbcb16584` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$5,132** (1 WETH, 5,132 USDC) |
| **Blocks** | 26555191-26555230 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $5,132 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #83: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x02ba0b43ee0f4792c752bd7963edb387e6d6f41a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$8,000** (8,000 USDC) |
| **Blocks** | 26555225-26555225 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $8,000 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #84: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x7411f667ceb2c7049f38c2b4dd78a9ec3f757cbe` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,667** (1,667 USDT) |
| **Blocks** | 26555219-26555219 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,667 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #85: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x454ce1d2bbea58c7b3b68ae9574ff2501d23eae3` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,664** (1,664 USDC) |
| **Blocks** | 26555219-26555219 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,664 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #86: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x89a2cdb955453817e5929a38640f069651bd1c22` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1** (1 USDT) |
| **Blocks** | 26555217-26555217 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #87: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x39b18b6bfb6673f997e7b79e3ae3e915d8046a99` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,000** (1,000 USDT) |
| **Blocks** | 26555212-26555212 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,000 total (USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #88: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x4f95c5ba0c7c69fb2f9340e190ccee890b3bd87c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$3,496** (3,496 USDC) |
| **Blocks** | 26555207-26555207 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $3,496 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #89: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbeeb9eee061925cc6d2122f05a4e6536f0feb000` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$3,323** (3,323 USDC) |
| **Blocks** | 26555195-26555195 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $3,323 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #90: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x56c89b8ee8e5100fad18c5bf73be24409665943f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,000** (1,000 USDC) |
| **Blocks** | 26555191-26555191 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,000 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #91: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x31ac258b911af9a0d2669ebdfc4e39d92e96b772` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDC) |
| **Blocks** | 26555190-26555190 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $500 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #92: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x71682059541451173dbd9918081c62bcb2d4f067` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$499** (499 USDC) |
| **Blocks** | 26555190-26555190 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $499 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #93: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x4d68b530920d26c3b01c99fecc19e21011b72bbd` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDT) |
| **Blocks** | 26555190-26555190 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $500 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #94: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9504c1b93b260c821fa50eef9ab905fe2ce53b48` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$150** (150 USDT) |
| **Blocks** | 26555187-26555187 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $150 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #95: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9332935e6045dff93d3d335ce90fe0afd888f904` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$71** (71 USDC) |
| **Blocks** | 26555185-26555185 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $71 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #96: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbf1b890f92b2f7deb2863ba79ec7420c04ae9571` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$80** (80 USDT) |
| **Blocks** | 26555182-26555182 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $80 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #97: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xdeb1432884ac4919c055ae9690ee735531f2a8f7` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$50** (50 USDT) |
| **Blocks** | 26555182-26555182 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $50 total (USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #98: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0c6282be8b475e8c13a81c32a7dae00c4f79c92a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$3,850** (1,285 USDC, 2,565 USDC) |
| **Blocks** | 26555169-26555179 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $3,850 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #99: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x17167ac4dbf5577bad9751b8a5a3c29c9ba04285` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$5,148** (5,148 USDT) |
| **Blocks** | 26555179-26555179 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $5,148 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #100: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x7d5a6c6898bcfba13fda061a89b5ea8bdc81dae5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$51** (51 USDC) |
| **Blocks** | 26555167-26555167 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $51 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #101: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc3d03e4f041fd4cd388c549ee2a29a9e5075882f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$69** (69 DAI) |
| **Blocks** | 26555164-26555164 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $69 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #102: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8a1461c2b1120466774b357e6c22b9f30e943b53` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1** (1 USDT) |
| **Blocks** | 26555161-26555161 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #103: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3fddb5cf1e8e5696e1c76bf15f454e04cf161c66` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$5,136** (5,136 USDC) |
| **Blocks** | 26555160-26555160 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $5,136 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #104: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbea66d65efe7bd4783f62414e3805a7be192d140` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$100** (100 USDC) |
| **Blocks** | 26555159-26555159 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $100 total (USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #105: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x26a6fdc06622895d76ff0557711b08332f51bbc8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555314-26555322 |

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
| Wallet Age | 128 days |
| Total Transactions | 7535 |
| Current Balance | 0.153296 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #106: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x4c5213672f972ae8e3d39d7e3e83d47d39e2f739` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555274-26555274 |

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
| Wallet Age | 253 days |
| Total Transactions | 23605 |
| Current Balance | 0.732338 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #107: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x3980daa7eaad0b7e0c53cfc5c2760037270da54d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555140-26555239 |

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
| Wallet Age | 443 days |
| Total Transactions | 135758 |
| Current Balance | 39.307820 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #108: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x95480d3f27658e73b2785d30beb0c847d78294c7` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555224-26555224 |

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
| Wallet Age | 755 days |
| Total Transactions | 311815 |
| Current Balance | 5.965798 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #109: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x80a68197d96f832ec658847510b231bc1f9375f9` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555219-26555219 |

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
| Wallet Age | 93 days |
| Total Transactions | 2736 |
| Current Balance | 0.143943 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #110: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xd90acddac86eeeaba70f35a218929c795621607e` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555211-26555211 |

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
| Wallet Age | 261 days |
| Total Transactions | 18015 |
| Current Balance | 0.502211 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #111: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xa883710b6dbf008a1cc25722c54583e35884a209` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555143-26555143 |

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
| Wallet Age | 884 days |
| Total Transactions | 37126 |
| Current Balance | 0.487904 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #112: LOW — Score 55

| | |
|---|---|
| **Sender** | `0x784a9d0d447dec8839d6ebedeab7b0add5f608fc` |
| **Target** | EtherFi Liquidity Pool (eETH) (`0x308861a430be4cce55...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555291-26555291 |

### 💬 What Happened
A wallet was caught interacting with EtherFi Liquidity Pool (eETH). Our engine flagged it at score 55.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**LOW (rule score 55)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1719 days |
| Total Transactions | 133 |
| Current Balance | 0.000331 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 55):
- **lrt_restaking** (+55) — Deposit to EtherFi Liquidity Pool (eETH) — LRT restaking pool

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #113: LOW — Score 55

| | |
|---|---|
| **Sender** | `0x0746a0a8d4344b5ed19034e97452d1aef5be8bdc` |
| **Target** | EtherFi Liquidity Pool (eETH) (`0x308861a430be4cce55...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555230-26555230 |

### 💬 What Happened
A wallet was caught interacting with EtherFi Liquidity Pool (eETH). Our engine flagged it at score 55.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**LOW (rule score 55)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 201 days |
| Total Transactions | 175 |
| Current Balance | 30.418428 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 55):
- **lrt_restaking** (+55) — Deposit to EtherFi Liquidity Pool (eETH) — LRT restaking pool

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #114: LOW — Score 55

| | |
|---|---|
| **Sender** | `0x2a1ca9f8a754a78291adec9efd30b22185333321` |
| **Target** | EtherFi Liquidity Pool (eETH) (`0x308861a430be4cce55...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26555225-26555225 |

### 💬 What Happened
A wallet was caught interacting with EtherFi Liquidity Pool (eETH). Our engine flagged it at score 55.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**LOW (rule score 55)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1797 days |
| Total Transactions | 150 |
| Current Balance | 0.000533 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 55):
- **lrt_restaking** (+55) — Deposit to EtherFi Liquidity Pool (eETH) — LRT restaking pool

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**114 suspicious findings** detected across 114 unique wallets. Highest risk score: **195**.

| | |
|---|---|
| 🔴 CRITICAL | 12 |
| 🟠 HIGH | 31 |
| Wallets flagged | 114 |
| Suspicious value | 0.0000 ETH ($0) + $2,563,475 in stablecoins |
| Blocks scanned | 26555136 — 26555335 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 2 of 25 attempted analyses this run.
