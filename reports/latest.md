# 🔥 AML Roaster Report
**2026-12-24 05:21 UTC** · Ethereum Mainnet · ETH $1,534.11
**Blocks:** 26697902 — 26698101 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26697902 to 26698101 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x49406f6d3690957ad15461bcd9befa6ac9a91862` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **65** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697903-26698101 |

### 💬 What Happened
A single wallet sent 65 very small ETH deposits—each practically zero—to a smart contract that handles cross‑chain swaps. It's like someone dropping 65 tiny coins into a slot machine that hides where they came from. The total value is effectively zero, but the sheer number and identical size of the transfers raise eyebrows.

### 🔥 The Roast
So this address decided to play a game of "How many times can I send a zero‑value ETH and still look like a normal user?" The engine gave it a 70 on structuring (the fancy term for smurfing) because 65 identical deposits are basically a textbook smurfing playbook. Then a 60 on peel_chain_linear—because the deposits came one after another like a perfectly straight line of Lego bricks. And a 65 on bridge_hop, because it bounced off the CoW Protocol GPv2Settlement, a bridge that’s basically the blockchain equivalent of a shady alleyway where your money gets a new identity. If you’re looking for a plot twist, this is the plot: lots of zeros, lots of hops, lots of suspicion.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, peel chain layering, and bridge hop activity with 65 identical zero-value deposits signals high AML risk.**

Flag the sender wallet for enhanced monitoring and initiate a manual review; consider filing a suspicious activity report if further suspicious behavior is observed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 60 days |
| Total Transactions | 40475 |
| Current Balance | 1.059187 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 65 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 65 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x49406f6d3690957ad15461bcd9befa6ac9a91862) performed 65 identical 0.0000 ETH transfers to the CoW Protocol GPv2Settlement address (0x9008d19f58aabd9ed0d60971565aa8510560ab41) within blocks 26697903‑26698101. According to the AML engine, this activity scored 70 on structuring (rule: structuring), 60 on peel_chain_linear (rule: peel_chain_linear), and 65 on bridge_hop (rule: bridge_hop). The wallet is only 60 days old, has 40,475 total transactions, and a current balance of 1.059187 ETH, indicating a high transaction volume with minimal residual funds. These patterns align with known layering and structuring tactics used to obscure the origin of funds.

</details>

---

## Finding #2: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xa7842153fde380a864726d0e91f14f6ffab7d46c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697967-26698097 |

### 💬 What Happened
The sender made 13 tiny deposits of 0 ETH into a specialized settlement contract. It’s like dropping a dozen identical paper clips into a box to hide how many you have. The total value is zero, but the pattern looks suspicious because they all look the same and go through a bridge.

### 🔥 The Roast
They scored 70 on structuring (meaning they tried to hide by making identical tiny deposits). They got 60 on peel_chain_linear (because they laid out a chain of deposits like a linear peel). And 65 on bridge_hop (because they hopped across a bridge to a settlement contract, like a spy using a secret tunnel). The wallet has been active for 569 days and has a balance of 1.341 ETH, so it’s not a new kid on the block. CRITICAL (rule score 195)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Initiate a manual review of the sender wallet and associated transactions. Flag the account for further monitoring and consider placing a temporary hold pending investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 569 days |
| Total Transactions | 81837 |
| Current Balance | 1.341290 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 13 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 13 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule [structuring] triggered with a score of 70 due to 13 identical 0.0000 ETH deposits. Rule [peel_chain_linear] triggered with a score of 60 for the sequential deposit pattern. Rule [bridge_hop] triggered with a score of 65 for the transfer to CoW Protocol GPv2Settlement, a cross‑chain bridge. The sender wallet has 81837 total transactions and a current balance of 1.341290 ETH, indicating a well‑used account. This activity warrants a suspicious activity report under the applicable AML guidelines.

</details>

---

## Finding #3: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x1b2e668df159c7e06fec46bfc5949d0f7029ec04` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **15** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697929-26698097 |

### 💬 What Happened
A single wallet sent 15 tiny, identical deposits of 0 ETH to a smart contract that handles trade settlements. Think of it like dropping 15 empty envelopes into a slot that hides who sent them and where they’ll end up. The total value was zero, but the pattern itself looks suspicious because it's so uniform and repetitive.

### 🔥 The Roast
Looks like this wallet tried to smuggle money but forgot to actually pack anything in the bag—15 zero‑ETH deposits is like a magician pulling a rabbit out of a hat that never had a rabbit to begin with. The structuring rule caught it because all 15 moves were the same, and the peel_chain_linear rule was like a detective noticing the same fingerprints on each envelope. CRITICAL (rule score 195)

### 🎯 Verdict & Next Steps
**CRITICAL: The combined structuring, peel chain layering, and bridge hop signals a high likelihood of illicit layering activity.**

Flag the transaction for manual AML review, trace any subsequent outflows from the CoW Protocol address, and monitor the wallet for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 249 days |
| Total Transactions | 25666 |
| Current Balance | 1.620583 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 15 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 15 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The account exhibits a classic structuring pattern (Rule: structuring, score 70) with 15 identical zero‑ETH deposits, indicating an attempt to avoid detection by splitting funds into small amounts. A peel_chain_linear pattern (Rule: peel_chain_linear, score 60) is evident, as the deposits were made sequentially, suggesting layering to obscure origin. Additionally, a bridge_hop (Rule: bridge_hop, score 65) is present, showing the funds were routed through the CoW Protocol GPv2Settlement, a known cross‑chain bridge used to obfuscate transaction trails. This combination of patterns warrants a high‑risk assessment and requires further investigation.

</details>

---

## Finding #4: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x62cef54503869413073b1999d69fb44883e042d5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **11** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697915-26698095 |

### 💬 What Happened
The wallet sent 11 almost identical, tiny amounts of ETH to a DeFi settlement contract. It’s like someone repeatedly dropping the same empty bottle into a vending machine slot, hoping the machine will accept it as a real purchase. No real money moved, but the pattern looks like a trick to hide a single transaction by breaking it into many copies.

### 🔥 The Roast
You sent 11 zero‑eth packets to a settlement contract—nice try, but that’s just a digital version of dropping 11 empty water bottles into a slot and hoping the machine gives you a soda. The engine flagged it as "structuring" (splitting a single transaction into many tiny ones to avoid detection), "peel_chain_linear" (layering by peeling the onion one layer at a time), and "bridge_hop" (jumping from one chain to another like a caffeinated kangaroo). In short, you’re playing hide‑and‑seek with your coins, and the system caught you. If only your stealth skills were as good as your accounting skills…

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag this account for manual compliance review, request additional source‑of‑funds information, and monitor subsequent activity for further suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 27 days |
| Total Transactions | 12584 |
| Current Balance | 0.383072 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 11 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 11 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x62cef54503869413073b1999d69fb44883e042d5) performed 11 consecutive deposits of 0.0000 ETH to the CoW Protocol GPv2Settlement contract within blocks 26697915-26698095. This activity triggered the engine’s structuring rule (score 70), indicating repeated identical deposits designed to obscure a single transaction. The peel_chain_linear rule (score 60) identified a linear peel chain, showing layering intent. CRITICAL (rule score 195) CRITICAL (rule score 195)

</details>

---

## Finding #5: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x2a246c8e4a76de5044e5bf59388340566c9e4bf5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **11** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697940-26698094 |

### 💬 What Happened
The wallet sent eleven tiny, zero‑value packets to a smart contract that settles trades. It’s like a cashier dropping a stack of invisible coins into a slot that hides who paid. The sender’s account is only 14 days old but already has over twelve thousand transactions, so it looks like a new bot doing a lot of noise.

### 🔥 The Roast
This is a textbook case of structuring (splitting money into tiny amounts to dodge detection). Eleven identical 0 ETH deposits? That’s like a spammer trying to send a postcard to every mailbox in town but with zero stamps. The wallet’s been active for only 14 days and has done 12,659 transactions—sounds like a high‑speed treadmill for money that never actually moves. And the bridge hop to CoW Protocol? That’s the cross‑chain equivalent of hitchhiking a taxi to a different city while still wearing the same hat.

### 🎯 Verdict & Next Steps
**CRITICAL — high composite score of 195 with evidence of structuring, peel chain, and bridge hop indicates a strong layering pattern requiring urgent review.**

Flag the transaction for manual compliance review, investigate the source and destination of funds, and consider applying a temporary hold pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 14 days |
| Total Transactions | 12659 |
| Current Balance | 0.114025 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 11 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 11 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The account performed 11 identical transfers of 0.0000 ETH to 0x9008d19f58aabd9ed0d60971565aa8510560ab41 (CoW Protocol GPv2Settlement). Rule structuring (smurfing) is triggered due to identical transaction amounts. Rule peel_chain_linear is triggered by the sequential pattern of these identical deposits. Rule bridge_hop is triggered by the cross‑chain bridge to the CoW settlement contract, indicating layering.

</details>

---

## Finding #6: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xa60ded4c899e7560dc4ca56b57fbab25c90addeb` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697908-26698093 |

### 💬 What Happened
Eight identical tiny deposits of 0 ETH were sent from a wallet that’s been active for 513 days straight into a CoW Protocol settlement contract. It’s like dropping eight empty envelopes into a bank’s slot to hide who actually mailed them—nothing moves, but the pattern looks suspicious.

### 🔥 The Roast
Looks like someone tried to smuggle a joke into the blockchain but forgot the punchline. They used structuring (splitting into almost zero amounts to dodge eyes), peel_chain_linear (a chain of identical moves that’s as straight as a paperclip), and bridge_hop (hopping over a cross‑chain bridge like a nervous kangaroo). Eight zero‑ETH transfers? That’s the blockchain version of a magician’s trick that just didn’t work. If you’re trying to hide money, at least send something that isn’t zero!

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the wallet for manual review, trace the origin of the funds, and consider additional monitoring for related addresses.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 513 days |
| Total Transactions | 64524 |
| Current Balance | 0.216586 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 8 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 8 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule: structuring – 8 identical 0 ETH transfers indicating a textbook smurfing attempt. Rule: peel_chain_linear – sequential similar deposits suggesting layering. Rule: bridge_hop – transfer to CoW Protocol GPv2Settlement (cross‑chain bridge) adding complexity. Evidence: transaction count 8, all amounts 0.0000 ETH, block range 26697908-26698093, no token transfers, wallet age 513 days, 64524 total tx, balance 0.216586 ETH, last activity 0 days ago.

</details>

---

## Finding #7: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x38e59dcce64ea3ddece4d98f77e70990fc8f430c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **11** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697918-26698086 |

### 💬 What Happened
Someone made 11 tiny deposits of exactly 0 ETH into a smart‑contract settlement address. It’s like someone repeatedly dropping empty envelopes into a mail slot—no money actually moved, but the pattern is suspicious.

### 🔥 The Roast
Looks like a crypto‑kid tried to smurf 0 ETH, like a kid who thinks dropping a zero‑size pizza in a box will get them a free meal. The structuring rule (meaning a bunch of identical small deposits to dodge detection) gave it a 70. Then the peel_chain_linear rule (like a chain of identical steps) added 60, and the bridge_hop rule (meaning the funds jumped into a cross‑chain settlement contract, a classic layering move) added 65. Bottom line: 11 zero‑value deposits is about as exciting as watching paint dry on a blockchain. The only thing missing is a real transaction to justify the hype.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of 11 identical zero‑value deposits and a cross‑chain bridge flags high structuring and layering risk.**

Flag the transaction for manual review, request source of funds and intent from the wallet owner, and consider placing a temporary hold pending further analysis.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 72 days |
| Total Transactions | 28734 |
| Current Balance | 1.514466 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 11 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 11 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x38e59dcce64ea3ddece4d98f77e70990fc8f430c) performed 11 consecutive deposits of 0.0000 ETH to the CoW Protocol GPv2Settlement address within block range 26697918-26698086. According to AML Engine scoring, this activity triggered structuring (score 70) due to identical small deposits, peel_chain_linear (score 60) indicating a linear layering pattern, and bridge_hop (score 65) reflecting a cross‑chain bridge transaction. The wallet is 72 days old, has 28,734 total transactions, and currently holds 1.514466 ETH, with no token transfers recorded. These patterns match known structuring and layering risks and warrant further investigation.

</details>

---

## Finding #8: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xb5e5ba15a5aa58df03d91549496d8cd67a15f858` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697952-26698073 |

### 💬 What Happened
The user sent four tiny, identical ETH deposits—each worth 0.0000 ETH—to a smart contract that settles trades on the CoW Protocol. It's like dropping four empty envelopes into the same mailbox slot, one after another, to hide the fact that the same sender is involved. The total value is $0, so nothing actually moved, but the pattern looks suspicious because the amounts are identical and the deposits are right next to each other in the blockchain.

### 🔥 The Roast
So this guy decided to do a classic smurfing stunt, sending 0.0000 ETH four times like a kid dropping plastic coins into a slot machine—except nobody wins anything. The engine flagged it with a 70 on structuring (meaning the sender is trying to dodge detection by splitting a tiny amount into several identical packets). Then a 60 on peel_chain_linear (so it’s like a chain of identical coins being peeled off one by one). And a 65 on bridge_hop (because the money hops to a cross‑chain bridge, as if it’s trying to take a detour to confuse the cops).

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the sender wallet for enhanced due diligence and request source‑of‑funds information. Monitor subsequent activity for additional structuring or layering patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 103 days |
| Total Transactions | 28902 |
| Current Balance | 0.025467 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 4 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 4 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits characteristics consistent with structuring (Rule: structuring) as all four deposits are identical at 0.0000 ETH, indicating an attempt to avoid detection thresholds. The peel_chain_linear pattern (Rule: peel_chain_linear) confirms a linear sequence of similar deposits, suggestive of layering. The bridge_hop (Rule: bridge_hop) indicates movement through a cross-chain bridge (CoW Protocol GPv2Settlement), increasing the complexity of tracing. CRITICAL (rule score 195)

</details>

---

## Finding #9: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x31954d31f7f51d4e4c87f3ed6a2a13c1ce85e46f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697936-26698040 |

### 💬 What Happened
The user sent three tiny, identical empty packages (0.0000 ETH) straight into a big, fancy shipping box called CoW Protocol, but the packages are all empty—like sending three invisible letters to a mailbox that doesn't show who wrote them.

### 🔥 The Roast
So this wallet is playing the game of 'copy-paste the same invisible coin three times'—that's structuring for the win (meaning they’re trying to hide the amount by breaking it into identical, zero‑value chunks). The pattern is so clean it’s got a peel chain (like a perfect stack of pancakes) and a bridge hop (they’re hopping over a bridge to a different layer of the blockchain). In other words, it’s a crypto version of someone sending three empty envelopes to a bank to trick the system. If this was a real person, they’d probably get a “You’re not fooling anyone” slap on the wrist. This is the kind of behavior that makes the compliance team pull out their magnifying glasses and say, “What’s the point?”

### 🎯 Verdict & Next Steps
**CRITICAL – The combination of structuring, peel chain, and bridge hop patterns in a newly active wallet with high transaction volume indicates a high risk of layering and obfuscation.**

Flag the wallet for manual compliance review, request source of funds documentation, and monitor for any subsequent large or cross‑chain transfers.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 19 days |
| Total Transactions | 671 |
| Current Balance | 0.178757 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule: structuring (score: 70) – three identical zero‑value deposits suggest an attempt to obfuscate transfer amounts. Rule: peel_chain_linear (score: 60) – the deposits are sequential and identical, indicating a layering pattern. Rule: bridge_hop (score: 65) – the destination is CoW Protocol GPv2Settlement, a cross‑chain bridge interface, which is commonly used to obscure the origin of funds. The sender’s wallet is only 19 days old, has a high transaction count (671) and a modest balance (0.178757 ETH), with no recent inactivity. These patterns collectively raise a red flag for potential layering and obfuscation of source funds.

</details>

---

## Finding #10: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x95480d3f27658e73b2785d30beb0c847d78294c7` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697915-26698036 |

### 💬 What Happened
The sender’s wallet sent five tiny, identical amounts of ETH—each just 0.0000—to a smart contract that helps settle trades. It’s like dropping five identical envelopes into the same slot of a vending machine, making it hard to tell who actually paid. The total value was effectively zero, so no money moved, but the pattern looks suspicious.

### 🔥 The Roast
You sent five 0.0000 ETHs like a magician performing the same trick five times, but nobody can see your identity because the contract hides it. The structuring score of 70 means you tried to break your deposits into bite‑sized pieces to dodge detection—classic smurfing. Peel chain linear at 60 shows you lined up those identical deposits like a row of dominoes. And that bridge hop of 65 means you tried to cross chains, maybe to make it even harder for anyone to follow the trail. Basically, you’re playing hide‑and‑seek with regulators, and they’re not impressed.

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of structuring, peel chain, and bridge hop patterns with a high composite score warrants immediate review.**

Flag the transaction for manual AML review, investigate the source of the sender’s ETH balance, and monitor subsequent activity for further layering or movement to potentially suspicious addresses.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 775 days |
| Total Transactions | 316371 |
| Current Balance | 13.186737 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 5 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 5 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule [structuring] flagged the five identical 0.0000 ETH deposits as potential smurfing. Rule [peel_chain_linear] identified a linear peel chain pattern with five sequential similar deposits, indicating layering. Rule [bridge_hop] flagged cross‑chain bridge activity via CoW Protocol GPv2Settlement, suggesting attempts to obscure the origin of funds. The composite score of 195 signals a high risk scenario that requires human review. CRITICAL (rule score 195)

</details>

---

## Finding #11: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x26a6fdc06622895d76ff0557711b08332f51bbc8` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697924-26697964 |

### 💬 What Happened
The sender made three identical, zero‑value ETH deposits to a smart contract that acts like a currency exchange. It’s like dropping three empty envelopes into a slot that hides who sent them, hoping the trail will look random. The whole thing happened in a single block window and involved no real money moving.

### 🔥 The Roast
You’re the first person to try smurfing with nothing—three packets of 0 ETH sent to a settlement contract, like dropping three empty envelopes into the bank to trick the audit. The structuring rule (meaning you broke a transaction into many tiny pieces) gave you 70, the peel_chain_linear rule (meaning you did it in a straight line) gave you 60, and the bridge_hop rule (meaning you hopped across a bridge to another chain) gave you 65. CRITICAL (rule score 195) Good luck convincing them that 0 ETH is legit.

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 195 indicates a high likelihood of suspicious layering and structuring activity that warrants immediate review.**

Flag the transaction for manual review and request additional context from the sender, such as source of funds and intent for the zero‑value transfers. If no legitimate explanation is provided, consider freezing the wallet and notifying relevant authorities.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 148 days |
| Total Transactions | 8583 |
| Current Balance | 0.186217 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The sender, wallet 0x26a6fdc06622895d76ff0557711b08332f51bbc8, executed three consecutive ETH transfers of 0.0000 each to address 0x9008d19f58aabd9ed0d60971565aa8510560ab41 (CoW Protocol GPv2Settlement). The pattern satisfies Rule: structuring (score 70) due to identical micro‑deposits, Rule: peel_chain_linear (score 60) indicating a peel chain, and Rule: bridge_hop (score 65) for crossing a bridge to a settlement contract. CRITICAL (rule score 195) Further investigation is warranted.

</details>

---

## Finding #12: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0xe2ce70667a729859c1d01f1fc0001fcc0333279b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **14** token transfers totaling **$21,000** (1,000 USDC, 500 USDC, 1,000 USDC, 500 USDC, 2,500 USDC) |
| **Blocks** | 26697982-26698088 |

### 💬 What Happened
A single wallet sent 14 separate USDC payments totalling about $21,000 into a crypto trading protocol's settlement system. Think of it like dropping 14 identical packages into a slot machine that then sends the money to another place, but the sender never shows up again. The amounts are all round numbers, which is a red flag for mixing money.

### 🔥 The Roast
Looks like this wallet tried to do the ultimate 'USDC hide-and-seek' game—14 round numbers, all the same, into CoW's settlement. It's like a magician pulling coins from a hat, but the hat was a protocol that instantly shuffles them. The engine gave it a 130, which is basically saying 'this is a high-five to suspicious activity'. If you want to play hide-and-seek with regulators, maybe try a different game. HIGH (rule score 130)

### 🎯 Verdict & Next Steps
**HIGH — the pattern of multiple round-number USDC transfers to a settlement protocol indicates significant layering risk.**

Initiate enhanced due diligence on the sender wallet, request source of funds, and monitor for further activity. If internal policy allows, consider temporarily freezing the wallet pending investigation.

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
- **stablecoin_mixing** (+130) — 14 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $21,000 total (USDC) from 1 unique sender(s) — 9 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The AML engine flagged the transaction under rule stablecoin_mixing. Evidence: 14 USDC transfers from a single sender to CoW Protocol GPv2Settlement, totaling $21,000 with 9 round-number amounts, indicative of denomination layering. The pattern suggests potential layering to obscure origin. HIGH (rule score 130)

</details>

---

## Finding #13: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0xefac974873e1a358fd99c31cd132e8a3a13ba180` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$10,000** (5,000 USDC, 5,000 USDC) |
| **Blocks** | 26698029-26698059 |

### 💬 What Happened
A single sender moved $10,000 worth of USDC to a settlement system, but instead of one big payment, they split it into two neat $5,000 chunks. Think of it like someone dropping a $10,000 envelope into a mailbox that hides who sent it, then doing it again in the next slot. The result is a suspiciously clean split that hides the original source.

### 🔥 The Roast
So the sender decided to play a game of hide‑and‑seek with their $10,000, splitting it into two tidy $5k pieces and sending them to CoW Protocol GPv2Settlement (a decentralized exchange's settlement system). It's like a magician pulling two identical rabbits out of a hat, except the hat is a blockchain transaction and the rabbits are stablecoins. The engine gave this act a 130 score on stablecoin_mixing—high enough to make any compliance officer's alarm bells ring louder than a doorbell in a quiet library. If you think splitting money is clever, just remember the rule: stablecoin_mixing (meaning the transaction pattern looks like an attempt to obscure the origin of funds).

### 🎯 Verdict & Next Steps
**HIGH — The composite score of 130 for stablecoin mixing indicates a high risk pattern involving suspicious round‑number transfers to a settlement protocol.**

Flag the transaction for manual review, request source‑of‑funds documentation, and monitor the sender’s address for any additional related activity.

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
- **stablecoin_mixing** (+130) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $10,000 total (USDC) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits characteristics of stablecoin mixing, as defined by the rule stablecoin_mixing, with a composite score of 130. Evidence includes two USDC transfers of 5,000.0000 each, totaling $10,000, from a single sender to the CoW Protocol GPv2Settlement contract within blocks 26698029-26698059. The sender's wallet profile shows no ETH balance, unknown age, and unspecified transaction count, increasing the risk of anonymity. HIGH (rule score 130)

</details>

---

## Finding #14: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x00000000000014aa86c5d3c41765bb24e11bd701` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **47** token transfers totaling **$16,420** (250 USDC, 200 USDC, 200 USDC, 150 USDC, 1,001 USDT) |
| **Blocks** | 26697903-26698101 |

### 💬 What Happened
A single wallet sent 47 different amounts of stablecoins—like a person dropping 47 envelopes with varying amounts of cash into a mailbox that scrambles who sent them—into the CoW Protocol settlement system, totaling $16,420 in USDC and USDT. The transfers were spread across a few blocks (26697903-26698101), making it hard to trace back to a single source.

### 🔥 The Roast
HIGH (rule score 110) 47 tiny transfers to the CoW Protocol GPv2Settlement—like a spammy post office—suggests the sender is trying to layer the funds. The transaction count and block spread make it clear: this is not a legitimate bulk payment, it's a textbook case of mixing. If you’re looking for a smooth, clean transfer, this guy is the opposite of that—he’s the human equivalent of a broken chain of custody.

### 🎯 Verdict & Next Steps
**HIGH — the high number of small stablecoin transfers to a settlement protocol indicates potential layering and obfuscation.**

Flag this activity for manual review, trace the source of the stablecoins, and monitor the sender and receiver addresses for additional suspicious behavior.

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
- **stablecoin_mixing** (+110) — 47 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $16,420 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Suspicious activity reported: a single sender (0x00000000000014aa86c5d3c41765bb24e11bd701) executed 47 stablecoin transfers to the CoW Protocol GPv2Settlement address (0x9008d19f58aabd9ed0d60971565aa8510560ab41) within block range 26697903-26698101. The total value was $16,420, composed of USDC and USDT amounts, indicating a potential layering and obfuscation pattern. HIGH (rule score 110) HIGH (rule score 110)

</details>

---

## Finding #15: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x2d932821651ed531663c7ee74360975125c0b1ed` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **10** token transfers totaling **$68,855** (0 PAXG, 3 WETH, 0 WETH, 0 WETH, 61,883 USDC) |
| **Blocks** | 26697940-26698094 |

### 💬 What Happened
A user moved about $68,855 worth of stablecoins into a DeFi settlement protocol, a bit like dropping a large parcel into a hidden mailbox that makes it hard to see who actually sent it. The transfers were split across ten small movements, giving the appearance of a normal user but actually hiding the money’s origin. The wallet that sent the funds shows no visible balance or recent activity, adding to the mystery.

### 🔥 The Roast
Scored a whopping 110 on the stablecoin_mixing rule (meaning the engine thinks this looks like someone using a coin‑mixing service to hide where the money came from). Ten tiny transfers of USDC and a splash of WETH to the CoW Protocol GPv2Settlement (which is basically a fancy vending machine for crypto trades) make it look like a regular user, but it’s really a slick way to keep the trail fuzzy. The sender’s address is a ghost in the blockchain, with no visible balance and an unknown history—like a magician who disappears before the applause. If you’re hoping to trace the money, this is as useful as a map with all the streets scratched out. HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag the transaction set for manual compliance review, verify source of funds and KYC information, and consider filing a suspicious activity report if further evidence of illicit activity surfaces.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $61,986 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction set exhibits characteristics of the stablecoin_mixing rule (Rule ID: STABLECOIN_MIXING) with a composite score of 110, involving 10 transfers totaling $68,855 USD, predominantly in USDC (61,883 USDC). The movements were routed through CoW Protocol GPv2Settlement, a known layer-2 settlement layer, which can facilitate obfuscation of source and destination addresses. The sender’s wallet has no current balance and lacks recent activity data, raising concerns about account hygiene and potential layering. HIGH (rule score 110)

</details>

---

## Finding #16: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xdfe9d70aeb423c496d962aea31ed152aa07f668a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$28,948** (13,074 USDT, 15,874 USDT) |
| **Blocks** | 26698064-26698089 |

### 💬 What Happened
Two separate USDT transfers totaling $28,948 were sent from a single address to a settlement protocol. Think of it like dropping two packages into a mail slot that hides who put them there, and the mail slot is actually a smart contract that just passes the money on. The sender’s history is basically a blank slate, so the only clue we have is the pattern of the transfers.

### 🔥 The Roast
Scored a whopping 110 on the stablecoin_mixing rule (meaning the engine thinks this is like a magician’s card shuffle, but with dollars). Two USDT transfers, two blocks apart, and a zero ETH balance – the kind of profile that makes you wonder if the sender just has a very strict no-crypto policy. If you’re looking for a plot twist, the CoW Protocol is basically the Swiss bank of the blockchain, and this transaction is the equivalent of sending cash through a secret tunnel. The fact that the sender’s wallet age and activity are unknown just adds to the “mystery shopper” vibe. Bottom line: it’s a textbook case of someone trying to hide where the money came from, and the system is screaming for a human to look closer.

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag the transaction for manual review by the AML team; request source of funds documentation and trace the origin of the USDT. Consider monitoring the sender address for additional suspicious activity and applying a temporary hold if further red flags emerge.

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
- **stablecoin_mixing** (+110) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $28,948 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction activity consists of two USDT transfers (13,074.2166 and 15,873.6936) totaling $28,948, both directed to the CoW Protocol GPv2Settlement contract. This pattern triggers the stablecoin_mixing rule, resulting in a composite score of 110, which indicates high risk for potential mixing or layering of funds. HIGH (rule score 110) The activity occurs within block range 26698064-26698089, with no other corroborating transactions from the sender’s address.

</details>

---

## Finding #17: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x8f10b468b06c6fd214b65f87778827f7d113f996` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$53,916** (52,326 USDC, 1,226 ONDO, 326 CRV, 38 LINK) |
| **Blocks** | 26697937-26698059 |

### 💬 What Happened
The sender shuffled a bundle of stablecoins, a little CRV, a dash of LINK, and a sprinkle of ONDO into a CoW Protocol settlement contract, as if dropping a mixed bag of groceries into a vending machine that hides who bought what. In plain terms, they moved about $53,916 worth of crypto into a system that mixes funds from many sources, making it hard to trace who actually owns the money.

### 🔥 The Roast
Looks like someone decided to play crypto Monopoly and bought a whole lot of property at once, only to dump it into a mixing machine that turns your money into a shapeshifter. The engine gave it a 110 on the stablecoin_mixing rule (meaning this address is basically a one‑liner in the ‘I’m hiding my money’ club). If you think a single transaction is a red flag, try stacking four like this and you’ll get the full horror‑show. It’s like mixing all your laundry in one basket and hoping no one notices you still have the shirt with the missing button.

### 🎯 Verdict & Next Steps
**HIGH – the transaction exhibits a classic stablecoin mixing pattern with a large single‑sender transfer, meeting the engine’s 110 score threshold for suspicious activity.**

Flag the transaction for manual review by the compliance team, and request additional context on the sender’s source of funds and any related on‑chain activity. If further evidence of illicit intent emerges, consider escalation to AML investigation.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $52,326 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction sequence (block range 26697937-26698059) involved four token transfers totaling $53,916, with $52,326 in USDC, 1,226 in ONDO, 326 in CRV, and 38 in LINK, all sent from 0x8f10b468b06c6fd214b65f87778827f7d113f996 to the CoW Protocol GPv2Settlement contract (0x9008d19f58aabd9ed0d60971565aa8510560ab41). Under Rule stablecoin_mixing, this pattern meets the threshold for a high‑risk mixing activity due to the large stablecoin transfer from a single sender. HIGH (rule score 110)

</details>

---

## Finding #18: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x2e69797d37e888d62974a1ffa20816a5f55f898d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$299,508** (45,049 USDT, 5,005 USDT, 100,103 USDT, 49,249 USDT, 100,102 USDT) |
| **Blocks** | 26697997-26698053 |

### 💬 What Happened
A single wallet sent five separate USDT payments, totalling almost $300,000, to a decentralized exchange settlement address. HIGH (rule score 110)

### 🔥 The Roast
So this wallet decided to do a 'five‑star' stablecoin buffet, sending $45k, $5k, $100k, $49k, and another $100k to the same smart contract. It’s like ordering five separate pizza slices from the same box and then putting them all in a single bag—clearly an attempt at making the trail as confusing as a pizza delivery on a foggy night. The engine flagged it with a stablecoin_mixing score of 110, which basically means the system thinks this is a classic case of ‘I’m sending the money, but no one will ever know where it came from.’

### 🎯 Verdict & Next Steps
**HIGH due to the large transaction volume and a composite stablecoin_mixing score of 110 indicating potential layering and obfuscation.**

Flag the wallet for manual review; investigate the origin of the USDT and any downstream recipients, and consider requesting additional KYC information if the sender is a regulated entity.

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
- **stablecoin_mixing** (+110) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $299,508 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The wallet identified by 0x2e69797d37e888d62974a1ffa20816a5f55f898d executed five USDT transfers totaling $299,508 to the CoW Protocol GPv2Settlement address (0x9008d19f58aabd9ed0d60971565aa8510560ab41) within blocks 26697997-26698053. This activity triggered the stablecoin_mixing rule (score: 110) due to multiple stablecoin transfers from a single sender to a settlement contract, raising concerns of layering and obfuscation. HIGH (rule score 110) HIGH (rule score 110)

</details>

---

## Finding #19: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xfe5a895e8d46cca08c206d1f9517a793c942fbb4` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$294,204** (45,003 USDC, 100,001 USDC, 49,199 USDC, 100,001 USDC) |
| **Blocks** | 26697997-26698053 |

### 💬 What Happened
Someone moved about $294,000 worth of USDC in four separate chunks into a smart contract that handles trades on the CoW Protocol, like dropping a pile of money into a black box that hides who sent it. The sender’s address has no clear history, so the origin of the funds is basically a mystery. This pattern looks like someone might be trying to blend multiple transfers together, which is a red flag.

### 🔥 The Roast
The sender’s wallet is a ghost—no activity, no balance, basically a digital "I’m here, but you can’t see me" account. Sending $294k in four neat slices to a CoW Protocol settlement contract is like a magician’s trick: you know the money’s there, but the audience (and regulators) can’t see who’s pulling the strings. HIGH (rule score 110) HIGH (rule score 110) Better check if that $294k came from a legitimate source before you keep playing hide-and-seek.

### 🎯 Verdict & Next Steps
**HIGH — The aggregate transfer volume exceeds $200,000 and the pattern matches the high‑risk stablecoin_mixing rule, indicating potential layering or obfuscation of fund origins.**

Flag the transaction for manual review and request source‑of‑funds documentation from the sender. Consider monitoring related addresses for additional suspicious activity.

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
- **stablecoin_mixing** (+110) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $294,204 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction history shows 4 USDC transfers totalling $294,204 from a single sender address to the CoW Protocol GPv2Settlement contract (block range 26697997-26698053). This activity matches the AML engine's stablecoin_mixing rule (score 110), indicating potential layering or mixing of funds. The sender’s wallet profile lacks historical transaction data and has a zero ETH balance, raising concerns about the source of the USDC. The pattern warrants further investigation under AML compliance protocols.

</details>

---

## Finding #20: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x2815c10740f4d738b20fdc13167c865380156623` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$15,000** (15,000 USDC) |
| **Blocks** | 26697964-26697964 |

### 💬 What Happened
A wallet sent $15,000 worth of USDC (a digital dollar) to a CoW Protocol settlement contract. Think of it like dropping a large envelope into a slot that hides who sent it, so the trail gets blurred. The transaction was recorded on the blockchain at block 26697964.

### 🔥 The Roast
So, a wallet decided to send $15,000 of USDC to a CoW Protocol GPv2Settlement contract. HIGH (rule score 110) The wallet is basically doing a "I-just-need-to-hide-my-money" stunt, which is about as subtle as a neon sign. HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Investigate the source of the USDC to confirm its legitimacy; if further suspicious activity is found, consider filing a SAR. Continue monitoring the wallet for additional related transactions.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $15,000 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction involved a single transfer of 15,000 USDC to the CoW Protocol GPv2Settlement contract, triggering the stablecoin_mixing rule with a composite score of 110. HIGH (rule score 110) HIGH (rule score 110) The source of the USDC should be investigated further to determine if it originates from a legitimate or suspicious activity.

</details>

---

## Finding #21: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0x98ac5b90e4562baee0ed3989fc587dfe3ca7d9b5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **16** token transfers totaling **$4,180** (250 USDT, 250 USDT, 250 USDT, 500 USDC, 200 USDT) |
| **Blocks** | 26697905-26698101 |

### 💬 What Happened
A wallet sent about $4,180 worth of USDT and USDC in 16 small steps to a smart contract that settles trades, like dropping a stack of cash into a vending machine that then shuffles the money around so no one can tell where it came from.

### 🔥 The Roast
Our friend 0x98ac5b90e4562baee0ed3989fc587dfe3ca7d9b5 just turned their stablecoins into a crypto version of a magic trick. They pushed 16 tiny packets into CoW Protocol GPv2Settlement (think of it as a high‑speed escrow service that settles trades). HIGH (rule score 100) In short, this is the crypto equivalent of putting a bag of cash into a slot machine and hoping nobody notices.

### 🎯 Verdict & Next Steps
**HIGH — the transaction pattern meets the stablecoin_mixing rule with full score and multiple round‑number denominations, indicating a strong likelihood of layering and obfuscation.**

Flag the transaction for manual review, trace the source wallet and downstream recipients, and consider applying additional monitoring rules such as 'suspicious_transfer_pattern' and 'large_stablecoin_transfer'.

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
- **stablecoin_mixing** (+100) — 16 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4,180 total (USDC, USDT) from 1 unique sender(s) — 4 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The account performed 16 stablecoin transfers totaling $4,180 (USDT and USDC) to the CoW Protocol GPv2Settlement contract. Four of the amounts are round numbers (250, 500, 200, 115) indicative of denomination layering. This activity matches the AML Engine's stablecoin_mixing rule (score 100), which flags potential layering and obfuscation. HIGH (rule score 100) HIGH (rule score 100)

</details>

---

## Finding #22: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0xe84353dbcf2a71890aa069a432198f84166045e6` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$200** (100 DAI, 100 DAI, 0 DAI, 0 DAI) |
| **Blocks** | 26697987-26698067 |

### 💬 What Happened
A single wallet sent $200 worth of DAI (a stablecoin that behaves like digital dollars) to a smart contract that handles trade settlements. The money was split into four separate payments, two of which were neat $100 chunks and the other two tiny amounts that look like someone trying to hide the exact split. It’s like dropping a package into a slot that hides who sent it, but the slot is a smart contract that can be used to mix funds.

### 🔥 The Roast
So this address decided to play hide‑and‑seek with its own money, sending 100‑and‑100 dollars to a settlement contract that probably knows how to turn them into a cocktail of other tokens. HIGH (rule score 100) The tiny 0.1 transfers? Classic denomination layering—just trying to make the numbers look like a spreadsheet typo. If this were a bank, they'd call it a suspicious round‑number pattern. HIGH (rule score 100)

### 🎯 Verdict & Next Steps
**HIGH — the presence of denomination layering and multiple stablecoin transfers to a settlement contract indicates a high likelihood of mixing activity.**

Flag the transaction for manual review by the compliance team and request additional context on the sender’s source of funds and any linked addresses. HIGH (rule score 100)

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
- **stablecoin_mixing** (+100) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $200 total (DAI) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The transaction profile triggers the stablecoin_mixing rule (score: 100), involving four DAI transfers totalling $200 from a single sender to the CoW Protocol GPv2Settlement contract. Two of the transfers are round‑number amounts of $100, indicating potential denomination layering, a common technique used to obscure source funds. The sender’s wallet activity is unknown, and no other identifying information is available. The pattern suggests potential mixing of stablecoin funds and warrants further review.

</details>

---

## Finding #23: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc7bbec68d12a0d1830360f8ec58fa599ba1b0e9b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$56** (56 USDT) |
| **Blocks** | 26698100-26698100 |

### 💬 What Happened
A wallet sent $56 worth of USDT (a stablecoin that acts like a digital dollar) to a decentralized trading platform called CoW Protocol. It’s like dropping a $56 envelope into a vending machine that scrambles who the envelope came from, so you can’t tell where the money originally came from. The sender’s wallet had no visible activity and no balance, so we don’t know its history.

### 🔥 The Roast
The sender’s address looks like it was generated by a drunk cat, with a total balance of zero ETH—so it’s basically a ghost wallet. MEDIUM (rule score 80) A $56 transfer is about the price of a decent coffee, so if you thought this was clean, you’re probably still using a paper wallet. MEDIUM (rule score 80) In short, it’s a red flag, not a red carpet.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction exhibits a single stablecoin transfer to a settlement contract with a high mixing score, indicating potential layering but insufficient context to deem it high risk.**

Flag the transaction for manual review by the compliance team; investigate the sender’s historical activity, potential links to known mixers, and any high‑risk jurisdiction exposure.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $56 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
This transaction involves a single $56 USDT transfer to the CoW Protocol GPv2Settlement contract (block 26698100). The AML engine assigned a score of 80 under the stablecoin_mixing rule, indicating a high likelihood of mixing activity. MEDIUM (rule score 80) The sender’s wallet has no recorded history or balance, raising concerns about source transparency and potential layering. Further investigation is warranted to determine the origin and intended use of the funds.

</details>

---

## Finding #24: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x000000000004444c5dc75cb358380d2e3de08a90` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **13** token transfers totaling **$50,979** (59 USDT, 226 apxUSD, 203 USDT, 89 TONCOIN, 764 USDT) |
| **Blocks** | 26697904-26698100 |

### 💬 What Happened
A wallet was caught interacting with CoW Protocol GPv2Settlement (intent settlement). Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 8 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,843 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #25: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8d4dbe6dfcd42015e58d8856109f579f27e76a31` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** token transfers totaling **$920** (115 USDC, 115 USDT, 115 USDC, 115 USDT, 115 USDC) |
| **Blocks** | 26697903-26698100 |

### 💬 What Happened
The sender moved the same amount of money eight times to a smart contract that settles trades. Think of it like dropping eight identical envelopes with $115 each into a box that hides who sent them. All the money was in stablecoins (digital dollars that stay the same value), so no price swings were involved.

### 🔥 The Roast
Looks like someone tried to play the lottery with their own wallet and hit the jackpot of 8 identical bets. MEDIUM (rule score 80) If you ever wanted to hide the sender from a detective, you’ve got the right tool—just keep the envelope count high and the amounts the same. The CoW Protocol GPv2Settlement is like a fancy vending machine that accepts your money and gives you back a different coin; here it just acted as a drop‑box. Bottom line: the only thing this transaction is good at is making auditors look like they’re playing a game of Whack‑a‑Mole.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag this activity for manual review, request additional source-of-funds documentation from the sender, and monitor subsequent transactions for further layering or suspicious patterns.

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
- **stablecoin_mixing** (+80) — 8 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $920 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits a pattern consistent with Rule: stablecoin_mixing, which identifies repeated, identical stablecoin transfers to a single contract address as potential mixing activity. Evidence includes eight separate transfers of 115 USDC/USDT each to 0x9008d19f58aabd9ed0d60971565aa8510560ab41 (CoW Protocol GPv2Settlement) within a narrow block range (26697903-26698100). The sender's wallet lacks a documented source of funds and there is no corroborating transaction history. MEDIUM (rule score 80)

</details>

---

## Finding #26: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa534e394b54c6725851b5246dc0fbb7d71ebb29c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** token transfers totaling **$117,591** (0 WETH, 0 WETH, 0 WETH, 114,977 DOGEUS, 35 USDC) |
| **Blocks** | 26697967-26698097 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $136 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd2ab97f952e380cae3c0840f44f06d17a803eb37` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **16** token transfers totaling **$7,376** (41 USDT, 74 USDT, 100 USDT, 100 USDT, 100 USDT) |
| **Blocks** | 26697929-26698097 |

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
- **stablecoin_mixing** (+80) — 9 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $848 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xcb72504621756aa140b8183a83724df14cbd3106` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$41** (41 USDC) |
| **Blocks** | 26698097-26698097 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $41 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x57281d1045b459e738393bfdfc17b8e961965474` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **10** token transfers totaling **$2,065** (200 USDT, 150 USDT, 150 USDT, 159 USDT, 200 USDT) |
| **Blocks** | 26697982-26698096 |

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
- **stablecoin_mixing** (+80) — 10 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,065 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe0554a476a092703abdb3ef35c80e0d76d32939f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** token transfers totaling **$1,359** (188 USDC, 250 USDC, 120 USDC, 306 USDC, 306 USDC) |
| **Blocks** | 26697904-26698095 |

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
- **stablecoin_mixing** (+80) — 8 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,359 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1074526386cf34da62ffe4b06b47f0f560d58f17` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$900** (200 USDT, 250 USDC, 200 USDT, 250 USDC) |
| **Blocks** | 26697948-26698094 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $900 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb3a8dd0dc7542b049c79532c8ca57d83efb8c243` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$8,937** (222 USDC, 2,538 USDC, 4,041 USDC, 2,135 USDC) |
| **Blocks** | 26697980-26698094 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $8,937 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe3d41d19564922c9952f692c5dd0563030f5f2ef` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$920** (0 WBTC, 306 USDT, 306 USDT, 307 USDT) |
| **Blocks** | 26697982-26698089 |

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
- **stablecoin_mixing** (+80) — 3 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $919 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x08a2427c12cf9e90cb7ea57f8242a828c9dc4987` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$0** (0 USDT, 0 USDT, 0 USDT, 0 USDT, 0 USDT) |
| **Blocks** | 26698038-26698088 |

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
- **stablecoin_mixing** (+80) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $0 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #35: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xd301a9f757fcc828af5122834bcea1c683f57b76` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$150** (150 USDC) |
| **Blocks** | 26698088-26698088 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $150 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xacdb27b266142223e1e676841c1e809255fc6d07` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$47** (47 USDT) |
| **Blocks** | 26698087-26698087 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $47 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #37: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x6d2ae450e0bd4cd7c7e4d1bb775a3ba47d19ba12` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$5,000** (5,000 USDC) |
| **Blocks** | 26698084-26698084 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $5,000 total (USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #38: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb5378cf59f35e6e8bf5679ec6c22d1c5ff912433` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$7,654** (60 USDC, 2,503 USDT, 5,005 USDT, 86 USDT) |
| **Blocks** | 26697952-26698073 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $7,654 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #39: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0f1692a24d7346931ac9257e8ecff0887386ebb5` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$27** (27 USDT) |
| **Blocks** | 26698072-26698072 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $27 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #40: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbeb0009aca35087ce7ccf11637e24dd1aad3bf2a` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **5** token transfers totaling **$4,761** (3,535 ETHFI, 306 USDC, 306 USDC, 307 USDT, 306 USDC) |
| **Blocks** | 26697983-26698068 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,226 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #41: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa7b1d3a045fe9566513f3ecc858469640c88be29` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,250** (1,250 USDC) |
| **Blocks** | 26698068-26698068 |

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

## Finding #42: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb777c453b8a3e47df03de4d36408a5014f74f3ba` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$100** (100 DAI) |
| **Blocks** | 26698066-26698066 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $100 total (DAI) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #43: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xcfd293045fcc3e1ae95a359583aa0c3fe1f8a936` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **10** token transfers totaling **$2,000** (200 USDT, 200 USDT, 200 USDT, 200 USDT, 200 USDT) |
| **Blocks** | 26698034-26698065 |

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
- **stablecoin_mixing** (+80) — 10 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,000 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #44: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x52aa899454998be5b000ad077a46bbe360f4e497` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$5,005** (5,005 USDT) |
| **Blocks** | 26698059-26698059 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $5,005 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #45: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc63cba4e0d57d7b4bfc30b2fa21443036455e5db` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$8** (8 USDT) |
| **Blocks** | 26698045-26698045 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $8 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #46: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe7590ad32f346de0ad35f67161a0e87ba57fca34` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$1,993** (1,993 USDT) |
| **Blocks** | 26698040-26698040 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,993 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #47: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb9033fba6613b36bfbe73475357f9c3fc69171e9` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **4** token transfers totaling **$40** (39 USDC, 0 WETH, 0 WETH, 0 WETH) |
| **Blocks** | 26697908-26698037 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $39 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #48: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3cc8daf5bce18122b4d878023e65389f07b2b466` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$24** (24 USDC) |
| **Blocks** | 26698037-26698037 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $24 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #49: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x92594dd1743cb535c9514f4ccaee01b29dfe4f5b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$8,361** (8,361 USDT) |
| **Blocks** | 26698036-26698036 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $8,361 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #50: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb8674cd82bdcecccc81a4e1e38cffcb8cd8d0ea4` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$200** (200 USDT) |
| **Blocks** | 26698036-26698036 |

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

## Finding #51: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x66a9893cc07d91d95644aedd05d03f95e1dba8af` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDC) |
| **Blocks** | 26698034-26698034 |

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

## Finding #52: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x8c5bef069c59df883bab2a8057a639764214a44d` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$67** (67 USDT) |
| **Blocks** | 26698032-26698032 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $67 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #53: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x0000000000000000000000000000000000000000` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** token transfers totaling **$8,215** (1,027 USDS, 1,027 DAI, 1,027 USDS, 1,027 DAI, 1,027 USDS) |
| **Blocks** | 26697968-26698017 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4,107 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #54: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x33932634e4de5c973d998716418c9538a910a05f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **8** token transfers totaling **$8,215** (1,027 DAI, 1,027 USDS, 1,027 DAI, 1,027 USDS, 1,027 DAI) |
| **Blocks** | 26697968-26698017 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $4,107 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #55: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x083dddf104489d6f4d232d16aa24d5b1ba9c6e2e` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$321** (55 USDC, 266 USDC) |
| **Blocks** | 26697999-26698015 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $321 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #56: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1445f32d1a74872ba41f3d8cf4022e9996120b31` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$104** (104 USDC) |
| **Blocks** | 26698015-26698015 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $104 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #57: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x57b7d03752c65791e2a7679b5ffda2f89c8a7790` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **10** token transfers totaling **$13,063** (2,548 GPU, 105 USDC, 2,522 GPU, 104 USDC, 2,547 GPU) |
| **Blocks** | 26697944-26698015 |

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
- **stablecoin_mixing** (+80) — 5 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $517 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #58: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb910e49a26968236d1f6f934ea2e4c62f9de9b61` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$25** (25 USDC) |
| **Blocks** | 26698010-26698010 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $25 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #59: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xebef2aed95a5219ad2da2942ad27df26c68620df` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **7** token transfers totaling **$1,230** (250 USDC, 115 USDC, 150 USDC, 200 USDC, 250 USDC) |
| **Blocks** | 26697909-26698003 |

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
- **stablecoin_mixing** (+80) — 7 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $1,230 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #60: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xf22f44e4e56c5e10e8e67257e08298cf79d5cd32` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$60** (60 USDT) |
| **Blocks** | 26697999-26697999 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $60 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #61: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x00cef0386ed94d738c8f8a74e8bfd0376926d24c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$127** (127 BUSD) |
| **Blocks** | 26697992-26697992 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $127 total (BUSD) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #62: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1d25b4f5d53f3643b6c10414fa2f1248840b4de7` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$128** (128 USDT) |
| **Blocks** | 26697992-26697992 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $128 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #63: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbc47874a3c0f1f4816705c1084c9ffa0e8ec48fe` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$573** (286 USDC, 287 USDT) |
| **Blocks** | 26697989-26697991 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $573 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #64: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xe3c0c6cad89a83c9424d5c21abcc380ceee3ac0f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$250** (250 USDT) |
| **Blocks** | 26697983-26697983 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $250 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #65: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x67336cec42645f55059eff241cb02ea5cc52ff86` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$306** (306 USDC) |
| **Blocks** | 26697982-26697982 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $306 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #66: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x19f578a1e323d270d7f08e6643f5e9ed2281a961` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDT) |
| **Blocks** | 26697972-26697972 |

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

## Finding #67: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x812dd121a501debdba961c79515ea4c469cdea92` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$661** (661 USDT) |
| **Blocks** | 26697967-26697967 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $661 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #68: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1eadd5d93d0e2946b72db980421a56ddc6d31b9f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$233** (231 USDT, 2 USDT) |
| **Blocks** | 26697938-26697949 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $233 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #69: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xbee3211ab312a8d065c4fef0247448e17a8da000` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$490** (25 LINK, 465 USDC) |
| **Blocks** | 26697907-26697949 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $465 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #70: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x5f7054dda74302406029bf9ddbec213491a0434c` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$539** (539 USDT) |
| **Blocks** | 26697945-26697945 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $539 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #71: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x34020bafcec88307c4382ede7d4bd22a54dc2115` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$3** (3 USDT) |
| **Blocks** | 26697937-26697937 |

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

## Finding #72: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x51c72848c68a965f66fa7a88855f9f7784502a7f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$607** (586 USDC, 21 wstETH) |
| **Blocks** | 26697922-26697931 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $586 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #73: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x08b4811d9715cee760d99be22ea912c002fc6ff0` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$362** (140 USDT, 222 USDC) |
| **Blocks** | 26697920-26697929 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $362 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #74: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x2bd21da17e7e9373b86210f6d7790c9a1e924c12` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDT) |
| **Blocks** | 26697924-26697924 |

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

## Finding #75: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x4f23d2d4c5cf79d0c33ac9774072c0d44a0718b6` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$2,250** (2,250 USDC) |
| **Blocks** | 26697922-26697922 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,250 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #76: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc965bc2cf23d54ccf41a7d3af10572580e9b8078` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **2** token transfers totaling **$280** (192 USDC, 88 USDC) |
| **Blocks** | 26697904-26697922 |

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $280 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #77: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x20c2496aa90578decaedf9d63395b760aca80aa7` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$70** (70 USDC) |
| **Blocks** | 26697915-26697915 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $70 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #78: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x655a842f2c9b18998bd24644fe758f733c583097` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$63** (63 USDC) |
| **Blocks** | 26697908-26697908 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $63 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #79: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x66d41c3650a6fd41aa5980fab7c1545de36f2112` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** token transfer totaling **$2,193** (2,193 USDT) |
| **Blocks** | 26697902-26697902 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to CoW Protocol GPv2Settlement (intent settlement): $2,193 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #80: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x5ed864e8f37dcb4f79c5172a815d1b3a9147eaab` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26698094-26698094 |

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
| Wallet Age | 129 days |
| Total Transactions | 106065 |
| Current Balance | 27.867324 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #81: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x22125554cd80d7e22625f71196ca90cbceb9957e` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26698089-26698089 |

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
| Wallet Age | 14 days |
| Total Transactions | 386 |
| Current Balance | 0.957349 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #82: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x664eeb033d68e13d2ad6933a496a62ce9a3060be` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26698084-26698084 |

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
| Wallet Age | 358 days |
| Total Transactions | 15664 |
| Current Balance | 0.194353 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #83: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x5c3593481cba011737e36ded62f1797c9f6afce1` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26698059-26698059 |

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
| Total Transactions | 83874 |
| Current Balance | 8.910645 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #84: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xb1ca4a18aff443656f407fa8be3533ff27dde911` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26698048-26698048 |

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
| Wallet Age | 419 days |
| Total Transactions | 25740 |
| Current Balance | 0.811350 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #85: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xb9332b6301e5983272c30dd5b48a4e3b1664511b` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26698027-26698027 |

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
| Wallet Age | 1260 days |
| Total Transactions | 85303 |
| Current Balance | 3.517302 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #86: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x4c5213672f972ae8e3d39d7e3e83d47d39e2f739` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26698017-26698017 |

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
| Wallet Age | 273 days |
| Total Transactions | 32362 |
| Current Balance | 2.294265 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #87: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xf3a3ab25347de13b6955868a88c4b25da6007a1f` |
| **Target** | CoW Protocol GPv2Settlement (intent settlement) (`0x9008d19f58aabd9ed0...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26697902-26697902 |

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
| Wallet Age | 50 days |
| Total Transactions | 10958 |
| Current Balance | 2.699187 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to CoW Protocol GPv2Settlement (intent settlement) — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**87 suspicious findings** detected across 87 unique wallets. Highest risk score: **195**.

| | |
|---|---|
| 🔴 CRITICAL | 11 |
| 🟠 HIGH | 11 |
| Wallets flagged | 87 |
| Suspicious value | 0.0000 ETH ($0) + $1,081,429 in stablecoins |
| Blocks scanned | 26697902 — 26698101 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 1 of 25 attempted analyses this run.
