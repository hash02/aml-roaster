# 🔥 AML Roaster Report
**2026-12-03 06:42 UTC** · Ethereum Mainnet · ETH $1,599.13
**Blocks:** 26547642 — 26547841 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26547642 to 26547841 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 255

| | |
|---|---|
| **Sender** | `0x54e2d9b1e3502be7ea4aa54d86c396c18e20ed44` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **20.2000 ETH** ($32,302) |
| **Blocks** | 26547682-26547682 |

### 💬 What Happened
A brand‑new wallet sent 20.2 ETH (about $32,300) to a service called FixedFloat 1. The sender had no prior activity and immediately emptied its balance, like dropping a large package into a hidden slot and then vanishing.

### 🔥 The Roast
Look at that fresh wallet, like a newborn baby that just got a credit card and decided to buy a yacht. The engine flagged it as a "novel_wallet_dump" (new wallet sending big money) and "no_kyc_offramp" (no identity check before cashing out). They even hit "exit_rush" (balance zero after the move) – it's like a magician pulling a rabbit out of a hat and then disappearing. With a composite score of 255, it’s the kind of transaction that makes the compliance team go from coffee to coffee, but with a lot more paperwork.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 255)**

Flag the transaction for manual investigation; trace downstream addresses, verify the source of funds, and consider filing a SAR if additional red flags emerge.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (4 rules, composite score: 255):
- **novel_wallet_dump** (+100) — Wallet is 0 days old, moving 20.2000 ETH — classic burner pattern
- **high_value** (+30) — High-value transfer: 20.2000 ETH ($32,302)
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 20.2000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet that is 0 days old and has executed a single transfer of 20.2000 ETH ($32,302). It triggers Rule NOVEL_WALLET_DUMP (score 100), Rule HIGH_VALUE (score 30), Rule NO_KYC_OFRAMP (score 85), and Rule EXIT_RUSH (score 40), cumulatively producing a composite score of 255. The sender’s balance is 0.000000 ETH after the transfer, indicating a complete drain of funds, while the recipient is a known off‑ramp service (FixedFloat 1). CRITICAL (rule score 255) The activity warrants further manual review and potential filing of a suspicious activity report.

</details>

---

## Finding #2: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x07ae8551be970cb1cca11dd7a11f47ae82e70e67` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **17** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547652-26547838 |

### 💬 What Happened
The sender made 17 identical tiny deposits of zero ETH into a DeFi bridge, like dropping the same small coin into a slot over and over, hoping the machine will forget who put it in. This pattern is meant to hide the trail of the transaction, even though no real money moved. The total value is zero, so it looks like a test run or a trick, but the way the deposits were done raises red flags.

### 🔥 The Roast
Looks like someone decided to take the "split the bill" trick to eleven and a half times—17 times zero ETH, because apparently 0.0000 is the new black. The engine gave it a structuring score of 70, which is basically the same as a kid trying to cheat a cashier with a stack of pennies. Peel chain linear at 60? That's just a fancy way of saying the transactions were lined up like a row of dominoes, ready to knock the system down. Bridge hop at 65 means they used Across SpokePool V2, probably to make the money look like it hopped across borders, like a magician pulling a rabbit out of a hat. All in all, it's a pattern that would make a compliance officer raise an eyebrow faster than a toddler spotting a cookie.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

Flag the wallet for manual review and request source-of-funds documentation. Monitor subsequent activity for further structuring or cross-chain transfers, and consider applying a temporary transaction hold if additional red flags arise.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 2819 days |
| Total Transactions | 877947 |
| Current Balance | 11.838368 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 17 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 17 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction history shows 17 identical zero-ETH deposits into Across SpokePool V2 over a single block range (26547652-26547838). According to rule [structuring], the identical, minimal-value transfers suggest an attempt to evade detection thresholds. Rule [peel_chain_linear] flags the sequential deposit pattern as a layering technique. Rule [bridge_hop] indicates the use of a cross-chain bridge, which can facilitate obfuscation of funds' origin. The sender's wallet has a long activity history (2819 days, 877,947 transactions) and current balance of 11.838368 ETH, suggesting a potentially sophisticated user base. These combined signals produce a composite risk score of 195, warranting further investigation.

</details>

---

## Finding #3: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xfd0aa7548823c40be6dd85682f0342f35dee121a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **18** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547655-26547838 |

### 💬 What Happened
The sender wallet sent 18 identical, zero‑value ETH transfers to a cross‑chain bridge address. It’s like filling a vending machine with empty cans—no real money is moving, but the pattern looks suspicious because the same tiny packet is sent over and over again.

### 🔥 The Roast
Look at this guy, sending 18 zero‑ETH packets like he’s trying to trick the blockchain into thinking he’s moving money. He’s basically playing a game of ‘Hide the Money’ with a bridge that’s like a hallway in a haunted house. Structuring (splitting money into tiny deposits to dodge detection) is his favorite hobby. Peel chain linear (a straight line of nearly identical transactions) shows he’s not messing around. Bridge hop (moving funds from one blockchain to another via a bridge) just adds another layer of confusion.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, peel chain linear, and bridge hop across 18 identical zero‑ETH transfers indicates a high risk of layering and potential illicit activity.**

Flag the sender wallet for enhanced due diligence and request source‑of‑funds documentation. Monitor subsequent activity for additional suspicious patterns and consider filing a SAR if more red flags emerge.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 111 days |
| Total Transactions | 43430 |
| Current Balance | 0.883728 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 18 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 18 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
SAR: Source wallet 0xfd0aa7548823c40be6dd85682f0342f35dee121a performed 18 identical zero‑ETH transfers to 0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5 within block range 26547655-26547838. This activity triggers Rule [structuring] (score 70) due to repeated small deposits, Rule [peel_chain_linear] (score 60) because of a linear sequence of similar transactions, and Rule [bridge_hop] (score 65) as the destination is Across SpokePool V2, a cross‑chain bridge. The wallet has 43,430 total transactions and is 111 days old, indicating a highly active account. CRITICAL (rule score 195)

</details>

---

## Finding #4: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xe58dc537f30b3abff1803b414c181aa4fa5edc41` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547654-26547838 |

### 💬 What Happened
A user sent three identical zero‑value ETH transactions to a cross‑chain bridge. It’s like dropping three empty boxes into a mailbox to hide who actually sent the mail. The bridge then forwards these empty messages to another network, making it hard for anyone to see where the original sender is coming from.

### 🔥 The Roast
Three zero‑value ETH deposits? That’s like sending a postcard with no ink—perfect for a smurfing party. The AML engine gave it a 70 on structuring (meaning the deposits look like a textbook smurfing scheme), 60 on peel_chain_linear (so we’re seeing a layering pattern), and 65 on bridge_hop (because the funds hop through a cross‑chain bridge). A 24‑day wallet with 965 transactions and a tiny 0.012571 ETH balance just screams “I’m a newbie with a suspicious hobby.”

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of identical zero-value deposits, a layering peel chain, and a cross‑chain bridge from a newly created wallet triggers a high AML risk profile.**

Flag the transaction for manual compliance review, request source‑of‑funds documentation from the sender, and monitor the wallet for any subsequent movement of value.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 24 days |
| Total Transactions | 965 |
| Current Balance | 0.012571 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction set triggers Rule structuring (score 70) due to the three identical zero‑value deposits, a classic smurfing pattern. Rule peel_chain_linear (score 60) is also met, indicating a layering peel chain across consecutive transactions. Rule bridge_hop (score 65) is activated by the use of Across SpokePool V2, a cross‑chain bridge, further complicating traceability. The sender’s wallet is only 24 days old, has a high activity count (965 tx), and holds a modest balance of 0.012571 ETH, all of which support a heightened AML risk assessment.

</details>

---

## Finding #5: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x511e6fd8c87e617575e3778ec068fc6fccd47450` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547675-26547833 |

### 💬 What Happened
Someone sent three tiny, practically invisible amounts of ETH (each 0.0000) from one wallet to another using a special bridge that acts like a mixing service. Think of it as dropping a paperclip into a slot that hides who put it in, but the slot only accepts paperclips that weigh 0 grams. In plain terms, they're moving zero‑worth coins through a system designed to hide where the money originally came from.

### 🔥 The Roast
Looks like someone decided to play hide‑and‑seek with their zero‑worth ETH, because why send real money when you can send nothing? The engine flagged it as structuring (splitting a big deposit into tiny ones to avoid detection), peel_chain_linear (doing it in a straight line like a bored chain), and bridge_hop (using a fancy tunnel for money that doesn't exist). It's like sending a letter with a blank envelope to a post office that never actually delivers it. Good luck making those zero‑eth coins do anything useful!

### 🎯 Verdict & Next Steps
**CRITICAL – The combination of identical zero‑value deposits, sequential layering, and use of a bridge indicates a high likelihood of structuring and layering activity.**

Flag the wallet for manual review, request source‑of‑funds details and intended beneficiary, and consider adding the address to the internal watchlist for ongoing monitoring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 107 days |
| Total Transactions | 3384 |
| Current Balance | 0.023092 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction log shows three consecutive 0.0000 ETH transfers from wallet 0x511e6fd8c87e617575e3778ec068fc6fccd47450 to 0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5 via Across SpokePool V2. Rule [structuring] (identical small deposits to obscure source) scored 70, rule [peel_chain_linear] (sequential similar deposits forming a layering chain) scored 60, and rule [bridge_hop] (use of a cross‑chain bridge) scored 65. The sender wallet has 3,384 total transactions, is 107 days old, and has a current balance of 0.023092 ETH with no recent activity, suggesting an attempt to obfuscate fund flow. These patterns trigger a high‑risk assessment and warrant further investigation.

</details>

---

## Finding #6: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x42ca6e3cbf2828c5fb170f2772b816ddd2c8694a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **7** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547750-26547814 |

### 💬 What Happened
A single wallet sent seven identical, almost‑nothing amounts of ETH (0.0000 each) to a bridge contract, like dropping a stack of empty envelopes into a slot that hides who put them there. All the packets arrived in quick succession, and the whole thing took place in a short block range, so it looks like someone is trying to break up a small transaction into many tiny ones to avoid detection.

### 🔥 The Roast
Seven zero‑ETH deposits? That’s like sending a dozen empty gift boxes to a charity and hoping no one notices. The engine flagged it as structuring (score 70) – basically a textbook smurfing playbook – and peel_chain_linear (score 60) for the linear peel chain, plus a bridge_hop (score 65) because the target was Across SpokePool V2, the cross‑chain bridge. If you’re trying to hide money, you’re doing it like a kid hiding a toy under the bed: the kids (compliance) will still find it eventually.

### 🎯 Verdict & Next Steps
**CRITICAL – the high composite score and multiple layering signals indicate a strong suspicion of structuring and layering.**

Flag the transaction for manual review. Investigate the source of the sender’s ETH and assess whether these zero‑value deposits are part of a larger structuring scheme or a test of the bridge’s detection limits.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 352 days |
| Total Transactions | 31940 |
| Current Balance | 0.197451 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 7 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The AML engine generated a composite score of 195, triggered by three rules: [structuring] (70) for the seven identical zero‑ETH deposits, [peel_chain_linear] (60) for the sequential pattern indicative of layering, and [bridge_hop] (65) for the transaction to Across SpokePool V2, a known cross‑chain bridge. The sender’s wallet is 352 days old, has 31,940 total transactions, and currently holds 0.197451 ETH, with no recent activity. CRITICAL (rule score 195)

</details>

---

## Finding #7: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xef1ec136931ab5728b0783fd87d109c9d15d31f1` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **14** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547644-26547761 |

### 💬 What Happened
A user sent 14 tiny, identical transactions of zero Ether into a cross‑chain bridge, like dropping 14 empty envelopes into a slot that hides who put them there. The sender’s wallet has been active for almost three years and still has a small balance, but the recent burst of identical transfers is suspicious. The total value is zero, yet the pattern of movement could be an attempt to disguise the origin of funds.

### 🔥 The Roast
Looks like someone tried to smuggle money by sending 14 empty packets to a bridge. The engine gave a 70 on structuring (meaning they sent the same amount each time to avoid detection). Then a 60 on peel_chain_linear (meaning a straight chain of identical moves, like a row of dominoes), and a 65 on bridge_hop (meaning they moved funds across a bridge to hide origin). It's like a squirrel crossing a power line—cute but risky.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 195)**

CRITICAL (rule score 195) Consider initiating a compliance investigation and potential reporting to authorities if further evidence emerges.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1108 days |
| Total Transactions | 222505 |
| Current Balance | 0.474523 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 14 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 14 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Rule structuring triggered (score 70): 14 identical zero‑ETH transfers, a textbook smurfing pattern. Rule peel_chain_linear triggered (score 60): sequential deposits of identical amounts form a linear peel chain, indicating layering. Rule bridge_hop triggered (score 65): transfers were routed through Across SpokePool V2, a cross‑chain bridge, to obfuscate source. The wallet is 1108 days old, has 222,505 total txs, and was active yesterday, which raises concerns about potential layering of illicit funds.

</details>

---

## Finding #8: CRITICAL — Score 190

| | |
|---|---|
| **Sender** | `0x50df24e4c3539529485b98638ceec2494ac1c30c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **3.0000 ETH** ($4,797) |
| **Blocks** | 26547647-26547647 |

### 💬 What Happened
A brand‑new wallet just dropped 3 ETH into a service that lets you cash out without any ID check, then it disappeared with all its money. It's like someone dropping a package into a slot that hides who sent it and then vanishing before anyone can trace it.

### 🔥 The Roast
This new wallet scored a 65 on the novel_wallet_dump (meaning it dumped 3 ETH like a fresh burner) and a whopping 85 on no_kyc_offramp (meaning it used a service that doesn't ask for ID—like a shady pawn shop that never asks for proof of identity). The exit_rush score of 40 shows the wallet was empty after the dump—classic exit rush. If you thought this was just a harmless transaction, think again; it's a one‑shot burner doing a "send it, forget it" move.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 190)**

Flag the transaction for manual review, investigate the source of the 3 ETH, and monitor the receiver address for further suspicious activity. Consider adding the sender address to a watchlist and notifying the compliance team.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 190):
- **novel_wallet_dump** (+65) — Wallet is 0 days old, moving 3.0000 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 3.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction involves a wallet that is 0 days old, with a single outbound transfer of 3.0000 ETH to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f, identified as FixedFloat 1. According to rule novel_wallet_dump, the wallet's age and immediate transfer of a substantial amount constitute a high risk of illicit activity. CRITICAL (rule score 190) Rule exit_rush indicates the wallet balance is zero post‑transaction, confirming a rapid exit pattern. Combined, the composite score of 190 warrants a high‑risk classification.

</details>

---

## Finding #9: CRITICAL — Score 188

| | |
|---|---|
| **Sender** | `0x4bb3946cc5e43228e48e33b8990cce1e7d90f140` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **2.0000 ETH** ($3,198) |
| **Blocks** | 26547643-26547643 |

### 💬 What Happened
CRITICAL (rule score 188) It’s like dropping a package into a slot that hides who sent it, and after the transfer the wallet had zero balance, so all the coins disappeared into the void.

### 🔥 The Roast
Score 63 on novel_wallet_dump (meaning a brand‑new burner wallet just dumped coins), 85 on no_kyc_offramp (the money went to FixedFloat 1, a no‑identity off‑ramp), and 40 on exit_rush (the wallet drained like a vacuum after the party). This is the crypto equivalent of a “quick‑sand” transaction—good luck finding the source. It’s a perfect recipe for a quick cash‑in‑and‑out scheme, and the numbers say it’s a textbook burner wallet in action.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction exhibits a classic burner wallet dump combined with a no‑KYC off‑ramp and an exit rush pattern, warranting immediate review.**

Flag the transaction for manual investigation, trace the flow through FixedFloat 1, and request additional context from the sender if possible. Consider marking the sender as a high‑risk account pending further evidence.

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
- **novel_wallet_dump** (+63) — Wallet is 0 days old, moving 2.0000 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 2.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction (block 26547643) involved a 0‑day old wallet that transferred 2.0000 ETH to FixedFloat 1, a no‑KYC off‑ramp. The sender’s wallet ended with a zero balance, matching the exit rush pattern. According to the AML engine, this activity scored 63 on [novel_wallet_dump], 85 on [no_kyc_offramp], and 40 on [exit_rush], indicating a high‑risk burner wallet dump and rapid fund movement. This pattern warrants a detailed manual review.

</details>

---

## Finding #10: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x4ef0a7e793007b7a8b922fd412768537f3c90706` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0022 ETH** ($3) |
| **Blocks** | 26547834-26547834 |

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #11: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x9868c66fa83ce1feec47d8d8d3369d529dd3ba1c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0028 ETH** ($4) |
| **Blocks** | 26547828-26547828 |

### 💬 What Happened
A brand new wallet (just created today) sent a tiny amount of Ethereum—about $4 worth—to a service called FixedFloat 1. It did this in a single block, and the sender had never had any other activity before or after, so it looks like a quick, one‑off drop of coins.

### 🔥 The Roast
This wallet is fresher than a loaf of bread and just wants to play hide‑and‑seek with your money. The engine gave it a 155, which is like a warning light on a sports car: the engine is revving, but someone might be about to crash into a wall. The no_KYC_offramp rule flags any deposit to a service that lets you cash out without ID—like a casino that accepts chips but never asks for a driver’s license. The sybil_fan_in rule is triggered when a bunch of new wallets, like a bunch of teenagers at a rave, all send almost the same amount—so it looks like a Sybil attack, where one bad guy creates many fake identities.

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score and new wallet fan‑in pattern indicate significant potential for illicit activity.**

Flag the transaction for manual review by the compliance team; request additional context on the source of funds and the purpose of the FixedFloat 1 deposit. Monitor for future activity from the same wallet and related addresses.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Transaction 26547828 shows a 0.0028 ETH transfer from wallet 0x9868c66fa83ce1feec47d8d8d3369d529dd3ba1c to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f (FixedFloat 1). The sender wallet has a creation age of 0 days, total transaction count of 2, and a zero balance, indicating a new wallet with no prior activity. The AML engine flagged this as a high‑risk pattern with a composite score of 155, citing rule [no_kyc_offramp] (score 85) for a deposit to a non‑KYC off‑ramp service and rule [sybil_fan_in] (score 70) for a Sybil fan‑in pattern where multiple new wallets deposit similar amounts. CRITICAL (rule score 155)

</details>

---

## Finding #12: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xf60b3309fd05beda5fe436a89260373ee4b022e1` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0032 ETH** ($5) |
| **Blocks** | 26547819-26547819 |

### 💬 What Happened
A brand‑new wallet just dropped a small packet of ETH (about $5) into a service that lets people move money out without showing who they are, like slipping a package into a drop box that never tells the post office who sent it.

### 🔥 The Roast
So this fresh‑out wallet decided to play a game of hide‑and‑seek with its 5‑dollar stash, slipping it into a no‑KYC off‑ramp (meaning no ID required to cash out) and then joining a fan‑in crowd of 11 other wallets that sent the same amount. That’s a classic Sybil fan‑in pattern – 12 fake friends all sending the same bite‑size cash to the same place. With a composite score of 155, it’s like a red‑flag on a toddler’s bike: you better look closer before they ride off into the sunset.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the wallet for manual review, request source‑of‑funds documentation and identity verification, and monitor for additional suspicious activity before taking enforcement action.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a new wallet (age 0 days, only 2 prior txs, zero balance) sending 0.0032 ETH to a FixedFloat 1 address. Rule [no_kyc_offramp] was triggered (score 85) due to the deposit into a non‑KYC service facilitating anonymous withdrawal. Rule [sybil_fan_in] was triggered (score 70) because the sender is one of 12 similar addresses sending comparable amounts (~0.002 ETH ±30%). Composite score 155 indicates elevated risk and warrants further investigation.

</details>

---

## Finding #13: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xe789607b3bc4f2b235765e2af502a79de723c0e4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0033 ETH** ($5) |
| **Blocks** | 26547817-26547817 |

### 💬 What Happened
A brand-new wallet sent a tiny amount of Ethereum (about $5) to a service that turns that money into a more anonymous form. Think of it like dropping a $5 bill into a slot machine that scrambles who you are. The transaction happened in a single block and the sender hasn't moved any money before.

### 🔥 The Roast
Looks like a fresh wallet decided to play hide-and-seek with its $5, sending it straight into a no‑KYC off‑ramp (meaning nobody knows who’s pulling the strings) and scoring 85 on that rule. Then we’ve got the sybil_fan_in pattern, where 1 of 12 new wallets is doing the same thing, which gives it a 70—basically a crowd of copycats all trying to get the same anonymous boost. It’s like a group of kids all trying to sneak a cookie into a bakery without the guard noticing, and the guard’s got a perfect eye for the cookie‑stealing squad. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual review, investigate the source and destination addresses, and monitor subsequent activity for any suspicious patterns.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers two AML engine rules: [no_kyc_offramp] (score: 85) indicating the transfer to a fixed‑float service without any identity verification, and [sybil_fan_in] (score: 70) showing a fan‑in pattern of 1 out of 12 new wallets sending similar amounts (~0.002 ETH ± 30%). The sender wallet is newly created (0 days old) with only 2 prior transactions and a zero balance, and the transaction value is 0.0033 ETH. This pattern suggests potential layering or structuring activity and warrants further investigation.

</details>

---

## Finding #14: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x2cb92bade20c4843e745e818e6c1697bf1eef211` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0030 ETH** ($5) |
| **Blocks** | 26547809-26547809 |

### 💬 What Happened
A brand‑new wallet (just created today) sent 0.003 ETH (~$5) to a service called FixedFloat 1 that doesn't require anyone to prove who they are. Because the sender is new, has only two transactions, and left no balance behind, it's like dropping a small cash package into a mystery box that nobody knows who opened it.

### 🔥 The Roast
Score 85 on no_kyc_offramp (meaning the wallet is slipping money into a service that ignores identity checks, like a secret bank that only accepts cash without a passport). Score 70 on sybil_fan_in (so this is one of about a dozen wallets all doing the same 0.003 ETH trick, like a fan club where everyone pretends to be the original fan). The transaction count is just one, but the wallet is brand new—like a newborn baby that already has a bank account. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction exhibits a high composite score (155) due to both no‑KYC off‑ramp and Sybil fan‑in patterns, exceeding our critical risk threshold.**

Flag this activity for manual review and request source‑of‑funds information from the sender. Monitor subsequent transfers for repeat patterns or attempts to use the same off‑ramp service.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originated from a wallet with age 0 days, total transaction count 2, and current balance 0.000000 ETH, indicating a fresh, low‑activity address. The transfer was to FixedFloat 1, a non‑KYC off‑ramp service, triggering rule [no_kyc_offramp] with a score of 85. Additionally, the amount (0.003 ETH) falls within ±30% of 12 other senders' deposits, satisfying rule [sybil_fan_in] with a score of 70, a classic Sybil fan‑in pattern. The composite score of 155 exceeds the critical threshold, warranting further investigation.

</details>

---

## Finding #15: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x8edab27944f14f7d88f6b7f4a338e0199ed5f62f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0022 ETH** ($3) |
| **Blocks** | 26547791-26547791 |

### 💬 What Happened
A brand‑new wallet, just created yesterday, sent a tiny amount of ETH (about $3) to a service called FixedFloat 1. Think of it like dropping a small package into a mailbox that hides who actually dropped it.

### 🔥 The Roast
Look at that fresh wallet, born yesterday and already playing hide‑and‑seek with a $3 tip! It’s like someone just bought a ticket to a secret club and paid the door with a handful of coins. The engine flags it as a no‑KYC off‑ramp (no identity check before cashing out) and a Sybil fan‑in (so it’s probably one of many clones sending the same tiny amount). If you’re trying to dodge the cops, you’re already on the wrong side of the traffic light.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual compliance review and request additional context on the sender’s source of funds. Consider blocking the wallet if further suspicious activity is confirmed.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a 0‑day wallet with only two prior transactions and a zero balance, suggesting a newly created address. Rule no_kyc_offramp (score: 85) is triggered due to the deposit to FixedFloat 1, a known service that allows users to off‑ramp funds without identity verification. Rule sybil_fan_in (score: 70) is triggered because the amount (0.0022 ETH) is within 30% of 12 other similar deposits, indicating a fan‑in Sybil pattern. CRITICAL (rule score 155)

</details>

---

## Finding #16: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xdc863c9268637dcec195653059e1f8450a88ad8d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0020 ETH** ($3) |
| **Blocks** | 26547772-26547772 |

### 💬 What Happened
A brand‑new wallet just sent a tiny 0.002 ETH (about $3) to a service called FixedFloat 1, which is like giving a small tip to a mysterious vendor that can turn your coins into a batch of indistinguishable coins. The sender’s account is brand‑new, has only two transactions, and now has no balance left, so it’s basically a one‑off drop that disappears into a bigger pool.

### 🔥 The Roast
CRITICAL (rule score 155) On top of that, the system flagged it as a Sybil fan‑in pattern (that’s when a bunch of fake accounts all pile on the same amount, like a group of pranksters each sending a dollar to the same charity to inflate donations). The composite score of 155 is higher than a normal coffee order, so this isn’t just a harmless micro‑tip.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a no‑KYC off‑ramp and Sybil fan‑in pattern signals a high‑risk transaction that should be flagged for further investigation.**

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule [no_kyc_offramp] with a score of 85, indicating a deposit to FixedFloat 1 that offers an off‑ramp without any KYC verification, and Rule [sybil_fan_in] with a score of 70, reflecting a fan‑in Sybil pattern where multiple new addresses deposit similar amounts (~0.002 ETH ± 30%). The sender’s wallet is 0 days old, has only two transactions, and currently holds no balance, increasing the suspicion that the funds may be part of a layer‑2 mixing operation or a wash‑trade scheme. These patterns warrant a higher‑level review by compliance staff.

</details>

---

## Finding #17: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x230dfdf0b632405af652ffd81312af093b73d253` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0022 ETH** ($4) |
| **Blocks** | 26547771-26547771 |

### 💬 What Happened
CRITICAL (rule score 155) The sender had only two transactions, all in the same block, and now has no balance left. Basically, someone dropped a small coin into a box that will later redistribute it to many people.

### 🔥 The Roast
Looks like a fresh wallet tried to sneak a few coins into the mix, like a kid slipping a cookie into a snack box that nobody can trace. The engine gave it an 85 for [no_kyc_offramp] (meaning the money is going to a place with no KYC checks) and a 70 for [sybil_fan_in] (meaning 1 of 12 senders are all sending almost the same amount, like a fan club). That's 155 points of suspiciousness, which is basically a red flag on steroids. If the wallet had a history, we might ignore it, but this is like a brand new spam account. Bottom line: this is the kind of pattern that makes auditors squint.

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of a brand-new wallet, no‑KYC off‑ramp destination, and a fan‑in Sybil pattern warrants immediate human review.**

Flag the transaction for manual investigation by AML compliance. Verify the sender’s source of funds and the legitimacy of the FixedFloat service, and consider placing a temporary hold pending further review.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from address 0x230dfdf0b632405af652ffd81312af093b73d253 to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f (FixedFloat 1) is flagged under Rule [no_kyc_offramp] due to the lack of KYC verification on the off‑ramp, and under Rule [sybil_fan_in] for exhibiting a fan‑in pattern with 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%). The transaction occurred in block 26547771, with a total value of 0.0022 ETH (~$4). The sender's wallet is brand new (age 0 days) and has only two transactions, both within the same block, and currently holds zero balance. These factors collectively trigger a high composite score of 155, warranting further investigation.

</details>

---

## Finding #18: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x655fbbd31805ebad23afcfd17596a872538b0260` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0020 ETH** ($3) |
| **Blocks** | 26547771-26547771 |

### 💬 What Happened
CRITICAL (rule score 155) The sender’s account is brand new, has only two transactions, and now has a zero balance, so all the money is out. This is like dropping a package into a slot that hides who sent it and then disappearing before anyone can track it.

### 🔥 The Roast
CRITICAL (rule score 155) On top of that, the engine flagged a sybil fan‑in (meaning many fake accounts are funneling similar amounts into the same spot, a sign of a coordinated fake identity scheme) with a 70‑point score. With a composite score of 155, it’s basically screaming, “Hey, we’re looking at you, new kid on the block!” The only thing missing is a fancy name for the sender, but the engine thinks that’s fine—after all, it’s just a new wallet with zero balance and two txs, like a kid who just got a new phone and immediately starts sending money to a mystery account.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 155)**

Flag the transaction for manual investigation, trace the source of funds, and review associated addresses for additional suspicious activity before allowing any further movement of assets.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from wallet 0x655fbbd31805ebad23afcfd17596a872538b0260, which is 0 days old, has a total transaction count of 2, and currently holds 0.000000 ETH. CRITICAL (rule score 155) AML Engine scoring indicates a composite risk score of 155, driven primarily by the [no_kyc_offramp] rule (score 85) and the [sybil_fan_in] rule (score 70) due to fan‑in of similar amounts from multiple accounts. CRITICAL (rule score 155) Further investigation is warranted to identify the source of funds and potential linkages to other suspicious activity.

</details>

---

## Finding #19: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x9767896e157e99bf2eb42ae8659b2cd8a387a7ab` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0023 ETH** ($4) |
| **Blocks** | 26547761-26547761 |

### 💬 What Happened
A brand‑new wallet (0 days old) sent about $4 worth of ETH to a FixedFloat 1 address, which is like dropping a small package into a slot that hides who sent it because it lets you swap ETH for a stablecoin without showing your ID.

### 🔥 The Roast
This is the crypto version of a kid with a $4 bill walking into a shady laundromat and saying, ‘No ID, just give me a coin.’ The wallet is so fresh it probably hasn’t even learned how to spell ‘wallet’ yet. The amount, 0.0023 ETH, is the blockchain’s tip jar in a coffee shop. No‑KYC off‑ramp? That’s like trying to sneak a snack into a gym without a bag check. And the sybil fan‑in? 12 friends all sending the same tiny amount to the same place—looks like a secret club of copycats. The engine gave it a 155 score, basically the crypto equivalent of ‘You might want to call the cops.’

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction’s composite score of 155, driven by a new wallet, no‑KYC off‑ramp, and sybil fan‑in, flags it as high risk.**

Initiate a manual SAR review focusing on the sender’s wallet history, verify the legitimacy of the FixedFloat 1 off‑ramp, and consider reporting to relevant compliance authorities if further suspicious patterns emerge.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet with zero days of activity and only two total transactions, currently zero balance. The AML engine flagged the transaction under rule no_kyc_offramp (score 85) due to deposit to a FixedFloat 1 address that allows conversion to stablecoin without KYC, and under rule sybil_fan_in (score 70) because the amount is similar to 12 other senders in the same block range. The composite score of 155 indicates a high risk for potential illicit activity, warranting a manual review. CRITICAL (rule score 155)

</details>

---

## Finding #20: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x64149aded313ddce55fa2d1dbab1d4d85838c173` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0020 ETH** ($3) |
| **Blocks** | 26547721-26547721 |

### 💬 What Happened
A brand‑new wallet just dropped about $3 worth of ETH into a FixedFloat 1 address that acts like a cash‑in machine for crypto. The sender’s account was created today, has only made two tiny moves, and now has no funds left in it, so it looks like a quick, anonymous tip‑off to a service that lets people move money around without knowing who they are.

### 🔥 The Roast
So we’ve got a brand‑new wallet that’s basically a crypto paper‑wallet that just hit a FixedFloat 1 address—think of it like dropping a pizza box into a slot that hides the pizza chef. The engine gave it a solid 155 on its “no‑KYC off‑ramp” score (meaning the money can’t be traced back to a verified identity) and a 70 on the “sybil fan‑in” score (so it’s one of 12 people sending roughly the same tiny amount, like a group of friends each sending a $3 tip to the same pizza place). CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**The transaction presents a high risk due to its new wallet origin, lack of KYC verification, and Sybil fan‑in pattern, warranting immediate escalation.**

Flag the transaction for manual review, gather additional context on the sender’s prior activity and the FixedFloat 1 address’s history, and consider requesting further identification or source of funds if the wallet is linked to a customer.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from 0x64149aded313ddce55fa2d1dbab1d4d85838c173 to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f exhibits several red flags. Rule [no_kyc_offramp] (score: 85) indicates the transfer to a FixedFloat 1 address represents an off‑ramp that does not require KYC verification, increasing the potential for anonymous movement of funds. Rule [sybil_fan_in] (score: 70) identifies this transaction as part of a Sybil fan‑in pattern, where multiple new wallets are sending similar amounts to the same destination, a known technique for layering illicit proceeds. The wallet’s age of 0 days and lack of prior activity further elevate the suspicion. The composite score of 155 warrants further human review to assess the legitimacy of the source and destination of the funds.

</details>

---

## Finding #21: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xc5c6220a8fa6a0b2bdf15f2b260ee062276c4813` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0021 ETH** ($3) |
| **Blocks** | 26547716-26547716 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (about $3) to a service called FixedFloat 1. Think of it like dropping a single $3 bill into a slot machine that doesn’t ask for your ID and then immediately disappears. The sender’s account only ever did two transactions and now has no funds left.

### 🔥 The Roast
Looks like we’ve got a fresh‑from‑the‑oven wallet that thinks it can play Monopoly with real money—no KYC off‑ramp (meaning the wallet is trying to cash out without showing who it is) scored a whopping 85. And on top of that, it’s part of a Sybil fan‑in pattern (multiple new accounts all sending about the same amount—like a choir of tiny “I’m not a scam” tweets) which got a 70. In plain terms: a bunch of new accounts all sending the same small amount into a place that doesn’t check identity. It’s the crypto equivalent of a group of kids handing over the same $3 bill to a cashier that never asks for a receipt.

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of a brand‑new wallet, no‑KYC off‑ramp, and Sybil fan‑in pattern indicates a high risk of illicit activity.**

Flag the transaction for manual review, request additional information about the source of funds, and monitor for any further activity from the same wallet or associated addresses.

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
- **sybil_fan_in** (+70) — 1 of 12 senders depositing similar amounts (~0.002 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction involves a 0‑day wallet (age 0 days) sending 0.0021 ETH to a FixedFloat 1 address, an off‑ramp service with no KYC checks, triggering rule [no_kyc_offramp] (score 85). Additionally, the sender’s pattern aligns with rule [sybil_fan_in] (score 70) due to the presence of 12 similar senders depositing comparable amounts (~0.002 ETH ± 30%). The wallet’s minimal activity (total tx count 2, current balance 0.000000 ETH) and immediate withdrawal further raise suspicion. CRITICAL (rule score 155)

</details>

---

## Finding #22: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x9e64d18073cd8ec20e2680124d0551ba1629fa20` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **24** token transfers totaling **$155,499** (200 USDC, 0 WETH, 0 WETH, 40,000 USDC, 0 WETH) |
| **Blocks** | 26547646-26547840 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 130.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**HIGH (rule score 130)**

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

**Rules Triggered** (1 rules, composite score: 130):
- **stablecoin_mixing** (+130) — 10 stablecoin transfer(s) to Across SpokePool V2: $155,461 total (USDC) from 1 unique sender(s) — 3 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #23: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x97ccdbea4632140639ad5ea9b944aa034eb15fd4` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **17** token transfers totaling **$14,167** (1,598 USDC, 0 WETH, 1,598 USDC, 210 USDT, 0 WETH) |
| **Blocks** | 26547645-26547840 |

### 💬 What Happened
A single wallet sent about $14,000 worth of stablecoins in many small chunks to a smart contract that pools liquidity. The transfers were all to the same contract and came in a tight time window, like someone dropping a bunch of envelopes into a box that hides who put them in.

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their money. HIGH (rule score 110) And the round numbers? That’s like buying the same souvenir every time—denomination layering for the win. HIGH (rule score 110) HIGH (rule score 110)

### 🎯 Verdict & Next Steps
**HIGH – the pattern of multiple stablecoin transfers to a single pool with round‑number amounts triggers a high‑risk stablecoin mixing score.**

Flag the wallet for enhanced due diligence and request additional source‑of‑funds information. Monitor future activity for further structuring or suspicious downstream transfers.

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
- **stablecoin_mixing** (+110) — 15 stablecoin transfer(s) to Across SpokePool V2: $14,167 total (USDC, USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The transaction set consists of 15 stablecoin transfers totaling $14,167 USD from 0x97ccdbea4632140639ad5ea9b944aa034eb15fd4 to 0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5 (Across SpokePool V2) between blocks 26547645-26547840. This activity triggers the stablecoin_mixing rule (score 110), indicating a pattern of stablecoin mixing with denomination layering and round‑number amounts. HIGH (rule score 110) The behavior warrants further review for potential layering or structuring.

</details>

---

## Finding #24: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **29** token transfers totaling **$40,697** (1,800 USDC, 6 WETH, 25,967 USDC, 0 WBTC, 1,321 USDT) |
| **Blocks** | 26547642-26547838 |

### 💬 What Happened
A single wallet sent 29 separate payments, mostly in stablecoins, all to a service called Across SpokePool V2, which is a kind of crypto "mixing" hub. Think of it like dropping a stack of envelopes into a machine that shuffles them so no one can trace which envelope came from where. The total amount moved was about $40,700, and the amounts were a mix of round numbers and oddly small fractions, which is a classic sign of someone trying to disguise the flow of money.

### 🔥 The Roast
So, this address decided to throw a $40k party in the SpokePool V2 club, inviting 29 guests (transactions) to make it look like a random street fair. The engine gave it a 110 on the stablecoin_mixing radar (meaning it's basically a smurfed-out batch of USDC and USDT), and the numbers were so tidy they could be from a spreadsheet, not a human. The only thing missing is a fancy tuxedo—those round numbers and tiny fractions are the crypto equivalent of a clown in a tux. HIGH (rule score 110) Either the sender is a hobbyist, a professional, or a very creative accountant—either way, the engine thinks it's suspicious.

### 🎯 Verdict & Next Steps
**HIGH because the composite score of 110 exceeds the threshold for potential mixing activity and the volume and pattern of stablecoin transfers indicate a high likelihood of obfuscation.**

Initiate a manual review of the sender address, including source‑of‑funds inquiry and cross‑referencing with internal and external databases. Consider flagging the transaction for further due diligence and potential reporting if additional red flags emerge.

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
- **stablecoin_mixing** (+110) — 24 stablecoin transfer(s) to Across SpokePool V2: $40,597 total (USDC, USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The transaction activity was flagged under Rule stablecoin_mixing (score: 110). Evidence includes 24 stablecoin transfers (USDC and USDT) totaling $40,597 to Across SpokePool V2 from a single sender, with 29 total transfers in the block range 26547642-26547838. The pattern exhibits denomination layering and round-number amounts, characteristic of attempts to obscure the origin of funds. The sender's wallet has no publicly available activity history, and the overall volume and structure warrant further investigation under AML compliance protocols.

</details>

---

## Finding #25: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x28a4d41776968c1201a807ec51ffb405362b8882` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **3** token transfers totaling **$10,913** (400 USDT, 9,513 USDT, 1,000 USDC) |
| **Blocks** | 26547683-26547836 |

### 💬 What Happened
A single wallet sent three separate amounts of stablecoins—about $400, $9,513.87, and $1,000—into a decentralized exchange pool, totaling roughly $10,913. This is like someone dropping three grocery bills into a blender that mixes them up so no one can tell which bill came from whom.

### 🔥 The Roast
This wallet decided to play a game of "Hide and Seek" with $10k worth of stablecoins. 110 points on the stablecoin_mixing rule? That's like getting a gold star in the "I have no idea where my money came from" class. The amounts are all neat round numbers, just like a magician pulling a rabbit out of a hat—except the rabbit is a $9,513.87 USDT. If you think this is a normal transaction, remember mixers are like that friend who always says "I don't know where I got this money" and then passes it on. And the Across SpokePool V2? Sounds fancy but it's basically a blender for your crypto.

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag the transaction for manual review by compliance. HIGH (rule score 110)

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to Across SpokePool V2: $10,913 total (USDC, USDT) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x28a4d41776968c1201a807ec51ffb405362b8882) executed three stablecoin transfers totalling $10,913 to the Across SpokePool V2 contract (0x5c7bcd6e7de5423a257d81b442095a1a6ced35c5) within blocks 26547683-26547836. This triggered the stablecoin_mixing rule, scoring 110, indicating multiple stablecoin transfers to a known mixing service with round-number denominations typical of layering. The pattern aligns with known mixing behaviors and raises concern for potential obfuscation of funds. HIGH (rule score 110)

</details>

---

## Finding #26: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xfa1b28052bd8087b1cf64ee9429feb324e95b0ff` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **18** token transfers totaling **$25,881** (1,345 USDT, 1 WETH, 992 USDT, 998 USDC, 4,943 USDC) |
| **Blocks** | 26547652-26547824 |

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
- **stablecoin_mixing** (+110) — 16 stablecoin transfer(s) to Across SpokePool V2: $25,879 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x9a47f3289794e9bbc6a3c571f6d96ad4e7baed16` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **3** token transfers totaling **$15,265** (495 USDT, 7,335 USDC, 7,434 USDC) |
| **Blocks** | 26547705-26547793 |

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
- **stablecoin_mixing** (+110) — 3 stablecoin transfer(s) to Across SpokePool V2: $15,265 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0x7560f0d8df5c0310af3d16e02a2ec44628866f74` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **4** token transfers totaling **$14,441** (112 USDT, 6,770 USDT, 1,852 USDT, 5,708 USDT) |
| **Blocks** | 26547703-26547774 |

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
- **stablecoin_mixing** (+110) — 4 stablecoin transfer(s) to Across SpokePool V2: $14,441 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: HIGH — Score 105

| | |
|---|---|
| **Sender** | `0xbfdfccd29ff12210711dcd7686b7f679626bebbd` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **1.8900 ETH** ($3,022) |
| **Blocks** | 26547681-26547681 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 105.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**HIGH (rule score 105)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 167 days |
| Total Transactions | 407 |
| Current Balance | 0.000072 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 105):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge
- **exit_rush** (+40) — Wallet balance near zero (0.000072 ETH) after moving 1.8900 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: HIGH — Score 105

| | |
|---|---|
| **Sender** | `0xf4acf17762cf10c4cb992281948f9895b125ae23` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **2.3805 ETH** ($3,807) |
| **Blocks** | 26547650-26547650 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 105.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**HIGH (rule score 105)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 19 days |
| Total Transactions | 3 |
| Current Balance | 0.003252 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 105):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge
- **exit_rush** (+40) — Wallet balance near zero (0.003252 ETH) after moving 2.3805 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: MEDIUM — Score 95

| | |
|---|---|
| **Sender** | `0xaefb4c1a6296546edd309d7cc46340563050ce0e` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **10.0000 ETH** ($15,991) |
| **Blocks** | 26547702-26547702 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 95.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 95)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 2042 days |
| Total Transactions | 105 |
| Current Balance | 1.486532 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 95):
- **high_value** (+30) — High-value transfer: 10.0000 ETH ($15,991)
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x27667a8be7a9c9f4a56edd7425abec7ca21e02ed` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0669 ETH** ($107) |
| **Blocks** | 26547791-26547791 |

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

## Finding #33: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xd15722ce50c250c188613a29a077cc7153b74533` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0016 ETH** ($3) |
| **Blocks** | 26547771-26547771 |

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
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xd7214b586fb0191cdf70ac339fa32f347b6a5d5e` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0250 ETH** ($40) |
| **Blocks** | 26547771-26547771 |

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

## Finding #35: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x5599e8b781420e7b9b91c94a292dac6e34b0cf3f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0018 ETH** ($3) |
| **Blocks** | 26547759-26547759 |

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
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xa77cec84e035a5eab10c68ad27e3631ce7f0428b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0017 ETH** ($3) |
| **Blocks** | 26547755-26547755 |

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
| Total Transactions | 2 |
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
| **Sender** | `0x2bae0d3bdc8f7cd836863a40767075a37eba0643` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0016 ETH** ($2) |
| **Blocks** | 26547745-26547745 |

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
| Total Transactions | 2 |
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
| **Sender** | `0x6e86642970d5c6d7c7b31cd518ddf399e73f7c47` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0017 ETH** ($3) |
| **Blocks** | 26547740-26547740 |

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
| Total Transactions | 2 |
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
| **Sender** | `0xa29ffd51b3ecdb33f03de2f5b12c6b112ba96df7` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0018 ETH** ($3) |
| **Blocks** | 26547733-26547733 |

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
| Total Transactions | 2 |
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
| **Sender** | `0xb29b5b5f348017076ab28434ee69df046d1c0721` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0250 ETH** ($40) |
| **Blocks** | 26547710-26547710 |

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
| **Sender** | `0xdeadef080ce0cae9f05fd19ba0962a5c1d839663` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.4331 ETH** ($693) |
| **Blocks** | 26547695-26547695 |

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
| **Sender** | `0x6bf8cf441e91038496707308e00ef0b014d5de4a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0013 ETH** ($2) |
| **Blocks** | 26547695-26547695 |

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
| Total Transactions | 2 |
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
| **Sender** | `0xb550bbffd1aebe0eac4457275317255858dd19c7` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0434 ETH** ($69) |
| **Blocks** | 26547679-26547679 |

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
| **Sender** | `0x5f1e4b6123d1aba56d2dcbd59f4988b165fa47d6` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0013 ETH** ($2) |
| **Blocks** | 26547676-26547676 |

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
| Total Transactions | 2 |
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
| **Sender** | `0x32dc0963cdcc37b58b33d37a092cdb97c8217883` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0100 ETH** ($16) |
| **Blocks** | 26547670-26547670 |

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
| **Sender** | `0xdaa68afd224294f40eebc3b6767308cc8d5f442e` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0650 ETH** ($104) |
| **Blocks** | 26547666-26547666 |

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
| **Sender** | `0x6f6aac08e73945d781e8d278dbb284201858d26f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0125 ETH** ($20) |
| **Blocks** | 26547665-26547665 |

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
| **Sender** | `0x23d050387a7cf94195ad60a8526320514d4fb919` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **1.0000 ETH** ($1,599) |
| **Blocks** | 26547643-26547643 |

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

## Finding #49: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfce2c69c16bf8005158ac309aba3c29382e72712` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$15** (15 USDT) |
| **Blocks** | 26547801-26547801 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $15 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #50: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x5ef604777c21946bfafdca2ff9d8a9a4a74e75dd` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$500** (500 USDC) |
| **Blocks** | 26547775-26547775 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $500 total (USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #51: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9a38a9cf79b5270f1e67ff6c305bb44143607ada` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$150** (150 USDC) |
| **Blocks** | 26547703-26547703 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $150 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #52: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xeb021cfc73b60351b2e96e446a072af3c4b0aa5a` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$9** (9 USDT) |
| **Blocks** | 26547644-26547644 |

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

## Finding #53: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x60ac95ec1153aa8199751917ede25d0ca49a36e2` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **4** token transfers totaling **$1,510** (1,400 USDC, 20 USDT, 60 USDT, 30 USDT) |
| **Blocks** | 26547644-26547808 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to Across SpokePool V2: $1,510 total (USDC, USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #54: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x50cfe7c1938db66a1a6d2e86d36f39fbef3d5c4a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **4** token transfers totaling **$61** (15 USDC, 33 USDC, 9 USDC, 4 USDC) |
| **Blocks** | 26547683-26547801 |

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
- **stablecoin_mixing** (+80) — 4 stablecoin transfer(s) to Across SpokePool V2: $61 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #55: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc186fa914353c44b2e33ebe05f21846f1048beda` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** token transfers totaling **$189** (189 USDT, 0 WETH) |
| **Blocks** | 26547774-26547774 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $189 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #56: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb1a429391b6079953bbf8a573763eb2567ccdf2f` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$200** (200 USDC) |
| **Blocks** | 26547755-26547755 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $200 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #57: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x69460570c93f9de5e2edbc3052bf10125f0ca22d` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$252** (252 USDC) |
| **Blocks** | 26547755-26547755 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $252 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #58: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x4510e7beb511b4bb163c79741d8272cd870ea693` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** token transfers totaling **$9,698** (9,698 USDC, 0 WETH) |
| **Blocks** | 26547703-26547751 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $9,698 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #59: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3a23f943181408eac424116af7b7790c94cb97a5` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$1,496** (1,496 USDC) |
| **Blocks** | 26547740-26547740 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $1,496 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #60: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3d2d2538b2dde72ac9f2730afe1799040f08f4f0` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$90** (90 USDC) |
| **Blocks** | 26547700-26547700 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $90 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #61: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfd03dafda8f241a8353b4dd87dd6df309c02bcc8` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$2,317** (2,317 USDT) |
| **Blocks** | 26547668-26547668 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $2,317 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #62: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xea6f17757172b189342852744d17577408d0f6af` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$4,493** (4,493 USDC) |
| **Blocks** | 26547661-26547661 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $4,493 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #63: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x7802d60e282b4f647432cbde24ce5cf8ea446d0a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$202** (202 USDT) |
| **Blocks** | 26547651-26547651 |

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $202 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #64: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xcaf331a897594b6f8604d40439fe93f758348dea` |
| **Target** | Stargate Router (`0x8731d54e9d02c28676...`) |
| **Activity** | **1** tx totaling **0.0012 ETH** ($2) |
| **Blocks** | 26547785-26547785 |

### 💬 What Happened
A wallet was caught interacting with Stargate Router. Our engine flagged it at score 65.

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
| Wallet Age | 1374 days |
| Total Transactions | 2926 |
| Current Balance | 2.076807 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Stargate Router — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #65: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x839a4547fb3aef7c68bfc28248f7fd1de952b524` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547836-26547836 |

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
| Wallet Age | 2019 days |
| Total Transactions | 586 |
| Current Balance | 0.002068 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #66: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x1b8baa83edfcaa40161d04f2bda51b0593397592` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547735-26547823 |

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
| Wallet Age | 1624 days |
| Total Transactions | 202 |
| Current Balance | 0.001685 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #67: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x9825153c83e8c5c5617d94a1bc956576b152c7a0` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547812-26547812 |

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
| Wallet Age | 1980 days |
| Total Transactions | 371 |
| Current Balance | 0.007073 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #68: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x9cbbdb85c5a34e77f311c60884a8a590d68db2f6` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547774-26547808 |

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
| Wallet Age | 714 days |
| Total Transactions | 150 |
| Current Balance | 0.003386 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #69: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x7d5a857d0f34d6990a1a60ca373a7b4f89a8e471` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0523 ETH** ($84) |
| **Blocks** | 26547801-26547801 |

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
| Wallet Age | 2168 days |
| Total Transactions | 1995 |
| Current Balance | 0.156534 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #70: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xb178724637480aae72ad3324534de55c04d9c338` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547799-26547799 |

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
| Wallet Age | 210 days |
| Total Transactions | 90 |
| Current Balance | 0.001262 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #71: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x55a179087318fce39445cb66922d6e0a76d33720` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547797-26547797 |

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
| Total Transactions | 4 |
| Current Balance | 0.013803 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #72: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xfea776d101cc0e8e127a4955a1ebc3bcb72a2f10` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0151 ETH** ($24) |
| **Blocks** | 26547787-26547787 |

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
| Total Transactions | 2 |
| Current Balance | 0.000177 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #73: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xf1c7be41f02799cff754a6eacd03ef17ae0ad192` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547785-26547785 |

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
| Wallet Age | 1526 days |
| Total Transactions | 3554 |
| Current Balance | 0.007201 ETH |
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
| **Sender** | `0xa16878bb974e7e0a9a1eeae45af80991a2a7800d` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547750-26547777 |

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
| Wallet Age | 1569 days |
| Total Transactions | 624 |
| Current Balance | 0.013239 ETH |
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
| **Sender** | `0xe2fb93aed14270ff72f710af377ca9136e0fe758` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **1.1690 ETH** ($1,869) |
| **Blocks** | 26547743-26547743 |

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
| Wallet Age | 1709 days |
| Total Transactions | 42 |
| Current Balance | 0.027890 ETH |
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
| **Sender** | `0x9107cdef746ac2ced23c5c61f948f3fcee3de7c4` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.0032 ETH** ($5) |
| **Blocks** | 26547703-26547711 |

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
| Wallet Age | 27 days |
| Total Transactions | 18 |
| Current Balance | 0.011266 ETH |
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
| **Sender** | `0x39057c940fcb75b8b11d63a247be26cf94bc7c8b` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0080 ETH** ($13) |
| **Blocks** | 26547711-26547711 |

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
| Wallet Age | 1047 days |
| Total Transactions | 1392 |
| Current Balance | 0.039372 ETH |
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
| **Sender** | `0xa530fef57e1690eb34c8ebf784b838fa545abe2d` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547703-26547703 |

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
| Total Transactions | 5 |
| Current Balance | 0.000065 ETH |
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
| **Sender** | `0x7ed5457daca5c284c3ada3add6bde87f9868c3c2` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547702-26547702 |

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
| Wallet Age | 1086 days |
| Total Transactions | 796 |
| Current Balance | 0.006943 ETH |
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
| **Sender** | `0x4d0f14db31c140b990c5f69b0a1d60a5eeb0b49e` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547694-26547694 |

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
| Total Transactions | 5 |
| Current Balance | 0.004331 ETH |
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
| **Sender** | `0xf3b9d9af8c6b7437623150c7a3987b130c390923` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0029 ETH** ($5) |
| **Blocks** | 26547694-26547694 |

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
| Wallet Age | 228 days |
| Total Transactions | 1274 |
| Current Balance | 0.000062 ETH |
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
| **Sender** | `0x36a602fc9beffa9876b293a8f8693c62cda0b1bc` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0065 ETH** ($10) |
| **Blocks** | 26547691-26547691 |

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
| Wallet Age | 497 days |
| Total Transactions | 27 |
| Current Balance | 0.000004 ETH |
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
| **Sender** | `0x65a2090d1c90b0e93cef8dc77a8262aa79ad9166` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547691-26547691 |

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
| Wallet Age | 126 days |
| Total Transactions | 131 |
| Current Balance | 0.000297 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #84: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xba835bacdb5d77cb14f91f1a932a520ab7bbafdb` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0010 ETH** ($2) |
| **Blocks** | 26547681-26547681 |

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
| Wallet Age | 1058 days |
| Total Transactions | 211 |
| Current Balance | 0.000067 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #85: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x7fab7df6782e67df7caddbe2d2222521fb97af1d` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0622 ETH** ($100) |
| **Blocks** | 26547681-26547681 |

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
| Wallet Age | 2114 days |
| Total Transactions | 6972 |
| Current Balance | 0.002190 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #86: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x0dc1e92fbcc8413b1341f4c1b1c203c3b1a03d73` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547680-26547680 |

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
| Wallet Age | 394 days |
| Total Transactions | 13317 |
| Current Balance | 0.051118 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #87: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xec23cbf942e94cd80a1985d18bd6ae30f8b469e9` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547664-26547664 |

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
| Wallet Age | 286 days |
| Total Transactions | 11 |
| Current Balance | 0.002137 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #88: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x1890a175f148affa5f36c3731de6507724a73792` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **3.0000 ETH** ($4,797) |
| **Blocks** | 26547661-26547661 |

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
| Wallet Age | 1362 days |
| Total Transactions | 75 |
| Current Balance | 0.079720 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #89: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x73fd0ca9344a48f64db2a09027b6ff085b8f8020` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26547644-26547644 |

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
| Wallet Age | 68 days |
| Total Transactions | 442 |
| Current Balance | 0.008612 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**89 suspicious findings** detected across 89 unique wallets. Highest risk score: **255**.

| | |
|---|---|
| 🔴 CRITICAL | 21 |
| 🟠 HIGH | 9 |
| Wallets flagged | 89 |
| Suspicious value | 45.5145 ETH ($72,784) + $298,046 in stablecoins |
| Blocks scanned | 26547642 — 26547841 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 2 of 25 attempted analyses this run.
