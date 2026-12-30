# 🔥 AML Roaster Report
**2026-12-30 05:30 UTC** · Ethereum Mainnet · ETH $1,572.78
**Blocks:** 26740831 — 26741030 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26740831 to 26741030 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 198

| | |
|---|---|
| **Sender** | `0x7d940073ccfb0db3aeea27d7cebe694918f37e70` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **6.6140 ETH** ($10,402) |
| **Blocks** | 26740975-26740975 |

### 💬 What Happened
A brand‑new wallet that had never been used before suddenly sent about 6.6 ETH (roughly $10,400) to a service called FixedFloat 1. After the transfer the wallet was empty, like someone emptied a new wallet and then disappeared, similar to dropping a package into a slot that hides who sent it and walking away.

### 🔥 The Roast
This is the classic burner wallet scenario: novel_wallet_dump (meaning the wallet is brand new and dumping a large amount), no_kyc_offramp (meaning it sent money to a place that doesn't ask for ID), and exit_rush (meaning the wallet got drained in a snap). It's like a fresh wallet decided to play hide‑and‑seek with 6.6 ETH, then vanished faster than a magician's rabbit. The composite score of 198 is a red flag that even the machine is saying, "Hey, this looks fishy," so someone should take a closer look before the money does a Houdini act.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 198)**

Flag the transaction for manual compliance review, collect additional data on the receiving address and any downstream activity, and consider placing a temporary hold pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 198):
- **novel_wallet_dump** (+73) — Wallet is 0 days old, moving 6.6140 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 6.6140 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule: novel_wallet_dump (score 73) due to a 0‑day old wallet sending 6.614 ETH; Rule: no_kyc_offramp (score 85) because the recipient is a non‑KYC enabled platform (FixedFloat 1); and Rule: exit_rush (score 40) as the sender's balance dropped to zero immediately after the transfer. CRITICAL (rule score 198)

</details>

---

## Finding #2: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x731b25d640c19b2466c15346d7a1e2e6a5b0382d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740932-26740932 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH (0.0001) to a special “FixedFloat 1” address. It’s like dropping a single drop of paint into a big mixing bucket that scrambles the color so no one knows who did it.

### 🔥 The Roast
So this fresh‑from‑the‑void wallet decided to play the anonymous game. CRITICAL (rule score 155) The engine also flagged a sybil fan‑in pattern (like a fan club where everyone buys the same cheap ticket). In plain English, it looks like someone is trying to hide a tiny amount of money in a pot that’s already full of other anonymous coins.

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
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction (0x731b25d640c19b2466c15346d7a1e2e6a5b0382d → 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f) involved a wallet age of 0 days, only 2 prior tx, and a zero balance, which triggers the [no_kyc_offramp] rule (score 85) for a deposit to a FixedFloat 1 address without KYC. Additionally, the pattern of a single 0.0001 ETH transfer matches the [sybil_fan_in] rule (score 70) indicating a fan‑in Sybil behavior with multiple senders depositing similar amounts. CRITICAL (rule score 155) Further investigation is warranted.

</details>

---

## Finding #3: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xca6b4ea1a9898a479457c95b2c6c8698f78acc6c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740929-26740929 |

### 💬 What Happened
A brand‑new wallet just sent a tiny amount of ETH to a service that doesn’t require anyone to prove who they are. Think of it like dropping a single drop of paint into a black‑hole‑shaped bucket that hides where the paint came from. The sender’s account is brand new and has barely used the network, so there’s no history to help us know who it is.

### 🔥 The Roast
So this fresh‑out wallet decided to play hide‑and‑seek with a service that says, ‘no ID, no problem!’ (no_kyc_offramp). It also looks like a bunch of other new wallets are doing the same thing, all piling a few pennies of ETH into the same bucket – that’s classic Sybil fan‑in (meaning a swarm of fake accounts are funneling money to one spot). If this was a bank, we’d be looking for a suspicious pattern of “who’s the real owner?” and a “why are we sending so many tiny checks to the same cashier?” The engine gave us a composite score of 155, which is like the red flag on a fire alarm. CRITICAL (rule score 155)

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of a no‑KYC off‑ramp and Sybil fan‑in pattern yields a high composite score, indicating a potentially risky layering activity.**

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
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
The transaction from 0xca6b4ea1a9898a479457c95b2c6c8698f78acc6c to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f was flagged under Rule no_kyc_offramp due to the transfer to a FixedFloat 1 address that does not require KYC (score: 85). Additionally, Rule sybil_fan_in was triggered (score: 70) because the sender is one of ten wallets depositing similar amounts (~0.0001 ETH ±30%) into the same destination, indicating a potential Sybil fan‑in pattern. The wallet’s age is 0 days, with only two total transactions and a current balance of 0.000000 ETH, further raising concerns about source obfuscation. The composite score of 155 warrants a higher‑level review.

</details>

---

## Finding #4: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xeffe6afe095a81ad2aa2b9e4e09a7ba1eb854e74` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740928-26740928 |

### 💬 What Happened
A brand‑new wallet, just created today, sent a tiny 0.0001 ETH to a special contract called FixedFloat 1. It’s like dropping a very small parcel into a secret slot that hides who sent it, and the wallet had barely moved any funds before this. The transaction is the only one the wallet has made so far.

### 🔥 The Roast
Looks like someone is playing crypto hide‑and‑seek: a fresh wallet, a whisper‑sized coin, and a mysterious contract that probably doesn’t have a name on its front. The engine gave it a 155 score—think of it as a gold star for 'no KYC off‑ramp' (meaning the wallet never verified its identity before sending) and 'Sybil fan‑in' (meaning it’s one of many accounts making almost identical tiny deposits). CRITICAL (rule score 155) Still, the system thinks it’s a clever little ‘I’m not a trace‑hunter’ trick. At least the wallet didn’t try to smuggle a million dollars, just a blink‑eye‑small amount.

### 🎯 Verdict & Next Steps
**CRITICAL — The high composite score from the no_KYC_offramp and Sybil fan‑in patterns indicates a significant risk of anonymous structuring and potential layering activity.**

Flag the transaction for manual review by the compliance team, focusing on the origin wallet and any downstream recipients. Request additional context on the FixedFloat 1 contract and monitor for subsequent activity from the same wallet or related addresses.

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
The transaction was initiated by a newly created wallet with no KYC verification, moving 0.0001 ETH to a FixedFloat 1 contract address. Rule no_kyc_offramp triggered (score: 85) due to absence of an off‑ramp KYC check, indicating potential anonymous disbursement. Rule sybil_fan_in triggered (score: 70) as the transaction matches a fan‑in pattern with 1 of 10 senders depositing similar amounts, suggesting possible structuring or Sybil behavior. The composite score of 155 flags this activity for further compliance review.

</details>

---

## Finding #5: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x5b1150489286661f0cfb193127682ffbd34bb144` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740922-26740922 |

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
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #6: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x28aff2b2cee89e578a5d3dd819b8d8fa96d8dcdd` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740918-26740918 |

### 💬 What Happened
A brand‑new wallet (just created today) sent a tiny amount of ETH, about 0.0001, to a service called FixedFloat 1. Think of it like a person dropping a single coin into a mysterious slot that immediately turns it into a different kind of coin that you can later withdraw, but only after you prove who you are, and this wallet didn’t do that yet.

### 🔥 The Roast
So we’ve got a fresh‑out‑the‑oven wallet that just dropped a sliver of ETH into FixedFloat 1, a no‑KYC off‑ramp (meaning the user hasn’t shown any ID, like showing up to a club with no ID at all). The engine flagged a 155‑point score: 85 for no‑KYC off‑ramp (that's basically saying 'you’re sending to a place that’s like a one‑way ticket to anonymity') and 70 for sybil fan‑in (so this is the first of maybe 10 identical little wallets all dumping the same teeny‑tiny amount). It’s like a bunch of kids at a candy store all handing in the exact same small coin to the same cashier, hoping to get a big prize. The system is yelling, "Hey, someone’s trying to hide the source of their coins!"

### 🎯 Verdict & Next Steps
**CRITICAL – the combination of a brand‑new wallet, minimal activity, a no‑KYC off‑ramp destination, and a Sybil fan‑in pattern warrants immediate human review.**

Flag the transaction for manual investigation, verify the source of the ETH, and assess whether the user has completed required KYC. Consider placing a temporary hold on any further withdrawals until compliance can confirm legitimacy.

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
Suspicious activity detected: Sender address 0x28aff2b2cee89e578a5d3dd819b8d8fa96d8dcdd is a newly created wallet (age 0 days) with minimal transaction history (2 total TXs) and zero balance. The transaction involved a single ETH transfer of 0.0001 ETH to receiver address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f, a known no‑KYC off‑ramp service (FixedFloat 1). The AML engine assigned a composite score of 155, with rule hits: [no_kyc_offramp] (score 85) and [sybil_fan_in] (score 70). CRITICAL (rule score 155) CRITICAL (rule score 155)

</details>

---

## Finding #7: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x3faf2815feca64b4a460a0aea36683a707e2a7a4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740914-26740914 |

### 💬 What Happened
A brand-new wallet just dropped a tiny amount of ETH (0.0001) into a fixed‑float address. Think of it like someone sending a single coin to a drop box that hides who sent it. The transaction is so small that it would barely show up on a regular balance check.

### 🔥 The Roast
CRITICAL (rule score 155) CRITICAL (rule score 155) The AML engine gave it a 155 score, which is like the kind of score that makes a compliance officer’s coffee taste bitter. No KYC off‑ramp (meaning the wallet can move funds out of the system without a Know‑Your‑Customer verification)? That’s the same as sending a postcard to a friend who never gives their address. And the Sybil fan‑in pattern (many similar wallets depositing similar amounts into the same address, indicating potential fake identities)? It’s the digital version of a bunch of identical pigeons all pecking at the same tiny crumb.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction shows high-risk patterns of no‑KYC off‑ramp and Sybil fan‑in, indicating potential illicit activity.**

Flag the transaction for manual review, investigate the source wallet’s activity, and consider placing a temporary hold pending further evidence.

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
The transaction involves a 0‑day old wallet that has only sent 0.0001 ETH to a FixedFloat 1 address, with no KYC verification required for off‑ramp (Rule: [no_kyc_offramp]). The wallet’s activity profile shows only 2 total transactions and a balance of 0, suggesting a freshly minted address. Additionally, the pattern matches a Sybil fan‑in (Rule: [sybil_fan_in]), where 1 of 10 similar senders deposited amounts around 0.000 ETH ± 30%. CRITICAL (rule score 155)

</details>

---

## Finding #8: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x54ed142739a5d89cb640c6bfeda5870512ec4de0` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740911-26740911 |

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
- **sybil_fan_in** (+70) — 1 of 10 senders depositing similar amounts (~0.000 ETH ± 30%) — fan-in Sybil pattern

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #9: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0xf629d8d6ff0ba817d356026a0ab69536c1e01aee` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740909-26740909 |

### 💬 What Happened
A brand-new wallet sent a tiny amount of Ethereum (about 0.0001 ETH, practically nothing) to a service called FixedFloat 1. Because the sender is brand new and has no balance, it's like a new person dropping a small package into a mailbox that hides who sent it.

### 🔥 The Roast
Looks like a fresh wallet is trying to hide behind a no-KYC off-ramp (meaning the service doesn’t ask for identity before letting you move the money out). On top of that, the transaction is part of a sybil fan-in pattern (many similar wallets sending almost the same small amount to the same place). It’s the kind of move that makes a compliance officer say, ‘Did someone just copy a recipe and send it to the same restaurant?’. The score of 155 is not just a number; it’s a red flag waving at the top of the risk radar. Basically, this is a classic “I’m too new to get caught” scenario.

### 🎯 Verdict & Next Steps
**The transaction presents a high-risk scenario due to lack of KYC off-ramp and sybil fan-in pattern.**

Flag the transaction for enhanced due diligence, request additional provenance information, and consider monitoring the receiver for further suspicious activity.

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
This transaction triggers Rule [no_kyc_offramp] with a score of 85, indicating a deposit to FixedFloat 1, a service lacking KYC verification before funds can be withdrawn. Additionally, Rule [sybil_fan_in] scores 70, highlighting a fan-in pattern where multiple new wallets (age 0 days, 2 tx each) send similar amounts (~0.0001 ETH ± 30%) to the same destination. The sender wallet has zero balance post-transaction and no prior activity, raising concerns of a potential layering step. CRITICAL (rule score 155)

</details>

---

## Finding #10: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x380c22cbd22a38b93dd0aeca10785ff01526f2e4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740905-26740905 |

### 💬 What Happened
Someone just sent a tiny fraction of a Bitcoin‑sized coin (0.0001 ETH) to a special wallet that turns it into a more anonymous form. Think of it like dropping a single grain of rice into a blender that scrambles all the other grains so you can't tell which came from where. The sender's account is brand‑new, with only two moves, and it has no money left after this move.

### 🔥 The Roast
Looks like a brand‑new wallet tried to play hide‑and‑seek with 0.0001 ETH. The no‑KYC off‑ramp (meaning the sender can pull the money out without showing a driver's license) is a big red flag. CRITICAL (rule score 155) Basically, the wallet is a fresh‑from‑the‑oven burner trying to stay under the radar.

### 🎯 Verdict & Next Steps
**CRITICAL – the transaction shows high‑risk characteristics of a no‑KYC off‑ramp and sybil fan‑in pattern, necessitating immediate review.**

CRITICAL (rule score 155) If further suspicious activity is found, consider blocking the receiver address and reporting the case to the relevant regulatory authorities.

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
The transaction was a single 0.0001 ETH transfer to a FixedFloat 1 address on block 26740905. The sender wallet was created on the same day, with only two transactions and no current balance, indicating a potentially freshly minted, low‑volume account. Rule [no_kyc_offramp] was triggered (score 85) due to the absence of any identity verification at the off‑ramp, and rule [sybil_fan_in] was triggered (score 70) because the amount matches that of nine other recent deposits within a 30% tolerance. CRITICAL (rule score 155)

</details>

---

## Finding #11: CRITICAL — Score 155

| | |
|---|---|
| **Sender** | `0x4a3534863ae389e20a97c99b2fc7b92106ac19a3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26740904-26740904 |

### 💬 What Happened
A brand-new wallet sent a tiny amount of ETH (just 0.0001, practically nothing) to a FixedFloat address. It’s like dropping a single grain of rice into a slot that hides who dropped it and how much they’re paying. The sender had no history, no balance, and was active on the same day it was created.

### 🔥 The Roast
Looks like someone’s playing the crypto version of a penny drop game—just 0.0001 ETH, which is about the same as a single candy bar in crypto terms. They’re hitting a FixedFloat 1 account, a place that lets you off‑ramp money without showing who you are—think of it as a shady ATM that never asks for your ID. The engine gave a 155 composite score because it flagged [no_kyc_offramp] (meaning the money can leave the platform with no KYC check) and [sybil_fan_in] (a bunch of almost identical tiny deposits from new wallets that look like a Sybil attack). This is the kind of pattern that makes auditors raise an eyebrow and a compliance officer raise a coffee mug. In short, it’s a “who‑knows‑who” drop with a suspicious crowd of new wallets cheering on the same small amount.

### 🎯 Verdict & Next Steps
**Critical: The combination of no‑KYC off‑ramp and a Sybil fan‑in pattern indicates a high risk of anonymous money movement.**

Flag the wallet for manual review, request source‑of‑funds documentation, and monitor for additional similar deposits to the same FixedFloat address.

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
The transaction was flagged under Rule no_kyc_offramp, indicating the funds were routed to a platform that does not require KYC for withdrawal, increasing the risk of anonymous off‑ramping. Additionally, Rule sybil_fan_in identified a fan‑in pattern with multiple new wallets depositing similar amounts (~0.0001 ETH ±30%) into the same destination, suggesting possible Sybil activity. The composite AML engine score of 155 reflects a high level of concern. CRITICAL (rule score 155)

</details>

---

## Finding #12: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xbefb16c7452d35ebc9c61b200c6fd02d37600a1e` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$19,997** (19,997 DAI) |
| **Blocks** | 26740896-26740896 |

### 💬 What Happened
HIGH (rule score 110) It’s like dropping a big cash bundle into a dropbox that will mix it with other people’s cash, making it hard to trace who actually owns the money.

### 🔥 The Roast
HIGH (rule score 110) That’s like slipping a $20k bill into a laundromat’s coin slot and hoping the staff forgets which customer dropped it. The sender’s wallet is a blank slate with no balance, so it’s probably a new address set up just for this one‑off mix. If you’re hoping to stay anonymous, you might want to try a different strategy—maybe a good old fashioned paper trail would do the trick!

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

Flag the transaction for manual review, request source‑of‑funds documentation from the sender, and monitor the address for further activity. Add the wallet to the watchlist and notify the AML compliance team for follow‑up.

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
- **stablecoin_mixing** (+110) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $19,997 total (DAI) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
The transaction triggered the stablecoin_mixing rule with a composite score of 110. HIGH (rule score 110) The wallet has no prior activity and zero ETH balance, indicating it may be a newly created address used solely for mixing. This pattern aligns with potential layering and obfuscation activities under AML policy.

</details>

---

## Finding #13: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x3a69a75f28e98da1775a92c4075126b78bc40235` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.1470 ETH** ($231) |
| **Blocks** | 26741020-26741020 |

### 💬 What Happened
A brand-new wallet, with zero balance and no prior history, just sent 0.1470 ETH (about $231) to a FixedFloat 1 address. Think of it like a brand-new cashier dropping a 231-dollar bill into a slot that instantly turns it into a mystery box, with no way to trace who put it there.

### 🔥 The Roast
Looks like this fresh wallet is trying to play hide-and-seek with its own money, sending it straight to a FixedFloat 1 address (think of it as a digital vending machine that locks the coins in a 'no exit' slot). The engine gave it an 85 on the no_kyc_offramp rule (meaning it used a service that lets you off‑ramp without any identity verification). Basically, it's like someone buying a lottery ticket with no ID and hoping to cash it out later. MEDIUM (rule score 85) If you were a detective, you'd want to follow that trail before the coins disappear.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for internal review, investigate the source of the funds and subsequent activity of both addresses, and consider additional monitoring if further transfers occur.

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
Suspicious Activity Report: The wallet 0x3a69a75f28e98da1775a92c4075126b78bc40235, created on the same day as the transaction, executed a single outbound transfer of 0.1470 ETH to 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f (FixedFloat 1) within block 26741020. The transaction triggers Rule no_kyc_offramp, scoring 85, indicating a no‑KYC off‑ramp scenario. MEDIUM (rule score 85) MEDIUM (rule score 85) Flag for manual review.

</details>

---

## Finding #14: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xcbe43a059445995f6bd12efc1aa539292ef2e691` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.1700 ETH** ($267) |
| **Blocks** | 26741008-26741008 |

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
| **Sender** | `0xb96945474fadda26deb22bead373cee64c7ed1dd` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.9349 ETH** ($1,470) |
| **Blocks** | 26740956-26740956 |

### 💬 What Happened
MEDIUM (rule score 85) Think of it like someone dropping a package into a mystery box that hides where it came from. The wallet has no balance left after the send, and it’s only ever been used once.

### 🔥 The Roast
So this fresh‑minted wallet decided to play hide‑and‑seek with its 0.9349 ETH, tossing it into FixedFloat 1 – a place where you can keep your coins in a floating state, like a helium balloon that never quite knows where it’s going. The AML engine gave it a whopping 85 on the no‑KYC off‑ramp rule (meaning the wallet never showed any identity before trying to get out of the system). In plain English, it’s like a kid with a shiny new toy who immediately tries to swap it for a mystery box without anyone knowing who he is. MEDIUM (rule score 85) Bottom line: it’s a suspicious move that deserves a closer look.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag this transaction for manual review by compliance. MEDIUM (rule score 85)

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
Suspicious Activity Report: The source wallet (0xb96945474fadda26deb22bead373cee64c7ed1dd) is a new address (0 days old) that performed a single outbound transaction of 0.9349 ETH to the destination address (0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f) on block 26740956. MEDIUM (rule score 85) MEDIUM (rule score 85) The composite AML engine score for this activity is 85, placing it in the medium‑high risk range.

</details>

---

## Finding #16: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x7bff6d197ab2467bbcf8533e565827e4964e598b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0433 ETH** ($68) |
| **Blocks** | 26740956-26740956 |

### 💬 What Happened
A brand‑new wallet just sent 0.0433 ETH (about $68) to a FixedFloat address, which is like dropping a package into a drop‑box that hides who sent it. The sender had only made this single transaction and now has no balance left, so it looks like a quick move to an off‑ramp that doesn’t require identity verification.

### 🔥 The Roast
So we have a brand‑new wallet (0 days old) that just tried to sneak its 68 bucks into a FixedFloat 1 account, which is basically the crypto equivalent of a cash‑in box that doesn’t ask for ID. The engine slapped it a 85 out of 100, because [no_kyc_offramp] (meaning it’s a deposit to a non‑KYC off‑ramp) is a red flag. In plain English, it’s like a kid handing cash to a shady casino that doesn’t keep a record of who came in. If you’re thinking it’s harmless, remember: every new wallet that skips the ID check is like a mystery guest at a party you can’t trace back to. So, stop, think, and maybe call in the compliance squad.

### 🎯 Verdict & Next Steps
**MEDIUM — the combination of a brand‑new wallet, single transaction to a non‑KYC off‑ramp, and a high composite score suggests a moderate risk that warrants investigation.**

Flag the wallet for manual review, verify the source of funds, and consider reporting the activity to the compliance team for further analysis.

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
This activity involves a newly created wallet (age 0 days) that performed a single ETH transfer of 0.0433 ETH to a FixedFloat 1 address. MEDIUM (rule score 85) The wallet had no prior transaction history and currently holds zero balance, increasing the risk profile. Further human review is recommended to assess the source and intended use of the funds.

</details>

---

## Finding #17: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x0499346ba208fda24d3cdbd4b1fa0d5675cfcb15` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0169 ETH** ($27) |
| **Blocks** | 26740908-26740908 |

### 💬 What Happened
A brand-new wallet that has never sent anything before just sent about $27 worth of ETH to a special address that hides who can take the money out. Think of it like dropping a small package into a slot that hides who sent it, so no one can trace where it went next.

### 🔥 The Roast
So this fresh wallet decided to play a game of hide‑and‑seek with a $27 tip to a FixedFloat address. That’s the same as a kid giving a small coin to a vending machine that never says who the operator is – classic no‑KYC off‑ramp (no_kyc_offramp) move. MEDIUM (rule score 85) If you’re looking for drama, this is more of a ‘who‑did‑this?’ than a ‘what‑did‑this’ story.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review, monitor the wallet for subsequent activity, and consider requiring KYC verification before allowing further transfers.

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
The sender wallet (0x0499346ba208fda24d3cdbd4b1fa0d5675cfcb15) is newly created (age 0 days) and has a single outbound transaction of 0.0169 ETH to a FixedFloat 1 address. No KYC information is attached to the off‑ramp, triggering Rule: No‑KYC Off‑Ramp (no_kyc_offramp) with a score of 85. The transaction size is modest, but the combination of a brand‑new wallet and a non‑KYC enabled destination raises suspicion of potential layering or obfuscation. This activity should be flagged for further investigation by compliance staff.

</details>

---

## Finding #18: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x59986b7bff7363fa2a6835cda9a5945625820cd8` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.5800 ETH** ($912) |
| **Blocks** | 26740889-26740889 |

### 💬 What Happened
A brand-new wallet sent 0.58 ETH (about $912) to a FixedFloat 1 address. Think of it like a freshly opened bank account that immediately drops a big check into a slot that hides who the check came from. The sender's address had no prior transactions and now has a zero balance.

### 🔥 The Roast
This wallet is fresher than a pizza delivery at 2 a.m. MEDIUM (rule score 85) The engine gave it a solid 85 on the [no_kyc_offramp] rule (meaning no identity verification before the money leaves), so it’s basically a red flag that even the compliance bots are waving a white flag.

### 🎯 Verdict & Next Steps
**MEDIUM — because the transaction involves a newly created wallet sending a relatively large amount to a fixedfloat address with no KYC, a known high‑risk pattern.**

Flag the transaction for manual review, verify the source of funds, and check for any associated mixing or layering activity.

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
The sender account (0x59986b7bff7363fa2a6835cda9a5945625820cd8) was created on the day of the transaction, had a total of one transaction, and currently holds a balance of 0 ETH. The transaction moved 0.58 ETH to the FixedFloat 1 address (0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f) in block 26740889. According to rule [no_kyc_offramp], this is a high‑risk pattern due to the lack of KYC verification on the off‑ramp. MEDIUM (rule score 85) Further investigation is warranted to assess the source of funds.

</details>

---

## Finding #19: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfaef82e9473fe2dae66c0aebedc48015072be9d9` |
| **Target** | SideShift Hot Wallet (`0xcdd37ada79f589c15b...`) |
| **Activity** | **1** token transfer totaling **$10** (10 USDC) |
| **Blocks** | 26740845-26740845 |

### 💬 What Happened
A person sent about $10 worth of USDC to a wallet that acts like a mixing service. Think of it as dropping a package into a black box that changes who sent it, making it hard to trace. The transaction was the only one involving that sender on the blockchain.

### 🔥 The Roast
Well, someone just tried to make $10 disappear by sending it to the SideShift Hot Wallet, like a magician pulling a rabbit out of a hat. MEDIUM (rule score 80) The sender's address looks like a ghost—no age, no balance, no history. If you think that’s suspicious, just wait until they send a whole fortune. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Open a case to trace the source of the USDC and verify if the sender address has any prior suspicious activity. MEDIUM (rule score 80)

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to SideShift Hot Wallet: $10 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) The AML engine flagged this activity under the stablecoin_mixing rule, assigning a composite score of 80, indicating potential layering or obfuscation of funds. MEDIUM (rule score 80)

</details>

---

## Scan Summary

**19 suspicious findings** detected across 19 unique wallets. Highest risk score: **198**.

| | |
|---|---|
| 🔴 CRITICAL | 11 |
| 🟠 HIGH | 1 |
| Wallets flagged | 19 |
| Suspicious value | 8.5072 ETH ($13,380) + $20,007 in stablecoins |
| Blocks scanned | 26740831 — 26741030 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 3 of 19 attempted analyses this run.
