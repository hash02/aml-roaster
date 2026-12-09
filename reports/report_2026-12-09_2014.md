# 🔥 AML Roaster Report
**2026-12-09 20:12 UTC** · Ethereum Mainnet · ETH $1,502.24
**Blocks:** 26594729 — 26594928 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26594729 to 26594928 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 205

| | |
|---|---|
| **Sender** | `0x4c4f94b2fa81bac3e33849686f3907d440abf2d2` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **3** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594739-26594892 |

### 💬 What Happened
A wallet sent three tiny, identical amounts of ETH (each 0.0000) to a privacy relay that hides the recipient, all in a short block range. Think of it as someone dropping three identical envelopes into a slot that scrambles who sent them, trying to make the trail hard to follow. The total value is zero, but the pattern looks like someone trying to layer and obscure the flow of funds.

### 🔥 The Roast
CRITICAL (rule score 205) The privacy protocol used (Railgun Relay) is basically the crypto version of a secret agent's cloak, but it didn't hide the fact that the sender's been active for 338 days and has made over 2,600 transactions. Structuring rule hit 70 (meaning the pattern looks like classic smurfing, where a big sum is broken into tiny pieces). Peel chain linear scored 60, because the deposits are in a straight line, like a conveyor belt of suspiciousness. Privacy protocol hit 75, because the wallet used a privacy tech that is not Tornado Cash, but still a privacy protocol. Overall, the composite score of 205 is like a red flag that says, "Stop, I'm suspicious!"

### 🎯 Verdict & Next Steps
**CRITICAL — composite score 205 indicates high likelihood of layering and structuring activity.**

Flag this wallet for manual review, investigate the source and subsequent movements of any linked funds, and consider freezing if further suspicious activity is confirmed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 338 days |
| Total Transactions | 2631 |
| Current Balance | 0.399056 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 205):
- **structuring** (+70) — All 3 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 3 sequential similar deposits — layering pattern
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction involves wallet 0x4c4f94b2fa81bac3e33849686f3907d440abf2d2 sending three identical zero-amount ETH transfers to a Railgun Relay address. Rule structuring (score 70) indicates textbook smurfing, as all three deposits are identical and minimal, potentially designed to avoid detection thresholds. Rule peel_chain_linear (score 60) shows a layering pattern with sequential similar deposits, suggesting an attempt to obfuscate the origin of funds. Rule privacy_protocol (score 75) confirms use of a privacy protocol that masks recipient identity, further elevating suspicion. The composite score of 205 exceeds the critical threshold, warranting a formal SAR.

</details>

---

## Finding #2: CRITICAL — Score 205

| | |
|---|---|
| **Sender** | `0xde31070e537bfe99230bdc5ab55b5a1550000e91` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **4** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594730-26594867 |

### 💬 What Happened
The sender moved zero ETH into a privacy relay four times, each time the same tiny amount (0.0000 ETH). It's like someone dropping identical empty packages into a mail slot that hides who sent them.

### 🔥 The Roast
So this guy decided to play hide‑and‑seek with a zero balance. Four identical 0.0000 ETH deposits—like a toddler dropping the same toy in a bin over and over. The privacy relay is like a secret tunnel, but the engine is like a metal detector saying ‘smurfing alert!’ The structuring score of 70? That's the engine’s way of saying, ‘You’re doing the classic smurfing dance, but with invisible money.’

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of structuring, peel chain, and privacy protocol use indicates a high‑risk layering pattern that warrants immediate review.**

Flag the transaction for manual investigation, request source of funds, and monitor the sender wallet for further activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 338 days |
| Total Transactions | 2729 |
| Current Balance | 0.408259 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 205):
- **structuring** (+70) — All 4 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 4 sequential similar deposits — layering pattern
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Suspicious activity: Sender wallet 0xde31070e537bfe99230bdc5ab55b5a1550000e91 made four consecutive deposits of 0.0000 ETH to a privacy relay address (Railgun Relay). Rule [structuring] triggered with score 70 due to identical deposits. Rule [peel_chain_linear] triggered score 60 for sequential similar deposits. Rule [privacy_protocol] triggered score 75 for use of non‑Tornado privacy protocol. Total composite score 205 indicates high risk. No SDN match identified.

</details>

---

## Finding #3: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc8aab85e8565b017d7af0c314e1c11376e6cf313` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$75** (75 USDT) |
| **Blocks** | 26594822-26594822 |

### 💬 What Happened
MEDIUM (rule score 80) Think of it as dropping a package into a slot that records the amount but keeps the sender’s identity secret. The transaction happened all at once on one block in the blockchain, so it was a one‑off move.

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their $75 USDT. MEDIUM (rule score 80) MEDIUM (rule score 80) If you’re looking for a clean audit trail, this is the opposite of a transparent receipt. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for manual review by the compliance team and request additional context on the sender’s origin and intended use. Monitor for any related activity that may connect this transfer to broader suspicious behavior.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $75 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) The sender’s wallet has no publicly available transaction history, and the transfer occurred in a single block, raising red flags under AML policy for potential anonymity services. Further investigation is warranted to ascertain the source and destination of the funds.

</details>

---

## Finding #4: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x63f249e7c1859fb6ec227fe18bc0ff4fbc8b3665` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$100** (100 USDC) |
| **Blocks** | 26594800-26594800 |

### 💬 What Happened
MEDIUM (rule score 80)

### 🔥 The Roast
MEDIUM (rule score 80) The engine gave it an 80 on the stablecoin_mixing score, which is basically a red flag that says "this looks like someone trying to layer money in a round number and hide the source." It’s like someone paying a cashier for a $100 bill and then saying, "I don’t know who paid me!"

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the transaction for internal review and request additional source information. Monitor the sender’s future activity for suspicious patterns.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $100 total (USDC) from 1 unique sender(s) — 1 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) The transaction originates from an address with no known activity history and zero ETH balance. MEDIUM (rule score 80)

</details>

---

## Finding #5: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x39a3d02bb1ace5291182705751ceb6a031d6dda1` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDC) |
| **Blocks** | 26594772-26594772 |

### 💬 What Happened
MEDIUM (rule score 80) MEDIUM (rule score 80) No real money moved, but the pattern looks suspicious to the compliance engine.

### 🔥 The Roast
MEDIUM (rule score 80) They probably thought a zero‑value transaction would make them invisible, but the engine saw the red flag anyway. It's like trying to sneak a snack into a no‑food zone with a paper bag—except the bag is a smart contract and the snack is 0.4020 USDC.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 80)**

Flag the wallet for manual review, verify the source of the 0.4020 USDC, and monitor for additional related activity to ensure no illicit behavior.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $0 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) The AML engine assigned a composite score of 80, primarily due to the stablecoin_mixing rule. MEDIUM (rule score 80) Further investigation is warranted to confirm the source and destination of the funds.

</details>

---

## Finding #6: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc123f0a80e509ce4b0a234b93570caa3b8d9a7e4` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$7** (7 USDC) |
| **Blocks** | 26594732-26594732 |

### 💬 What Happened
A wallet was caught interacting with Railgun Treasury. Our engine flagged it at score 80.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $7 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #7: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x65e335758c51e539946be640a237b07ac6f3750f` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594917-26594917 |

### 💬 What Happened
The wallet 0x65e335758c51e539946be640a237b07ac6f3750f tried to drop a packet of ETH into a privacy box (called Railgun Relay) but the packet was empty—no money actually moved. It’s like putting an empty envelope into a mailbox that hides who sent it, but you never actually mailed anything.

### 🔥 The Roast
MEDIUM (rule score 75) He’s basically telling the blockchain, "I’m anonymous, but I don’t even have anything to hide!" That’s the privacy_protocol score of 75—like the rule that flags any use of a privacy tool (even if the packet is empty). MEDIUM (rule score 75)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag the wallet for additional monitoring and request further transaction history analysis to determine any future activity. Consider adding the address to a watchlist pending human review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 294 days |
| Total Transactions | 2219 |
| Current Balance | 0.060237 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction involves a single zero‑value ETH transfer from address 0x65e335758c51e539946be640a237b07ac6f3750f to a Railgun Relay (privacy protocol) in block 26594917. MEDIUM (rule score 75) The sender wallet has a relatively high transaction count (2219) and a recent activity timestamp, but the zero‑value transfer may indicate an attempt to obscure ownership or future activity. This pattern warrants further investigation by the compliance team.

</details>

---

## Finding #8: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xccef06b2e82a184e34b118ed81f5ded120f8136c` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594908-26594908 |

### 💬 What Happened
The sender sent a zero‑value ETH transfer to a Railgun Relay address, which is part of a privacy protocol that hides the origin of the funds. Think of it like putting a toy car in a locked box and then dropping the box into a hidden slot, so no one can see where it came from. MEDIUM (rule score 75)

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their crypto, but forgot the treasure was just a zero‑value cookie. MEDIUM (rule score 75) If you want to stay in the clear, don't hide your zero‑eth like it's a secret sauce.

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol with zero value indicates potential layering activity that warrants further investigation.**

MEDIUM (rule score 75)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 800 days |
| Total Transactions | 3610 |
| Current Balance | 0.164837 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule: privacy_protocol (use of a privacy protocol that obscures the flow of funds). Evidence: transaction from address 0xccef06b2e82a184e34b118ed81f5ded120f8136c to 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9, block 26594908, value $0 ETH. Sender wallet age 800 days, 3,610 total transactions, current balance 0.164837 ETH, and zero days since last activity. MEDIUM (rule score 75)

</details>

---

## Finding #9: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xb8cc75834ecf5b37b9374d1e024203b1f4028632` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594823-26594823 |

### 💬 What Happened
A wallet was caught interacting with Railgun Relay. Our engine flagged it at score 75.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 765 days |
| Total Transactions | 39 |
| Current Balance | 0.004272 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #10: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xc8aab85e8565b017d7af0c314e1c11376e6cf313` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594822-26594822 |

### 💬 What Happened
A brand-new wallet just put a tiny amount of ETH (about 0.019 ETH) into a Railgun relay, which is a privacy tool that hides the source of the funds. Think of it like dropping a package into a slot that scrambles who sent it, but in this case the transaction actually moved zero value—just a technical placeholder.

### 🔥 The Roast
So this new wallet decided to play hide-and-seek with a Railgun relay, scoring a 75 on the privacy_protocol rule (meaning it’s using a privacy protocol to cloak its moves). It's like trying to buy a ticket to a concert but ending up with a freebie of a ticket that nobody can trace. The fact that the sender is brand-new and the transaction value is $0 is the perfect recipe for a suspicious 'empty promise' that will make auditors squint. If you’re looking for drama, this is the crypto equivalent of a magician pulling a rabbit out of an empty hat.

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol by a brand‑new wallet with no prior activity triggers a medium risk flag.**

Flag the transaction for manual review, verify the source of the wallet’s ETH balance, and monitor the wallet for any subsequent activity that could indicate layering or structuring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.019343 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0xc8aab85e8565b017d7af0c314e1c11376e6cf313) is 0 days old with only two total transactions, the second of which is a $0 ETH transfer to the Railgun Relay (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9) in block 26594822. This activity satisfies rule privacy_protocol, which flags the use of privacy-enhancing technologies such as Railgun. MEDIUM (rule score 75)

</details>

---

## Finding #11: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x63f249e7c1859fb6ec227fe18bc0ff4fbc8b3665` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594800-26594800 |

### 💬 What Happened
A brand‑new wallet that’s only four days old sent a zero‑value transaction to a Railgun Relay, a privacy tool that scrambles transaction details so it’s hard to tell who sent what. Think of it like dropping a note into a mailbox that rewrites the sender’s name before it reaches the recipient—no money actually moved, just the idea of moving money. The sender’s balance is still a tiny amount of ETH, but nothing was transferred to the relay.

### 🔥 The Roast
Looks like someone wanted to play hide‑and‑seek with their Ethereum, but the only thing hidden was the fact that they sent zero coins. Scored a solid 75 on the privacy protocol (meaning they used Railgun, a fancy cloak that hides transaction details) just to show off their tech skills. It’s like buying a concert ticket and never showing up—lots of empty drama and a big ego boost. If you think this is suspicious, just remember: the only thing moving is their sense of importance.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

MEDIUM (rule score 75)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 4 days |
| Total Transactions | 5 |
| Current Balance | 0.002409 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction originates from wallet 0x63f249e7c1859fb6ec227fe18bc0ff4fbc8b3665, which is only four days old, has executed five total transactions, and holds a current balance of 0.002409 ETH. The transfer was a zero‑value movement to the Railgun Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9, indicating the use of a privacy‑enhancing technology. Under Rule [privacy_protocol], which flags the use of mixers and privacy tools, this activity scored 75, signalling a potential attempt to obscure transaction origin or destination. The absence of token transfers and the zero value raise uncertainty, warranting a manual review.

</details>

---

## Finding #12: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x39a3d02bb1ace5291182705751ceb6a031d6dda1` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594772-26594772 |

### 💬 What Happened
The user moved a tiny, basically zero-value amount of ETH into a privacy service called Railgun. Think of it as slipping a note into a black box that will later hand it off to someone else, making it hard to trace. The wallet is only 13 days old and hasn't spent much, so the move looks routine.

### 🔥 The Roast
This guy scored a 75 on the privacy protocol radar—like a magician who only knows one trick: disappearing his money. He sent a packet that was practically empty (0.0000 ETH) into a Railgun Relay, a privacy tool that scrambles the trail (think a secret tunnel for coins). With a wallet that’s barely older than a fresh batch of croissants, he’s basically practicing the art of the 'invisible transaction'. If this were a comedy show, it would be the joke that nobody can see the punchline.

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol and the wallet’s recent activity suggest a moderate risk of obscured transfer, but no evidence of illicit funds.**

Flag this transaction for manual review. MEDIUM (rule score 75)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 13 days |
| Total Transactions | 4 |
| Current Balance | 0.005923 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Transaction 26594772 involved sending 0.0000 ETH to address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9, a known Railgun Relay (privacy protocol). The sender wallet (0x39a3d02bb1ace5291182705751ceb6a031d6dda1) is 13 days old, has 4 total transactions, and holds 0.005923 ETH. MEDIUM (rule score 75) MEDIUM (rule score 75)

</details>

---

## Finding #13: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xc123f0a80e509ce4b0a234b93570caa3b8d9a7e4` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594732-26594732 |

### 💬 What Happened
A user sent a tiny, almost invisible amount of ETH to a privacy service called Railgun, which is like slipping a note into a sealed envelope that hides who wrote it. The transaction happened today and the sender still has a small balance in the same wallet. There were no coins or tokens moved—just a trickle of ETH that vanishes into a privacy protocol.

### 🔥 The Roast
So this guy decided to play hide‑and‑seek with his ETH, sending it to Railgun, the crypto version of a secret Santa who never opens presents. MEDIUM (rule score 75) If he wanted to be a real villain, he’d need to throw in some real cash, not zero‑value ETH. But hey, even zero‑value can be suspicious if you’re a privacy enthusiast!

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction involves a privacy protocol with a moderate risk score and recent activity, warranting review.**

Flag the transaction for manual compliance review and investigate the source and intended destination of the ETH, cross‑referencing any KYC or AML databases.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 111 days |
| Total Transactions | 10 |
| Current Balance | 0.068196 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction is flagged under rule [privacy_protocol] for depositing into a privacy service (Railgun Relay). Evidence includes a single ETH transfer of zero value from wallet 0xc123f0a80e509ce4b0a234b93570caa3b8d9a7e4 to the Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9 in block 26594732. The sender’s wallet is 111 days old, with 10 total transactions and a current balance of 0.068196 ETH, and has been active within the last day, indicating recent activity. The composite score of 75 reflects a moderate privacy risk according to the AML engine’s thresholds.

</details>

---

## Finding #14: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x1ed98663fd1000002e283a0402bd531c54ce6abc` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26594731-26594731 |

### 💬 What Happened
The sender sent nothing to a privacy-focused service called Railgun Relay. It’s like dropping a blank envelope into a mailbox that hides who sent it, but nobody put any money inside.

### 🔥 The Roast
So, we have a wallet that’s been around for a year, has made almost three thousand trips, and decided to drop a zero‑value packet into a mystery box (Railgun Relay). The AML engine gave it a 75 on the privacy_protocol score—think of it as a fancy “I’m not a real person” badge. The only thing missing is the money, but hey, even a free pizza can raise eyebrows if you’re a pizza‑theft specialist. In crypto speak, it’s a “privacy protocol” (meaning it scrambles who owns the coins). MEDIUM (rule score 75)

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol with no transaction value flags potential obfuscation but does not prove illicit activity.**

Flag the wallet for manual review, investigate the source of the 0.555523 ETH balance, and monitor for any future transfers from or to this address. Consider cross‑checking with other AML databases for additional context.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 351 days |
| Total Transactions | 2943 |
| Current Balance | 0.555523 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Rule: privacy_protocol – The transaction involves a known privacy protocol (Railgun Relay) with a composite score of 75, indicating elevated risk of obfuscation. Evidence: zero token transfers, no stablecoin value, sender wallet age 351 days, 2943 total tx count, and current balance of 0.555523 ETH. MEDIUM (rule score 75) MEDIUM (rule score 75)

</details>

---

## Scan Summary

**14 suspicious findings** detected across 10 unique wallets. Highest risk score: **205**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 0 |
| Wallets flagged | 10 |
| Suspicious value | 0.0000 ETH ($0) + $183 in stablecoins |
| Blocks scanned | 26594729 — 26594928 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 2 of 14 attempted analyses this run.
