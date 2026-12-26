# 🔥 AML Roaster Report
**2026-12-26 12:38 UTC** · Ethereum Mainnet · ETH $1,572.23
**Blocks:** 26714367 — 26714566 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26714367 to 26714566 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 430

| | |
|---|---|
| **Sender** | `0xce2d860a773951890657fbd71c28004686da31b2` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **6** txs totaling **60.0000 ETH** ($94,334) |
| **Blocks** | 26714368-26714438 |

### 💬 What Happened
A brand‑new wallet just dropped six 10‑ETH packages into the Tornado Cash mixer. The sender sent 60 ETH in total, and the wallet was empty afterward, like a one‑night party where all the drinks were taken. It’s basically a fresh burner wallet dumping money into a privacy tool to hide where it came from.

### 🔥 The Roast
This wallet is fresher than a bag of popcorn at a movie theater. It sent exactly six identical 10‑ETH bills to Tornado Cash, a crypto version of a magician’s hat that takes your money, shuffles it, and hands it back to strangers. The engine gave it a 430 score, which is like giving a toddler a gold medal for a 100‑meter dash. The mixer's 'mixer_touch' hit (meaning a direct deposit to a known mixer) and 'novel_wallet_dump' (meaning a brand‑new wallet moving a huge amount) are the perfect ingredients for a suspicious stew. It's like watching someone set up a pyramid scheme but with digital coins.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 430)**

Flag the transaction for detailed human investigation; consider marking the wallet as suspicious and monitor for downstream activity, especially any attempts to convert the mixed funds back to fiat or other exchanges.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 22 |
| Current Balance | 0.000003 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (7 rules, composite score: 430):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **novel_wallet_dump** (+100) — Wallet is 0 days old, moving 60.0000 ETH — classic burner pattern
- **high_value** (+30) — High-value transfer: 60.0000 ETH ($94,334)
- **structuring** (+70) — All 6 deposits identical (10.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 6 sequential similar deposits — layering pattern
- **exit_rush** (+40) — Wallet balance near zero (0.000003 ETH) after moving 60.0000 ETH — funds fully drained (exit rush)
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The account is a 0‑day wallet that executed six identical 10 ETH deposits into Tornado Cash (10 ETH Pool), totaling 60 ETH ($94,334 USD). Rule [mixer_touch] is triggered by the direct deposit to a known mixer. Rule [novel_wallet_dump] flags the fresh wallet moving a high‑value sum. Rules [structuring] and [peel_chain_linear] note the textbook smurfing and layering patterns. Rule [exit_rush] is evident as the wallet balance drops to near zero immediately after the transfers, and rule [exchange_avoidance] highlights the use of a privacy tool instead of a regulated exchange.

</details>

---

## Finding #2: CRITICAL — Score 240

| | |
|---|---|
| **Sender** | `0x6e5623ac99fc3457247620bc8f30f875897dc607` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **10.0000 ETH** ($15,722) |
| **Blocks** | 26714453-26714453 |

### 💬 What Happened
A brand‑new wallet (like a freshly opened bank account that hasn't yet made a single transaction) just sent 10 ETH, about $15,700, straight into a Tornado Cash mixer. Think of it as someone dropping a package into a hidden slot that hides who actually paid for it, all in a single block. The sender’s account is only a few hours old and had just a handful of moves, so it looks like a burner wallet trying to clean its tracks.

### 🔥 The Roast
So we’ve got a 0‑day wallet, a 10‑ETH cash‑in, and a mixer that’s been on the blocklist for a few years but got delisted. Classic burner‑wallet‑dump combo: fresh as a mint, big enough to make a clerk raise an eyebrow, and straight to a privacy tool like a crypto cloak. The engine gave it a 240 score, basically saying, "Hey, this is the crypto equivalent of a neon sign that screams, 'I just bought a million dollars in cash and I want to hide it!'"

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 240)**

Flag the sender wallet for manual review, request additional transaction context from the originating source, and consider submitting a SAR to relevant regulatory authorities.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 9.838937 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (4 rules, composite score: 240):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **novel_wallet_dump** (+80) — Wallet is 0 days old, moving 10.0000 ETH — classic burner pattern
- **high_value** (+30) — High-value transfer: 10.0000 ETH ($15,722)
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction triggers multiple AML red flags: [mixer_touch] (score: 100) for direct deposit to Tornado Cash’s 10 ETH pool, indicating use of a known mixer; [novel_wallet_dump] (score: 80) because the sender wallet is brand new (0 days old) and moved a significant amount, consistent with burner wallet activity; [high_value] (score: 30) for a single transfer exceeding $10,000; and [exchange_avoidance] (score: 30) as the funds bypassed regulated exchanges. Combined, the composite score of 240 exceeds the high‑risk threshold, warranting a suspicious activity report.

</details>

---

## Finding #3: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x2dcfe647d171c3e3496ded2543646e45c6388122` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714562-26714562 |

### 💬 What Happened
A brand‑new wallet, with no prior history, just dropped a tiny, invisible packet of nothing into a big mixing machine called Tornado Cash. Think of it like someone taking a plain envelope and sliding it into a slot that hides who wrote the letter, but this time the envelope is empty and the slot is a smart contract that scrambles the money. The wallet has a balance of about 10 ETH, but it sent zero value and only one transaction that hit the mixer, so nothing moved out of the wallet—just a prank with a high‑risk machine.

### 🔥 The Roast
So this fresh‑from‑the‑cryptocurrency‑factory wallet decided to play hide‑and‑seek with a 10‑ETH pool at Tornado Cash. It’s basically a zero‑value, no‑cost “I’m just here for the fun” call that looks like a withdrawal relay, but really it's just a fancy way to say, “I’m not telling anyone where I’m from.” The engine gave it a 200 score—like a red flag on a security guard's radar, meaning it’s probably trying to dodge the KYC police. Mixing money with a zero‑value contract is the crypto equivalent of putting a blank check into a bank and hoping nobody notices. The real kicker? The wallet is brand new, has only one transaction, and the whole thing is as transparent as a glass box—except the glass is filled with empty air.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction exhibits high‑risk patterns (mixer usage, zero‑value contract call, and exchange avoidance) that require immediate review.**

Initiate a full compliance investigation of the sender wallet, monitor all future activity, and request additional source‑of‑funds documentation. Consider placing the wallet on a watchlist and coordinating with relevant enforcement agencies if suspicious activity continues.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 10.000149 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x2dcfe647d171c3e3496ded2543646e45c6388122) executed a single transaction to the Tornado Cash 10 ETH Pool (0x910cbd523d972eb0a6f4cae4618ad62622b39dbf) with zero value and no token transfers, triggering the following AML engine rules: [mixer_touch] (score 100) for direct deposit to a known mixer, [mixer_contract_call] (score 70) for a zero‑value contract call likely used for obfuscation or governance, and [exchange_avoidance] (score 30) indicating routing of funds to avoid regulated exchanges. The wallet’s profile shows it was created on the same day as the transaction and has a balance of 10.000149 ETH, with no prior activity. CRITICAL (rule score 200)

</details>

---

## Finding #4: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x09a8b98401a57b2fe1059d119343cf52ca9d3dbd` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714540-26714540 |

### 💬 What Happened
A brand-new wallet (just created today) sent a tiny, zero‑value ETH transaction into the Tornado Cash 10 ETH pool, basically dropping a paper trail into a black hole. Because the transaction has no value and goes straight into a mixer, we can't trace where the funds are going or where they came from.

### 🔥 The Roast
Looks like someone's wallet is so new it still has a birth certificate. They decided to play hide‑and‑seek by sending a $0 ETH into a mixer – like dropping a note into a slot that hides who wrote it. With a mixer touch score of 100, this is the equivalent of a spy dropping a dead drop in a public restroom. And the zero‑value contract call? That’s probably a prank or a bot trying to trigger a governance vote – because who wants to pay gas for nothing? The exchange avoidance score of 30 shows they’re trying to dodge KYC like it’s a bad Tinder date.

### 🎯 Verdict & Next Steps
**CRITICAL — the wallet’s immediate use of a known mixer with zero-value activity and an exchange avoidance pattern raises high suspicion of intent to obscure funds.**

Flag this wallet for manual review, monitor for additional activity, and consider reporting the pattern to relevant authorities if further suspicious transactions occur.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000038 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0x09a8b98401a57b2fe1059d119343cf52ca9d3dbd) has an age of 0 days and has only performed 4 transactions, with a current balance of 0.000038 ETH. The transaction was a direct deposit to Tornado Cash (10 ETH Pool) with a value of $0, scoring 100 on mixer_touch and 70 on mixer_contract_call. The pattern indicates potential use of a known mixer to obscure transaction origin and destination, and exchange avoidance (score 30) suggests an attempt to bypass KYC controls. This activity triggers a flag under rules: [mixer_touch], [mixer_contract_call], [exchange_avoidance].

</details>

---

## Finding #5: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x952f1d052c8c90ccce1f0b07291c90d264c67831` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714517-26714517 |

### 💬 What Happened
The new wallet sent a zero‑value transaction to the Tornado Cash 10 ETH pool. Think of it as dropping a paper slip that says "0 dollars" into a box that hides who dropped it, so no one can trace the sender.

### 🔥 The Roast
Score 200, huh? That’s like getting a gold star for trying to hide a grocery bill. First, the [mixer_touch] (meaning the address dropped its “money” into a known mixer) got 100 points. Then the [mixer_contract_call] (a fancy way of saying it called the mixer’s contract with no money, probably just a sneaky ping) added 70. Finally, [exchange_avoidance] (meaning it chose a shady mixer instead of a legitimate exchange) tossed in 30 more. Basically, it’s the crypto equivalent of a kid using a cloak of invisibility to avoid paying for a toy.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of mixer usage and exchange avoidance flags a high‑risk, suspicious activity requiring immediate review.**

Flag the wallet for manual compliance review, investigate the source and subsequent destinations of any future transfers, and monitor for repeated mixer interactions.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000039 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule [mixer_touch] due to a direct deposit to the Tornado Cash 10 ETH pool, evidenced by the zero‑value transfer in block 26714517. Rule [mixer_contract_call] is also triggered by the zero‑value contract call to the same pool, indicating potential obfuscation or governance activity. Rule [exchange_avoidance] is triggered because the sender routed funds to a mixer rather than a regulated exchange, as indicated by the wallet’s age of 0 days and the absence of any exchange addresses in the transaction history.

</details>

---

## Finding #6: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xf32bdede062b87d876b608e1b0a0de54051cb17a` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714496-26714496 |

### 💬 What Happened
A brand-new wallet just sent a zero‑ether transaction into a Tornado Cash mixer. Think of it like dropping a note into a mailbox that instantly scrambles who wrote it. The sender is basically playing hide‑and‑seek with their transaction history.

### 🔥 The Roast
Scored 100 on mixer_touch (meaning the address directly deposited into a known mixer) and 70 on mixer_contract_call (zero‑value contract call, usually a withdrawal relay or a way to throw off the trail). The 30 on exchange_avoidance shows the wallet is steering clear of regulated exchanges to dodge KYC. In short, it’s like a kid hiding their candy in a giant blender – the only thing left is the mess.

### 🎯 Verdict & Next Steps
**CRITICAL — The composite score of 200, driven by mixer and exchange‑avoidance patterns, indicates a high‑risk activity that requires immediate review.**

Flag the wallet for manual review, track subsequent movements, and consider notifying relevant authorities if further suspicious activity is observed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000032 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction triggers Rule: mixer_touch (score 100), indicating a direct deposit into the Tornado Cash 10 ETH pool, a recognized mixer. Rule mixer_contract_call (score 70) shows a zero‑value contract call, typical of withdrawal relays or obfuscation. Rule exchange_avoidance (score 30) highlights routing funds away from regulated exchanges to avoid KYC checks. Composite score 200 exceeds the critical threshold, warranting further investigation.

</details>

---

## Finding #7: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x6473b61e3de42bc34edbcb5f0dd3fe985a0468c4` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714474-26714474 |

### 💬 What Happened
A brand‑new wallet just tried to play hide‑and‑seek by sending a pocketful of zero‑value ETH straight into a Tornado Cash mixer. Think of it like dropping a note into a mailbox that immediately shuffles it so no one can tell who wrote it. The transaction itself was empty, but the act of hitting the mixer is a red flag for someone who wants to hide where the money came from.

### 🔥 The Roast
This new wallet is basically a crypto version of a kid with a magic wand—just flicking zero ETH into a mixer and hoping the universe will forget the transaction exists. The engine gave it a 100 on the [mixer_touch] rule (meaning it literally hit the mixer’s doorbell), a 70 on [mixer_contract_call] (so it tried to use the mixer’s secret handshake), and a 30 on [exchange_avoidance] (because obviously it didn’t want the boring KYC of a legit exchange). In short, it’s a one‑off who’s trying to make a zero‑eth trip look like a secret handshake. If this were a pizza place, they’d be the guy who orders a pizza, never pays, and then uses a secret tunnel to leave the building. Not exactly the smoothest move in the crypto world.

### 🎯 Verdict & Next Steps
**CRITICAL - The combination of a brand‑new wallet, zero‑value transaction into a known mixer, and engine scores indicates a high likelihood of intent to obfuscate funds, warranting urgent review.**

Flag the transaction for manual investigation, trace the source of the wallet’s initial balance and any subsequent movements, and consider adding the sender to a watchlist pending further evidence.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000042 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 200) Rule [mixer_touch] was triggered by a direct deposit to Tornado Cash’s 10 ETH pool, a known mixer (score 100). Rule [mixer_contract_call] was also triggered by a zero‑value contract call to the same mixer, suggesting a possible withdrawal relay or obfuscation technique (score 70). Rule [exchange_avoidance] was triggered because the funds were routed to a mixer rather than an exchange with KYC controls (score 30). The sender wallet is brand new (0 days), has made only four transactions, and holds a negligible balance, further increasing the risk profile.

</details>

---

## Finding #8: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xa42b476f31273db13e70906b4f8c293ff825bc51` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714450-26714450 |

### 💬 What Happened
A wallet was caught interacting with Tornado Cash (10 ETH Pool). Our engine flagged it at score 200.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 200)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000037 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #9: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xf2c0ee155a8385664bf2fcf80d7a40b25b39d242` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714430-26714430 |

### 💬 What Happened
A brand-new wallet just dropped a zero-ETH packet into a mixer (Tornado Cash), which is like putting a package into a slot that hides who sent it. The transaction used the mixer's smart contract but didn't actually move any money, so it looks more like a test run or a trick than a real transfer. The wallet has only a few days history and a tiny balance, so it’s probably a fresh account trying to stay anonymous.

### 🔥 The Roast
The AML engine gave it a 200 composite score, which is basically the crypto equivalent of a red flag at the border. It scored 100 on mixer_touch (meaning the address sent funds straight to a known mixer), 70 on mixer_contract_call (zero-value call to the mixer's contract, probably a prank or a stealthy withdrawal), and 30 on exchange_avoidance (meaning it bypassed any regulated exchange). In plain English, this is like a new kid showing up at the school with a bag of tricks to hide where they got the money from. CRITICAL (rule score 200)

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction demonstrates high-risk mixer activity and potential KYC evasion, warranting immediate investigation.**

Flag the wallet address for further investigation, trace downstream flows, and consider adding it to a watchlist pending additional evidence.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000052 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction is flagged under Rule [mixer_touch] due to direct deposit to the Tornado Cash (10 ETH Pool) known mixer, with a score of 100. Rule [mixer_contract_call] is triggered by the zero-value contract call to the same pool, scoring 70, indicating possible withdrawal relay or obfuscation technique. Rule [exchange_avoidance] is also engaged (score 30) as the funds bypassed a regulated exchange, suggesting an attempt to avoid KYC/AML controls. Combined, the composite score of 200 warrants further human review to determine potential illicit activity.

</details>

---

## Finding #10: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x3daa48448a6996c4fd190ee67ea111f6d52a8637` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714413-26714413 |

### 💬 What Happened
A brand‑new wallet that was created today sent a tiny, zero‑value message to the Tornado Cash mixer, basically slipping a whisper into a secret box that deletes the sender’s name before you can read it. It’s like dropping a note in a mailbox that automatically erases the sender’s name before the letter arrives.

### 🔥 The Roast
This new wallet is so fresh it’s literally 0 days old—like a newborn baby who just discovered the internet. It made a zero‑value call to Tornado Cash, the notorious mixer (meaning it tried to hide the origin of funds). The engine gave it a 100 on the [mixer_touch] rule, 70 on [mixer_contract_call] (because it’s probably a trick to pretend it’s doing something else), and 30 on [exchange_avoidance] (since it skipped a regulated exchange). In plain terms, this wallet tried to use the mixer as a cloak‑room, and no stablecoins? That’s like sending a letter in an envelope that has no money inside—just a prank.

### 🎯 Verdict & Next Steps
**CRITICAL — The transaction demonstrates a high‑risk pattern of mixer usage combined with zero‑value contract calls, indicating potential attempt to obscure the source of funds.**

Flag the wallet for enhanced due diligence, including monitoring of future activity and possible investigation into connected addresses. Consider reporting to the relevant AML oversight body if further suspicious patterns emerge.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000057 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction shows a 0‑day old wallet with only four prior transactions that performed a direct deposit to the Tornado Cash 10 ETH pool (Rule: mixer_touch) and a zero‑value contract call to the same mixer (Rule: mixer_contract_call). The pattern also includes routing funds to a mixer instead of a regulated exchange, triggering Rule: exchange_avoidance. These indicators collectively suggest potential attempt to obscure the origin of funds and warrant further scrutiny.

</details>

---

## Finding #11: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x2b67a7a11ceab73dcc4f67b18f90573e78aac9e4` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714395-26714395 |

### 💬 What Happened
A wallet was caught interacting with Tornado Cash (10 ETH Pool). Our engine flagged it at score 200.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 200)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000061 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #12: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x0844214f91aefe5e15d4fe138a2e40d2cf3ebbd5` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26714373-26714373 |

### 💬 What Happened
The sender's brand-new wallet sent a tiny, zero‑value amount of ETH straight into a popular privacy mixer called Tornado Cash. Think of it like dropping a note in a secret mailbox that then hands it off to someone else without anyone knowing who wrote it.

### 🔥 The Roast
Well, look at this: a wallet that’s just been born (0 days old) decided to play hide‑and‑seek with a $0 transaction. The mixer touch score of 100 is like a red flag waving at the gatekeeper, and the mixer contract call score of 70 is the wallet’s attempt to say, ‘I’m not paying, I’m just calling the mixer like it’s a friend.’ Finally, the exchange avoidance score of 30 is the wallet’s way of saying, ‘Why bother with the exchange’s ID check when you can just vanish into a 10 ETH pool?’

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of mixer engagement, zero‑value contract interaction, and exchange avoidance in a brand‑new wallet constitutes a high‑risk pattern for potential illicit activity.**

CRITICAL (rule score 200)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 4 |
| Current Balance | 0.000057 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The wallet 0x0844214f91aefe5e15d4fe138a2e40d2cf3ebbd5 performed a single zero‑value ETH transfer to the address 0x910cbd523d972eb0a6f4cae4618ad62622b39dbf, which corresponds to the Tornado Cash (10 ETH Pool) mixer contract. The transaction was executed in block 26714373 with no token transfers and a nominal value of $0. According to AML rule [mixer_touch] and [mixer_contract_call], this activity exhibits high likelihood of privacy‑enhancing service usage. Additionally, rule [exchange_avoidance] indicates an attempt to bypass traditional exchange KYC/AML controls. The wallet’s age of 0 days and minimal balance further increase the suspicion profile.

</details>

---

## Scan Summary

**12 suspicious findings** detected across 12 unique wallets. Highest risk score: **430**.

| | |
|---|---|
| 🔴 CRITICAL | 12 |
| 🟠 HIGH | 0 |
| Wallets flagged | 12 |
| Suspicious value | 70.0000 ETH ($110,056) |
| Blocks scanned | 26714367 — 26714566 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 2 of 12 attempted analyses this run.
