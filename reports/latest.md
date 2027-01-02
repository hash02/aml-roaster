# 🔥 AML Roaster Report
**2027-01-02 13:15 UTC** · Ethereum Mainnet · ETH $1,525.85
**Blocks:** 26764575 — 26764774 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26764575 to 26764774 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 260

| | |
|---|---|
| **Sender** | `0xc5afa5e65833a9a042f6c17e28f5d44a10cab1d9` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **8** txs totaling **0.8000 ETH** ($1,221) |
| **Blocks** | 26764608-26764645 |

### 💬 What Happened
A brand‑new wallet just sent eight identical little packets of ETH, each 0.1 ETH, to a special address that scrambles the money so nobody can trace where it came from. It's like a new kid dropping the same size pizza slices into a mystery box every time you go to the cafeteria—no one knows who’s feeding it.

### 🔥 The Roast
This wallet's got more habits than a cat on a laser pointer—eight 0.1 ETH payments to the same mixer, like a vending machine that only accepts 10‑cent coins. The mixer’s name? Tornado Cash, the party planner that throws your money into a pot so you can never find the bartender again. CRITICAL (rule score 260)

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 260 indicates high-likelihood of layering and structuring to obfuscate funds.**

Flag this transaction for manual review and request source-of-funds and beneficiary details. Consider placing the wallet on a watchlist pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 13 |
| Current Balance | 0.004464 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (4 rules, composite score: 260):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **structuring** (+70) — All 8 deposits identical (0.1000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 8 sequential similar deposits — layering pattern
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits a [mixer_touch] pattern, evidenced by the direct deposit to the Tornado Cash Router, a known mixer. The eight identical 0.1 ETH transfers constitute a [structuring] behavior, indicative of smurfing. The sequential, uniform deposits form a [peel_chain_linear] layering pattern, designed to obfuscate the money trail. Additionally, the funds bypassed any regulated exchange, triggering [exchange_avoidance] concerns. The wallet is new (0 days old) with 13 total transactions, further raising suspicion.

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xc0f12799b8d3fa8810dfe1616095170c72117f8f` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26764740-26764740 |

### 💬 What Happened
Someone from a wallet that's been around for almost five years (that's 1966 days) just sent a zero‑value message to a well‑known mixer called Tornado Cash Router. Imagine dropping a package into a slot that hides who sent it – the transaction itself carried no money, but it still tells regulators a story. The sender was active just now, so this is a fresh attempt to use a mixer to blur the trail of funds.

### 🔥 The Roast
Score 200 on the AML radar—like getting a gold star for trying to sneak past the guard. The wallet hit 100 on mixer_touch (meaning it touched a known mixer), 70 on mixer_contract_call (so it probably tried to trick the system with a zero‑value call), and 30 on exchange_avoidance (because it sidestepped a legit exchange). It's like showing up to a party with a zero‑dollar bill and a suspicious receipt; regulators already see the trick. Even a zero‑value message can be a red flag if it lands in the wrong hands. If you think this is harmless, just remember: a zero‑value transaction to a mixer is like a silent alarm that goes off anyway.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction demonstrates a high‑risk mixer usage pattern warranting immediate review.**

Flag the wallet for manual compliance review and investigate potential linkages to other mixer or suspicious activity. Monitor subsequent transactions for further red flags.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1966 days |
| Total Transactions | 4675 |
| Current Balance | 10.601455 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction involves a direct deposit to Tornado Cash Router (Rule: mixer_touch) with a zero‑value contract call (Rule: mixer_contract_call). The sender wallet has a long activity history (1966 days) and a current balance of 10.601455 ETH, yet performed a zero‑value transaction to a known mixer, indicating a potential attempt to obfuscate the source of funds. The pattern also aligns with exchange avoidance (Rule: exchange_avoidance) as the funds bypassed any legitimate exchange platform. These behaviors collectively trigger a high‑risk alert per the AML engine.

</details>

---

## Finding #3: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xd7a1cdea95b40a99f05120f71c1a094e1dc56895` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26764694-26764694 |

### 💬 What Happened
A brand‑new wallet sent a zero‑value amount of ETH straight to the Tornado Cash router. Think of it like dropping a note into a slot that instantly scrambles who wrote it and where it ends up, so no one can trace the sender. The transaction happened in a single block and had no actual value transferred.

### 🔥 The Roast
Looks like someone tried to use the "invisible ink" feature of crypto – they sent nothing and still managed to hit a mixer. The engine gave a 100 for mixer_touch (meaning the transaction hit the mixer contract directly), a 70 for mixer_contract_call (they called the router with zero value, maybe trying to vote or just obfuscate), and a 30 for exchange_avoidance (they steered the funds away from a regulated exchange). The total score of 200 is higher than my grandma’s bingo card, so this is definitely not a random typo.

### 🎯 Verdict & Next Steps
**CRITICAL – the transaction demonstrates high risk of anonymity service usage and potential KYC/AML avoidance.**

CRITICAL (rule score 200)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1 days |
| Total Transactions | 11 |
| Current Balance | 23.604467 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction matches the following AML rules: [mixer_touch] – direct deposit to Tornado Cash Router, [mixer_contract_call] – zero‑value contract call to the same router, and [exchange_avoidance] – routing funds through an anonymity service instead of a regulated exchange. Evidence includes a single block (26764694) with no token transfers, zero ETH value, and a wallet age of only one day with 11 prior transactions. The sender’s current balance of 23.604467 ETH and recent activity suggest potential layering or obfuscation. Further investigation is warranted.

</details>

---

## Finding #4: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x5555555731006f71f121144534ca7c8799f66aa3` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26764651-26764651 |

### 💬 What Happened
The sender’s wallet sent a tiny, invisible packet of ETH to a mixer contract, like dropping a letter into a mailbox that hides the sender’s name. No money actually changed hands—it's a zero-value transaction—but the action itself is enough to raise flags because it uses a known privacy tool.

### 🔥 The Roast
So this guy decided to play hide-and-seek with his ETH, sending a zero-value packet straight to the Tornado Cash Router. It’s like trying to hide a $0 bill in a safe that no one can see—mixer_touch (score: 100) says, “Hey, you’re touching a mixer!” And mixer_contract_call (score: 70) is like a silent alarm saying, “You called the mixer, but didn’t bring the cash.” Plus exchange_avoidance (score: 30) is the fancy way of saying, “Nice try, you’re avoiding the KYC gate.” All in all, it’s a perfect recipe for a “what’s the point?” scenario.

### 🎯 Verdict & Next Steps
**CRITICAL: The transaction triggers high-risk mixer and exchange avoidance patterns, necessitating immediate review.**

Flag the transaction for manual AML review and monitor the sender address for further suspicious activity. CRITICAL (rule score 200)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1367 days |
| Total Transactions | 9510 |
| Current Balance | 9.814577 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Account 0x5555555731006f71f121144534ca7c8799f66aa3 executed a single transaction at block 26764651 to the Tornado Cash Router address, involving a zero-value ETH call. This activity satisfies AML engine rule [mixer_touch] (direct deposit to a known mixer) and rule [mixer_contract_call] (zero-value contract call to a mixer, indicating possible withdrawal relay or obfuscation). Additionally, rule [exchange_avoidance] is triggered by routing funds to a privacy service rather than a regulated exchange, raising concerns about KYC bypass. CRITICAL (rule score 200)

</details>

---

## Finding #5: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x4af043aca08bbe1fa2ac78eb205ea353327aa5ce` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26764622-26764622 |

### 💬 What Happened
An Ethereum wallet sent a zero‑value transaction to the address of a known crypto mixer called Tornado Cash. The transaction was a contract call, not a transfer of money, but it still indicates an attempt to use the mixer to hide the source of funds. Think of it like dropping a blank envelope into a mailbox that only the recipient can open, leaving the sender anonymous.

### 🔥 The Roast
CRITICAL (rule score 200) It’s the kind of transaction that makes compliance teams pull out their magnifying glasses. The fact that it’s a zero‑value call is just the mixer’s way of saying ‘I’m not spending anything, just messing with the system.’ If this were a real person, they’d be the kind who goes to the bank, pays $0, and then asks for a loan.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 200)**

Flag the wallet for further monitoring and investigate any subsequent activity. Consider sending the wallet to the AML team for manual review and potential listing.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 792 days |
| Total Transactions | 8643 |
| Current Balance | 1.406594 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Rule [mixer_touch] was triggered because the sender’s address directly interacted with the Tornado Cash Router, a known mixer. Rule [mixer_contract_call] was activated by a zero‑value call to the mixer’s contract, suggesting an attempt to obfuscate funds or participate in governance. Rule [exchange_avoidance] indicates the wallet routed funds to a mixer instead of a regulated exchange, avoiding KYC/AML controls. The wallet is 792 days old, has performed 8,643 transactions, currently holds 1.406594 ETH, and was active in the same block (26764622), all of which provide context for ongoing monitoring.

</details>

---

## Scan Summary

**5 suspicious findings** detected across 5 unique wallets. Highest risk score: **260**.

| | |
|---|---|
| 🔴 CRITICAL | 5 |
| 🟠 HIGH | 0 |
| Wallets flagged | 5 |
| Suspicious value | 0.8000 ETH ($1,221) |
| Blocks scanned | 26764575 — 26764774 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
