# 🔥 AML Roaster Report
**2026-12-02 01:34 UTC** · Ethereum Mainnet · ETH $1,661.39
**Blocks:** 26538975 — 26539174 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26538975 to 26539174 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xb1cfd7d828a16a1173d54d888ba27bf9491ddf06` |
| **Target** | Railgun Treasury (`0xe8a8b458bcd1ececc6...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDT) |
| **Blocks** | 26539024-26539024 |

### 💬 What Happened
MEDIUM (rule score 80) It’s like dropping a single penny into a piggy bank that hides who put it in. The transaction shows no USDT balance change, but the engine flagged a stablecoin mixing pattern.

### 🔥 The Roast
MEDIUM (rule score 80) MEDIUM (rule score 80) That’s like a detective saying, ‘I’ve seen that trick before.’ And the block number 26539024 is the timestamp for this little prank. MEDIUM (rule score 80)

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction triggers a stablecoin mixing rule with a high score but involves no large value, indicating moderate risk.**

Initiate a manual review of the sender wallet and trace the source of the stablecoin. Verify whether the address has a history of mixing activity and check for any related suspicious transactions.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Railgun Treasury: $0 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
MEDIUM (rule score 80) MEDIUM (rule score 80) The transaction occurred in block 26539024, with no other token transfers recorded. This pattern warrants further investigation to confirm the legitimacy of the source and destination addresses.

</details>

---

## Finding #2: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xa77a26016c6b7e8d84d3b48e712a19a3f91c5482` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26539093-26539093 |

### 💬 What Happened
The sender, a brand-new wallet that just created itself, sent a tiny amount of ETH (about 0.0013) into a Railgun Relay, which is a privacy tool that shuffles coins to hide where they came from. Think of it like dropping a handful of coins into a black‑box that mixes them with other coins so nobody can trace the trail. No other transfers or value were recorded in this block.

### 🔥 The Roast
This wallet is younger than a newborn, and it tried to get its ETH to disappear into a Railgun Relay—a privacy protocol that basically says ‘I don’t know where this came from, so I can’t tell you.’ The AML engine gave it a 75 on the privacy_protocol rule, meaning it thinks the user is trying to hide the source of their coins. It’s like a kid using a magic trick to hide money; the system flags it as suspicious but doesn’t know if he’s stealing. If this was a bank, we’d say ‘Sorry, we can’t see who you’re paying.’

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol by a newly created wallet with no transaction history signals potential layering activity.**

Review the source of the ETH and the subsequent movements of the funds for signs of layering or structuring. If no legitimate source can be identified, consider escalating to a higher‑level AML investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.001255 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0xa77a26016c6b7e8d84d3b48e712a19a3f91c5482) is a brand‑new address with only one transaction, sending 0.001255 ETH to a Railgun Relay (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9). MEDIUM (rule score 75) MEDIUM (rule score 75) The low volume combined with the use of a privacy protocol by a new wallet raises a medium risk for potential layering or obfuscation activities.

</details>

---

## Finding #3: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xb1cfd7d828a16a1173d54d888ba27bf9491ddf06` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26539024-26539024 |

### 💬 What Happened
A brand-new wallet, only three transactions and barely any money, just dropped a tiny amount of ETH into a privacy service called Railgun Relay. Think of it like a courier putting a letter in a sealed box that hides who wrote it, but the letter is empty.

### 🔥 The Roast
So we have a wallet that was born yesterday, still hasn't earned a coffee, and decided to play hide-and-seek with a privacy protocol. Score 75 on the privacy_protocol rule (meaning the system thinks the transaction uses a service that hides the sender’s address) means the engine flags it as suspicious, but really it's just a kid with a new phone and a new app. MEDIUM (rule score 75) The engine thinks this is a big deal, but the wallet owner might just be trying to keep their balance private from the neighborhood watch.

### 🎯 Verdict & Next Steps
**MEDIUM — the use of a privacy protocol by a brand-new wallet with no transaction history and a zero-value deposit indicates a potential attempt to obscure origin, warranting review.**

Flag the wallet for additional monitoring and request source of funds verification if the wallet accumulates further activity. Consider placing a temporary hold on subsequent transactions until a compliance review confirms legitimacy.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 3 |
| Current Balance | 0.000016 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
SAR: The wallet 0xb1cfd7d828a16a1173d54d888ba27bf9491ddf06 is new (age 0 days) and has performed 3 transactions, the most recent being a deposit of 0 ETH into the Railgun Relay address 0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9. MEDIUM (rule score 75) MEDIUM (rule score 75) The transaction occurred in block 26539024 and involves only ETH with no token transfers.

</details>

---

## Scan Summary

**3 suspicious findings** detected across 2 unique wallets. Highest risk score: **80**.

| | |
|---|---|
| 🔴 CRITICAL | 0 |
| 🟠 HIGH | 0 |
| Wallets flagged | 2 |
| Suspicious value | 0.0000 ETH ($0) + $0 in stablecoins |
| Blocks scanned | 26538975 — 26539174 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
