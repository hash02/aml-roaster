# 🔥 AML Roaster Report
**2026-12-19 11:39 UTC** · Ethereum Mainnet · ETH $1,568.32
**Blocks:** 26663961 — 26664160 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26663961 to 26664160 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x7a2ea6ab500c17fd9e11c5d6f26fd4b2c1afd465` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26664104-26664104 |

### 💬 What Happened
The sender moved zero ETH into a Railgun Relay, which is like dropping a package into a slot that hides who actually sent it—no money moved, but the action signals the use of a privacy tool.

### 🔥 The Roast
So, we have a wallet that’s been around for 361 days and just decided to play hide‑and‑seek with a Railgun Relay. According to the [privacy_protocol] rule (meaning the transaction is using a privacy protocol that’s not Tornado Cash), it got a solid 75 out of 100—so it’s not a complete ghost, but it’s definitely not a clear‑cut deal either. The sender’s balance is still 0.477826 ETH, so it’s like they’re borrowing a library book and never returning it, but the book’s still on the shelf. In short, it’s a neat little “I’m not giving you the address, but I’m not giving you the money either” trick, and the engine’s giving it a moderate warning sign.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Flag the transaction for manual review and monitor the sender’s future activity for additional layering or suspicious patterns. Consider performing a source‑of‑funds check and tracking any subsequent transactions that exit the Railgun Relay.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 361 days |
| Total Transactions | 3169 |
| Current Balance | 0.477826 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The transaction was flagged under Rule: privacy_protocol, scoring 75. The sender wallet is 361 days old with 3,169 total transactions and an active balance of 0.477826 ETH, indicating ongoing use of the network. No token transfers or value exchange occurred, but the movement to a Railgun Relay suggests the use of a non‑Tornado privacy protocol. This pattern raises moderate suspicion of potential layering or obfuscation activities requiring further review.

</details>

---

## Finding #2: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0x167051ad9f7cc8eb7d48cc5a55028973a30908d7` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26664097-26664097 |

### 💬 What Happened
The wallet 0x167051ad9f7cc8eb7d48cc5a55028973a30908d7 sent a tiny, zero‑value packet of ETH to a Railgun Relay address. This is like dropping a note into a mailbox that hides who wrote it, but the note contains nothing at all. The transaction was a single, 0‑value move on the Ethereum blockchain.

### 🔥 The Roast
So, we have a 45‑day old wallet with only 10 tiny moves, and it decided to play hide‑and‑seek with a Railgun Relay. A score of 75 on the privacy_protocol means it’s not a casual doodle—this is the crypto equivalent of a secret handshake at a club that only accepts VIPs. Even though the ETH amount is zero, the wallet is still showing off its love for privacy like a kid who refuses to share the last cookie. If you thought a 0‑value send was harmless, think again—privacy protocols are the blockchain’s version of a magician’s hat. And 75? That’s like a warning sign that says, “Hey, we’re watching you.”

### 🎯 Verdict & Next Steps
**MEDIUM – the use of a privacy protocol with a low‑value, recent wallet raises a moderate AML risk that merits review.**

Flag the transaction for manual investigation, verify the source of the wallet and any linked addresses, and monitor for additional activity involving privacy protocols.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 45 days |
| Total Transactions | 10 |
| Current Balance | 0.000337 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
Transaction 0x167051ad9f7cc8eb7d48cc5a55028973a30908d7 to railgun relay fa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9 on block 26664097 triggers rule privacy_protocol (score 75). Evidence includes a 0‑value ETH transfer to a known privacy protocol address, wallet age of 45 days, 10 total transactions, and no prior balance. MEDIUM (rule score 75) No SDN match is present. The transaction warrants further human review per internal escalation procedures.

</details>

---

## Finding #3: MEDIUM — Score 75

| | |
|---|---|
| **Sender** | `0xce37ff3b1626fefa89ada9639ac21c8c52cfe3f0` |
| **Target** | Railgun Relay (`0xfa7093cdd9ee6932b4...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26663970-26664079 |

### 💬 What Happened
A wallet sent zero Ethereum to a Railgun relay, which is like tossing a coin into a black box that hides who it came from. The two tiny transfers add up to nothing, but they still hit a privacy service that scrambles ownership.

### 🔥 The Roast
So this person decided to play hide‑and‑seek with their ETH, sending 0.0000 in two separate attempts—like dropping a candy into a slot machine that only shows the jackpot amount. The AML engine gave it a 75 because Railgun is a privacy protocol (meaning the transaction is wrapped in a cryptographic cloak). It's basically the digital equivalent of a 'whoops, I forgot my wallet key' moment. But hey, at least the balance stayed in the wallet, not a black hole.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 75)**

Review the sender’s prior transaction history for a legitimate source of funds, confirm the purpose of the Railgun deposit, and monitor subsequent activity for patterns of layering or obfuscation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 348 days |
| Total Transactions | 1912 |
| Current Balance | 0.362097 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 75):
- **privacy_protocol** (+75) — Deposit to Railgun Relay — non-Tornado privacy protocol

**SAR Narrative** *(for compliance teams)*:
The sender (0xce37ff3b1626fefa89ada9639ac21c8c52cfe3f0) executed two zero‑value ETH transfers to the Railgun Relay address (0xfa7093cdd9ee6932b4eb2c9e1cde7ce00b1fa4b9) within blocks 26663970–26664079. According to Rule [privacy_protocol], any transfer to a privacy‑enhancing protocol (e.g., Railgun) is flagged for potential layering or obfuscation. The composite score of 75 indicates a medium‑risk pattern, warranting further investigation. MEDIUM (rule score 75)

</details>

---

## Scan Summary

**3 suspicious findings** detected across 3 unique wallets. Highest risk score: **75**.

| | |
|---|---|
| 🔴 CRITICAL | 0 |
| 🟠 HIGH | 0 |
| Wallets flagged | 3 |
| Suspicious value | 0.0000 ETH ($0) |
| Blocks scanned | 26663961 — 26664160 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
