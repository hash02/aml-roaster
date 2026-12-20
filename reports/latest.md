# 🔥 AML Roaster Report
**2026-12-20 16:59 UTC** · Ethereum Mainnet · ETH $1,542.78
**Blocks:** 26672737 — 26672936 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26672737 to 26672936 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 150

| | |
|---|---|
| **Sender** | `0xcb6992ef1c90674f1cffb834ef785617424afafa` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **100.0000 ETH** ($154,278) |
| **Blocks** | 26672935 |

### 💬 What Happened
A single Ethereum transfer of 100 ETH (about $154,000) was sent from a wallet to the Tornado Cash Router, a service that mixes coins to hide their origin. It's like dropping a big package into a slot that scrambles its sender before it gets delivered. The sender's wallet is empty now and we don't know how long it has been around.

### 🔥 The Roast
So, this wallet decided to play a game of hide-and-seek with 100 ETH—like a billionaire tiptoeing into a secret club. The address hit the mixer (Tornado Cash, a service that scrambles coins so you can’t tell where they came from). The engine gave it a 150/200 score, meaning the whale hit the mixer like a fish in a net—big fish, big mixer, big risk. It's like someone tried to smuggle a $154k pizza delivery through a tunnel that was shut down years ago—just in case you missed the fact the tunnel was closed, but it's still a red flag. The system is saying: 'Stop, this is suspicious, check the logs, or else.'

### 🎯 Verdict & Next Steps
**CRITICAL — The transaction combines a high-value transfer with direct use of a known mixer, yielding a composite score of 150, which exceeds the internal threshold for high‑risk activity.**

Flag the transaction for manual review by the AML compliance team. CRITICAL (rule score 150)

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
- **whale_transfer** (+50) — Whale transfer: 100.0000 ETH ($154,278)
- **mixer_touch** (+100) — Direct interaction with Tornado Cash Router

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 150) This meets the Whale Transfer rule (whale_transfer) due to the size exceeding typical thresholds. The combination of a high-value transfer and direct interaction with a known mixer triggers the composite score of 150, indicating high risk per AML Engine. The sender's wallet balance is zero post-transfer, and no further activity is recorded, raising concerns of potential layering or obfuscation.

</details>

---

## Scan Summary

**1 suspicious finding** detected across 1 unique wallet. Highest risk score: **150**.

| | |
|---|---|
| 🔴 CRITICAL | 1 |
| 🟠 HIGH | 0 |
| Wallets flagged | 1 |
| Suspicious value | 100.0000 ETH ($154,278) |
| Blocks scanned | 26672737 — 26672936 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
