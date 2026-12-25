# 🔥 AML Roaster Report
**2026-12-25 05:02 UTC** · Ethereum Mainnet · ETH $1,563.61
**Blocks:** 26704963 — 26705162 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26704963 to 26705162 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 460

| | |
|---|---|
| **Sender** | `0xa3748b9782431aaaaf0254bd2f240dd82c143519` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **7** txs totaling **700.0000 ETH** ($1,094,527) |
| **Blocks** | 26705104-26705119 |

### 💬 What Happened
A brand‑new wallet (just 1 day old) sent 700 ETH in 7 equal slices of 100 ETH each straight into a service that mixes coins to hide who owns them. Imagine dropping a dozen identical packages into a box that scrambles the labels—now the money’s identity is gone. The whole operation happened in just a few minutes, so the sender was moving a lot of cash very quickly.

### 🔥 The Roast
So this guy’s wallet is like a fresh‑minted pizza order: 7 slices, same size, all delivered to a shady pizza joint (Tornado Cash) that promises anonymity. The engine gave it a 100 on the mixer_touch score—because we all know that router is the crypto equivalent of a black‑market smuggler’s hideout. And with a 100 on novel_wallet_dump, it’s clear the guy’s using a burner wallet like a disposable phone to avoid being traced. Add a 70 for structuring (all the 100 ETH chunks) and 60 for peel_chain_linear (the orderly queue of deposits), and you’ve got a recipe for “structured layering” that would make even the most seasoned accountant blush. Bottom line: the wallet’s doing a perfect “smurfing” dance that even a toddler could mimic—just not a good thing.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 460)**

Flag the transaction for enhanced due diligence and consider freezing the involved addresses pending further investigation. Request source‑of‑funds documentation from the wallet owner and monitor for additional related activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1 days |
| Total Transactions | 12 |
| Current Balance | 22.251149 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (7 rules, composite score: 460):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **novel_wallet_dump** (+100) — Wallet is 1 days old, moving 700.0000 ETH — classic burner pattern
- **whale_transfer** (+50) — Whale-level transfer: 700.0000 ETH ($1,094,527)
- **structuring** (+70) — All 7 deposits identical (100.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 7 sequential similar deposits — layering pattern
- **velocity** (+50) — 7 txs ≥0.5 ETH within 3.0 minutes — automated/scripted velocity
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The sender wallet (0xa3748b9782431aaaaf0254bd2f240dd82c143519) performed seven consecutive ETH transfers of 100.0000 ETH each to the Tornado Cash Router (0xd90e2f925da726b50c4ed8d0fb90ad053324f31b) within a 3‑minute window, totaling 700.0000 ETH ($1,094,527 USD). According to the AML engine, this activity triggers high‑risk flags: [mixer_touch] (score 100) for direct deposit to a known mixer, [novel_wallet_dump] (score 100) for a 1‑day old wallet moving a whale‑sized amount, [whale_transfer] (score 50) for the 700 ETH transfer, [structuring] (score 70) for identical amounts, [peel_chain_linear] (score 60) for sequential layering, [velocity] (score 50) for rapid transactions, and [exchange_avoidance] (score 30) for routing funds away from regulated exchanges. CRITICAL (rule score 460)

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0xba90ddd34e5c180eb3e28b8f6a73804b35b40729` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26704983-26705040 |

### 💬 What Happened
The new wallet just sent a tiny, zero‑value message to a known privacy tool, like dropping a note into a black box that scrambles who sent it. It did it twice in a very short time, but nothing of value actually moved.

### 🔥 The Roast
So this brand‑new wallet decided to play hide‑and‑seek with its own coins—except it sent none at all, like a kid promising to bring cookies and then showing up empty‑handed. The mixer touched the router with a 0‑ETH whisper, a classic “I’m here, but I’m not really here” move. And then it tried a contract call with the same empty gesture, probably hoping the system would think it was a vote or something. Looks like a beginner’s attempt at the “I don’t want to be traced” club. Good luck staying anonymous with zero ETH, buddy.

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction pattern triggers high‑risk mixer and exchange avoidance rules, indicating potential obfuscation of source and destination.**

Flag the wallet for enhanced due diligence; request additional context from the sender and monitor future activity for further suspicious patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 2.095788 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
Rule [mixer_touch] was triggered by a direct deposit to the Tornado Cash Router with a 0‑ETH value, indicating the use of a known mixer. Rule [mixer_contract_call] was also activated due to a zero‑value contract call to the same router, a typical pattern used for obfuscation or governance voting. Rule [exchange_avoidance] was triggered because funds were routed to a mixer instead of a regulated exchange, bypassing KYC/AML controls. CRITICAL (rule score 200)

</details>

---

## Scan Summary

**2 suspicious findings** detected across 2 unique wallets. Highest risk score: **460**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 0 |
| Wallets flagged | 2 |
| Suspicious value | 700.0000 ETH ($1,094,527) |
| Blocks scanned | 26704963 — 26705162 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
