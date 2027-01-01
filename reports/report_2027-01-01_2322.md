# 🔥 AML Roaster Report
**2027-01-01 23:22 UTC** · Ethereum Mainnet · ETH $1,552.51
**Blocks:** 26760449 — 26760648 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26760449 to 26760648 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 390

| | |
|---|---|
| **Sender** | `0x9d47705167065e6259add54f974803c0273b669b` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **4** txs totaling **40.0000 ETH** ($62,100) |
| **Blocks** | 26760502-26760569 |

### 💬 What Happened
A brand-new wallet just sent 40 ETH in four equal parts to a privacy service called Tornado Cash. Think of it like a brand-new delivery truck dropping four identical packages into a black hole that hides who sent them. The wallet only existed for a few hours and now has only a little balance left.

### 🔥 The Roast
Looks like a freshly minted wallet decided to play hide‑and‑seek with 40 ETH, dropping it in four neat 10 ETH chunks into Tornado Cash's 10 ETH pool. That's the kind of pattern that makes a compliance officer's alarm bells sound louder than a toddler's scream at a birthday cake. The engine gave it a 100 on mixer_touch—meaning it touched a known mixer, which is basically the same as slipping money into a blender and hoping the smoothie tastes good. It also scored 100 on novel_wallet_dump—so this wallet was a brand‑new burner, like a disposable phone you get on a layaway plan. The structuring score of 70? That's the classic 'I will split my money into 10s so the police can’t see it' trick, which even the best accountants call 'smurfing'.

### 🎯 Verdict & Next Steps
**CRITICAL — The transaction exhibits multiple high‑risk patterns including mixer usage, structuring, and novel wallet dump, resulting in a composite score of 390.**

Initiate a full human review of the source of funds and beneficiary, consider filing a SAR if further suspicious activity is confirmed, and place a temporary hold on future transfers from this address pending investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 6 |
| Current Balance | 10.421583 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (6 rules, composite score: 390):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **novel_wallet_dump** (+100) — Wallet is 0 days old, moving 40.0000 ETH — classic burner pattern
- **high_value** (+30) — High-value transfer: 40.0000 ETH ($62,100)
- **structuring** (+70) — All 4 deposits identical (10.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 4 sequential similar deposits — layering pattern
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The account 0x9d47705167065e6259add54f974803c0273b669b, a newly created wallet with zero days of age, executed four separate transfers of 10 ETH each to the Tornado Cash 10 ETH pool within block numbers 26760502 to 26760569. This activity triggered the following AML engine rules: [mixer_touch] (score 100) for direct deposit to a known mixer, [novel_wallet_dump] (score 100) for a brand‑new wallet moving 40 ETH, [structuring] (score 70) for identical transaction amounts, [peel_chain_linear] (score 60) indicating a peel chain, and [exchange_avoidance] (score 30) for routing funds to a privacy service instead of a regulated exchange. The total value of 40 ETH ($62,100 USD) also activated the [high_value] rule (score 30). The cumulative composite score of 390 suggests high risk for potential layering and obfuscation of funds.

</details>

---

## Scan Summary

**1 suspicious finding** detected across 1 unique wallet. Highest risk score: **390**.

| | |
|---|---|
| 🔴 CRITICAL | 1 |
| 🟠 HIGH | 0 |
| Wallets flagged | 1 |
| Suspicious value | 40.0000 ETH ($62,100) |
| Blocks scanned | 26760449 — 26760648 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
