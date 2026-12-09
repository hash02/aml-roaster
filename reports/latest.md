# 🔥 AML Roaster Report
**2026-12-09 03:26 UTC** · Ethereum Mainnet · ETH $1,414.75
**Blocks:** 26589727 — 26589926 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26589727 to 26589926 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 240

| | |
|---|---|
| **Sender** | `0x0cbea49c04b4292c1491a0670fe91fb66bcbfc1b` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **1** tx totaling **10.0000 ETH** ($14,148) |
| **Blocks** | 26589775-26589775 |

### 💬 What Happened
A brand-new wallet, only three days old, sent 10 ETH (about $14,148) straight to a service that mixes cryptocurrency, which scrambles the funds to hide where they came from. Think of it like dropping a big cash bundle into a coin machine that re‑packages it so nobody can tell who dropped it in. The whole transfer happened in one block, showing a quick, single move into the mixer.

### 🔥 The Roast
Scored a solid 100 on the mixer_touch rule (means they just dropped their cash into a mixer like a kid with a new toy). The wallet is only three days old, dumping 10 ETH – classic burner pattern (novel_wallet_dump). 10 ETH is a fat pile of change (high_value). They avoided the exchange (exchange_avoidance) like a teenager skipping school to dodge the principal.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a new burner wallet, high-value transfer, and direct deposit into a known mixer indicates a high risk of illicit activity.**

Flag this transaction for manual review and investigate the source of the 10 ETH. CRITICAL (rule score 240)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 3 days |
| Total Transactions | 26 |
| Current Balance | 19.570181 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (4 rules, composite score: 240):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **novel_wallet_dump** (+80) — Wallet is 3 days old, moving 10.0000 ETH — classic burner pattern
- **high_value** (+30) — High-value transfer: 10.0000 ETH ($14,148)
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The account 0x0cbea49c04b4292c1491a0670fe91fb66bcbfc1b, aged only 3 days, transferred 10.0000 ETH to the Tornado Cash Router address 0xd90e2f925da726b50c4ed8d0fb90ad053324f31b in block 26589775. This activity triggers the mixer_touch (score 100), novel_wallet_dump (score 80), high_value (score 30), and exchange_avoidance (score 30) rules, yielding a composite score of 240. The transaction pattern aligns with a burner wallet used to obscure the source of significant funds and avoid KYC/AML controls. CRITICAL (rule score 240)

</details>

---

## Finding #2: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x4af043aca08bbe1fa2ac78eb205ea353327aa5ce` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26589756-26589770 |

### 💬 What Happened
The wallet sent a tiny, invisible packet (zero ETH) to the Tornado Cash router, which is like dropping a note into a black box that hides who wrote it. CRITICAL (rule score 200)

### 🔥 The Roast
So our buddy here decided to play hide‑and‑seek with a zero‑eth wallet, calling in the big guns—Tornado Cash, the mixer that’s basically a black‑mail box for crypto. The engine gave it a 100 on the mixer_touch score (meaning it went straight to the mixer’s front door), a 70 on mixer_contract_call (so it’s probably trying to pull a stealth withdrawal or just playing with the contract like a bored coder), and an extra 30 on exchange_avoidance (because who wants to go through a legit exchange when you can just slip by the KYC gate?). The composite score of 200 is like a red flag on a fire alarm—time to call in the fire crew.

### 🎯 Verdict & Next Steps
**CRITICAL: The high composite score of 200, driven by mixer interaction and zero‑value contract calls, indicates a high‑risk pattern that requires immediate human review.**

Flag the transaction for manual investigation, request source‑of‑funds documentation, and monitor the wallet for subsequent withdrawals or related mixer activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 767 days |
| Total Transactions | 8278 |
| Current Balance | 1.453752 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash Router — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits the following suspicious patterns: [mixer_touch] (score: 100) – direct deposit to Tornado Cash Router; [mixer_contract_call] (score: 70) – zero‑value contract call to the same router, indicating possible obfuscation or withdrawal relay; and [exchange_avoidance] (score: 30) – routing funds to a mixer instead of a regulated exchange. The composite score of 200 triggers a high‑risk alert per our AML scoring model. The sender’s wallet is active, with 1.453752 ETH in balance and no inactivity period, further supporting the potential for continued suspicious activity.

</details>

---

## Finding #3: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x797efce6bddd7d64c0663b9edece4797bc1b97c6` |
| **Target** | Tornado Cash Router (`0xd90e2f925da726b50c...`) |
| **Activity** | **2** txs totaling **0.2000 ETH** ($283) |
| **Blocks** | 26589776-26589782 |

### 💬 What Happened
A brand‑new wallet just dropped 0.2 ETH, split into two 0.1 ETH packets, straight into a crypto mixer called Tornado Cash. Think of it like putting two identical envelopes into a black box that scrambles who sent them, so nobody can trace where the money originally came from.

### 🔥 The Roast
So this fresh wallet, only three days old, decided to play hide‑and‑seek with 0.2 ETH. It hit the mixer (score 100 on [mixer_touch]—that’s like giving your cash a secret passport) and avoided the usual exchange checkpoints (score 30 on [exchange_avoidance]—basically skipping the KYC line). The only clue? Two equal 0.1 ETH transfers, like sending two identical postcards to the same secret address. If you thought this was a normal transaction, you’re in for a surprise—this is the crypto equivalent of a magician’s trick, but with more money.

### 🎯 Verdict & Next Steps
**HIGH — the transaction exhibits classic mixer usage and exchange avoidance, raising significant concerns about potential illicit source or destination.**

Flag the wallet for manual review, investigate potential connections to known suspicious addresses, and consider requesting additional source‑of‑funds documentation from any linked parties.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 3 days |
| Total Transactions | 6 |
| Current Balance | 0.000023 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (2 rules, composite score: 130):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash Router — known mixer
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash Router instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The source wallet, aged only 3 days with 6 prior transactions and a negligible balance, transferred 0.2000 ETH to the Tornado Cash Router (address 0xd90e2f925da726b50c4ed8d0fb90ad053324f31b). The split into two 0.1000 ETH transfers suggests an attempt to obfuscate the source of funds. The activity triggers rule [mixer_touch] with a score of 100, indicating direct interaction with a known mixer. Additionally, rule [exchange_avoidance] scored 30, highlighting an attempt to bypass regulated exchange channels. These patterns warrant further investigation.

</details>

---

## Scan Summary

**3 suspicious findings** detected across 3 unique wallets. Highest risk score: **240**.

| | |
|---|---|
| 🔴 CRITICAL | 2 |
| 🟠 HIGH | 1 |
| Wallets flagged | 3 |
| Suspicious value | 10.2000 ETH ($14,430) |
| Blocks scanned | 26589727 — 26589926 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
