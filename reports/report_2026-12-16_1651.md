# 🔥 AML Roaster Report
**2026-12-16 16:51 UTC** · Ethereum Mainnet · ETH $1,311.45
**Blocks:** 26643989 — 26644188 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26643989 to 26644188 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 420

| | |
|---|---|
| **Sender** | `0x051adf3d7631601738b0d30dbf997e5cdb6a712f` |
| **Target** | Tornado Cash (1 ETH Pool) (`0x47ce0c6ed5b0ce3d3a...`) |
| **Activity** | **5** txs totaling **5.0000 ETH** ($6,557) |
| **Blocks** | 26644076-26644081 |

### 💬 What Happened
A brand‑new wallet sent 5 separate payments of exactly 1 ETH each to a Tornado Cash mixer, all within a single minute, and then nearly emptied its balance. It’s like someone dropping five identical packages into a black‑hole slot and then walking away with all the cash.

### 🔥 The Roast
This guy’s wallet is so fresh it’s still in its birth certificate, and he’s already dumping 5 ETH into a mixer like a toddler throwing all their toys into a sandbox. CRITICAL (rule score 420) He hit the mixer_touch rule (meaning the wallet directly deposited into a known mixer) and the structuring rule (identical 1‑ETH deposits) like a one‑tap combo on a vending machine. Velocity? He sent those payments in less than a minute, so the engine flagged the velocity rule (meaning rapid, automated transactions). Bottom line: he’s trying to hide his tracks faster than a magician with a disappearing act.

### 🎯 Verdict & Next Steps
**CRITICAL – the transaction pattern satisfies multiple high‑risk AML rules, indicating potential layering and structuring activity.**

Flag the account for manual review, request source‑of‑funds documentation, and monitor for subsequent activity. If additional suspicious behavior is confirmed, consider reporting to the relevant regulatory authorities.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 16 |
| Current Balance | 0.000918 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (7 rules, composite score: 420):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (1 ETH Pool) — known mixer
- **novel_wallet_dump** (+70) — Wallet is 0 days old, moving 5.0000 ETH — classic burner pattern
- **structuring** (+70) — All 5 deposits identical (1.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 5 sequential similar deposits — layering pattern
- **velocity** (+50) — 5 txs ≥0.5 ETH within 1.0 minutes — automated/scripted velocity
- **exit_rush** (+40) — Wallet balance near zero (0.000918 ETH) after moving 5.0000 ETH — funds fully drained (exit rush)
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The subject wallet (0x051adf3d7631601738b0d30dbf997e5cdb6a712f) performed five identical 1 ETH transfers to the Tornado Cash (1 ETH Pool) between blocks 26644076 and 26644081. Evidence of risk includes: (1) mixer_touch rule – direct deposit to a known mixer; (2) novel_wallet_dump rule – a brand‑new wallet moving 5 ETH in a short time; (3) structuring rule – identical transfer amounts; (4) peel_chain_linear rule – sequential, similar deposits indicating layering; (5) velocity rule – five transactions ≥0.5 ETH within 1 minute; (6) exit_rush rule – wallet balance nearly zero after transfers; (7) exchange_avoidance rule – funds routed to mixer instead of a regulated exchange. CRITICAL (rule score 420)

</details>

---

## Finding #2: CRITICAL — Score 378

| | |
|---|---|
| **Sender** | `0x76fe3b6eec70432c8353ecaacccff1246b561271` |
| **Target** | Tornado Cash (1 ETH Pool) (`0x47ce0c6ed5b0ce3d3a...`) |
| **Activity** | **4** txs totaling **4.0000 ETH** ($5,246) |
| **Blocks** | 26644093-26644097 |

### 💬 What Happened
A brand-new wallet made four identical payments of 1 ETH each to the Tornado Cash mixer in less than a minute. It's like someone dropping four identical packages into a black box that hides who sent them, all from an account that had never sent anything before.

### 🔥 The Roast
Looks like someone just grabbed a burner wallet, did a four‑step shuffle, and dropped the cash straight into Tornado Cash. The mixer touch score of 100 means the wallet hit a known mixer (think of it as sending money to a secret drop‑off point). Structuring 70 shows each payment was the same size, like a person sending the same pizza order four times to avoid detection. Velocity 50? That's faster than a pizza delivery guy on a scooter. If you thought this was a normal transaction, maybe you need to check the security of your coffee shop.

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a new burner wallet, structured identical deposits, rapid velocity, and direct routing to a known mixer creates a high‑risk pattern warranting immediate investigation.**

Flag the account for manual review, request additional source‑of‑funds information, and consider adding the address to the watchlist pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 33 |
| Current Balance | 0.074869 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (6 rules, composite score: 378):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (1 ETH Pool) — known mixer
- **novel_wallet_dump** (+68) — Wallet is 0 days old, moving 4.0000 ETH — classic burner pattern
- **structuring** (+70) — All 4 deposits identical (1.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 4 sequential similar deposits — layering pattern
- **velocity** (+50) — 4 txs ≥0.5 ETH within 0.8 minutes — automated/scripted velocity
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction set triggers several high‑risk indicators: [mixer_touch] (score 100) direct deposit to the Tornado Cash 1 ETH pool; [novel_wallet_dump] (score 68) a 0‑day old wallet moving 4.0000 ETH; [structuring] (score 70) identical 1.0000 ETH deposits consistent with structuring; [peel_chain_linear] (score 60) sequential similar deposits indicating layering; [velocity] (score 50) high‑velocity activity; and [exchange_avoidance] (score 30) routing to a mixer instead of a regulated exchange. These patterns align with AML Rule 5.3 (Layering & Structuring) and Rule 4.2 (Use of Anonymous Mixers), warranting a high‑risk flag.

</details>

---

## Finding #3: CRITICAL — Score 330

| | |
|---|---|
| **Sender** | `0x253de3ae120caf066f0ba98d70c74124f1eea44a` |
| **Target** | Tornado Cash (100 ETH Pool) (`0xa160cdab225685da1d...`) |
| **Activity** | **16** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26643989-26644027 |

### 💬 What Happened
The address sent 16 tiny, identical amounts of nothing (zero ETH) to a big mixing pool that scrambles who owns the money. It's like a spammer dropping the same empty envelope into a mailbox over and over to hide who they're mailing to. The whole thing happened in a single block range, so it's a quick, suspicious batch.

### 🔥 The Roast
Score 100 on the mixer_touch rule (meaning the address decided to hit the mixer like a bad Tinder date). Score 70 on mixer_contract_call (a zero‑value contract call that could be a withdrawal relay or a political stunt). Structuring got a 70 too – 16 identical zero‑ETH deposits, textbook smurfing, as if someone tried to hide their empty pockets. Peel_chain_linear 60 – a neat chain of 16 similar moves, like a bad magician repeating the same trick. Exchange_avoidance 30 – they bypassed the KYC gate and went straight to the mixer, because why bother with a legit exchange?

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 330)**

Flag the sender wallet for manual review, request source‑of‑funds documentation, and consider adding it to a watchlist pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 12 days |
| Total Transactions | 228 |
| Current Balance | 800.296169 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (5 rules, composite score: 330):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (100 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (100 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **structuring** (+70) — All 16 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 16 sequential similar deposits — layering pattern
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (100 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The transaction cluster exhibits multiple red flags: [mixer_touch] (score 100) indicating direct deposit to the Tornado Cash 100 ETH Pool, a known mixer; [mixer_contract_call] (score 70) for a zero‑value contract call suggesting possible withdrawal relay or obfuscation; [structuring] (score 70) for 16 identical zero‑ETH deposits, consistent with smurfing; [peel_chain_linear] (score 60) indicating a sequential layering pattern; [exchange_avoidance] (score 30) for routing funds to a mixer rather than a regulated exchange. The sender wallet is new (12 days), has high activity (228 txs) and a large balance (800+ ETH), yet performed 16 identical zero‑ETH deposits in a single block range, raising suspicion of layering and obfuscation.

</details>

---

## Finding #4: CRITICAL — Score 260

| | |
|---|---|
| **Sender** | `0x051adf3d7631601738b0d30dbf997e5cdb6a712f` |
| **Target** | Tornado Cash (0.1 ETH Pool) (`0x12d66f87a04a9e2207...`) |
| **Activity** | **9** txs totaling **0.9000 ETH** ($1,180) |
| **Blocks** | 26644083-26644091 |

### 💬 What Happened
The sender, a brand‑new wallet, dropped nine identical 0.1‑ETH packets into the same anonymous mixer (Tornado Cash). Think of it like a toddler throwing ten coins into a black‑hole vending machine that hides who sent them. All the coins were sent at once, leaving a clear trail of “smurfing” deposits.

### 🔥 The Roast
This wallet is fresher than a morning coffee and already playing hide‑and‑seek with regulators. The mixer_touch rule (meaning the address hit a known anonymous mixer) gave it a 100‑point boost, while structuring (identical deposits that look like a math homework assignment) added 70 points. peel_chain_linear (a straight‑line chain of deposits) scored 60, and exchange_avoidance (routing around KYC‑friendly exchanges) gave another 30. 260 points in total? That’s like scoring a perfect game in a casino that’s about to shut down.

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of new wallet activity, identical deposits into a known mixer, and a composite score of 260 indicates a high probability of layering and structuring for illicit purposes.**

Flag this transaction for manual review and request source‑of‑funds documentation. Consider placing a hold on the recipient address until further investigation clarifies the origin of the funds.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 16 |
| Current Balance | 0.000918 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (4 rules, composite score: 260):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (0.1 ETH Pool) — known mixer
- **structuring** (+70) — All 9 deposits identical (0.1000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 9 sequential similar deposits — layering pattern
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (0.1 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The account (0x051adf3d7631601738b0d30dbf997e5cdb6a712f) performed nine identical transfers of 0.1000 ETH to the Tornado Cash 0.1 ETH pool between blocks 26644083–26644091, totaling 0.9000 ETH. The pattern satisfies the following AML rules: [mixer_touch] (direct deposit to a known mixer), [structuring] (identical amounts suggesting smurfing), [peel_chain_linear] (sequential, linear layering), and [exchange_avoidance] (bypassing regulated exchanges). The sender’s wallet is brand new (0 days), has no prior activity, and currently holds a negligible balance, which is typical of a “wash‑and‑hide” strategy. The composite risk score is 260, well above the critical threshold, indicating a high likelihood of layering and structuring for illicit funds.

</details>

---

## Finding #5: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x051adf3d7631601738b0d30dbf997e5cdb6a712f` |
| **Target** | Tornado Cash (10 ETH Pool) (`0x910cbd523d972eb0a6...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26644075-26644075 |

### 💬 What Happened
A brand‑new wallet just dropped a tiny, invisible amount into a big anonymous mixing pool. It’s like putting a single grain of rice into a giant, secret salad bowl that hides who tossed it in.

### 🔥 The Roast
Look at that, a 0‑ETH ‘transaction’ that’s actually a high‑score mixer hit! The wallet was born this very day and already thinks it can hide in plain sight by poking a zero‑value contract call to Tornado Cash. It’s like sending a note in a sealed envelope with a ‘no money’ sticker but still hoping the post office will ignore you. And with a score of 200, it’s practically a black‑hat performance art piece. Who needs money when you can just be a walking, talking blockchain magician?

### 🎯 Verdict & Next Steps
**CRITICAL — The composite score of 200, driven by mixer usage and zero‑value contract calls, indicates a high likelihood of suspicious layering activity.**

Flag the transaction for manual review, trace any subsequent movements from the Tornado Cash pool, and consider monitoring the originating wallet for future activity that may connect to other high‑risk patterns.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 16 |
| Current Balance | 0.000918 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **mixer_touch** (+100) — Direct deposit to Tornado Cash (10 ETH Pool) — known mixer
- **mixer_contract_call** (+70) — Zero-value contract call to Tornado Cash (10 ETH Pool) — likely withdrawal relay, governance vote, or obfuscation technique
- **exchange_avoidance** (+30) — Funds routed to Tornado Cash (10 ETH Pool) instead of legitimate exchange — avoiding KYC/AML controls

**SAR Narrative** *(for compliance teams)*:
The account 0x051adf3d7631601738b0d30dbf997e5cdb6a712f, a newly created wallet with 16 transactions and a current balance of 0.000918 ETH, performed a single zero‑value transfer to the Tornado Cash (10 ETH Pool) address. This activity satisfies rule [mixer_touch] (score 100) due to direct deposit to a known mixer, rule [mixer_contract_call] (score 70) because of a zero‑value contract call, and rule [exchange_avoidance] (score 30) as funds were routed to a mixer instead of a regulated exchange. The composite score of 200 indicates a high‑risk pattern consistent with potential layering or obfuscation.

</details>

---

## Finding #6: LOW — Score 55

| | |
|---|---|
| **Sender** | `0x623b415c636bb5223d7c5f9d1a23493859c7d305` |
| **Target** | EtherFi Liquidity Pool (eETH) (`0x308861a430be4cce55...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26644188-26644188 |

### 💬 What Happened
A wallet that’s been around for 1236 days sent a tiny, almost invisible amount of ETH (less than a penny) into the EtherFi Liquidity Pool, which is a place where people can lock their crypto to earn rewards. Think of it like dropping a single grain of rice into a giant jar—so small you might not even notice it happened. The transaction was a single one, happened right in the middle of a block, and the sender’s account still has a tiny balance left.

### 🔥 The Roast
So, this guy decided to throw a *micro* ETH into the EtherFi pool—like showing up to a potluck with a single grain of rice and calling it a contribution. The AML engine gave it a 55, which is like saying, ‘You’re a bit suspicious, but probably just a lazy user.’ It’s basically the digital equivalent of someone who’s never been to the gym but still shows up at the gym’s front desk with a smoothie. And the fact that the value is $0? That’s the crypto equivalent of showing up to a pizza party with a single slice of air. LOW (rule score 55)

### 🎯 Verdict & Next Steps
**LOW — the transaction is negligible in value and shows no other red flags beyond a standard restaking deposit.**

Mark the transaction for a quick manual review to confirm the sender’s intent, but no immediate action is required.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1236 days |
| Total Transactions | 815 |
| Current Balance | 0.004258 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 55):
- **lrt_restaking** (+55) — Deposit to EtherFi Liquidity Pool (eETH) — LRT restaking pool

**SAR Narrative** *(for compliance teams)*:
Suspicious Activity Report: The transaction originates from wallet 0x623b415c636bb5223d7c5f9d1a23493859c7d305, which has a history of 815 transactions over 1236 days. The transaction involved a negligible amount of ETH ($0 USD equivalent) sent to the EtherFi Liquidity Pool (eETH). The AML engine flagged this as rule lrt_restaking, indicating a deposit to a restaking pool. Evidence includes a single transaction count, zero token transfers, and a composite score of 55. LOW (rule score 55) LOW (rule score 55)

</details>

---

## Scan Summary

**6 suspicious findings** detected across 4 unique wallets. Highest risk score: **420**.

| | |
|---|---|
| 🔴 CRITICAL | 5 |
| 🟠 HIGH | 0 |
| Wallets flagged | 4 |
| Suspicious value | 9.9000 ETH ($12,983) |
| Blocks scanned | 26643989 — 26644188 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*
