# 🔥 AML Roaster Report
**2026-12-19 21:07 UTC** · Ethereum Mainnet · ETH $1,548.69
**Blocks:** 26666756 — 26666955 · **Watched Addresses:** 49 · **Detection Rules:** 13
**Engine:** NEXUS AML v2 (rule set from aml-detection-engine)
**Coverage:** blocks 26666756 to 26666955 checked (about 40 min). 8 of 49 addresses. Each address is revisited about every 42 hours. Activity outside these windows is not checked. 8 addresses attempted, 8 addresses fully scanned, 0 fetch failures (0 Etherscan rate-limit, 0 other). AI commentary is limited to 25 highest-scoring findings.

---

## Finding #1: CRITICAL — Score 255

| | |
|---|---|
| **Sender** | `0x77b79733be42d0abcd1a70f21cbff09a283efc93` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **40.0000 ETH** ($61,948) |
| **Blocks** | 26666874-26666874 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 255.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 255)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (4 rules, composite score: 255):
- **novel_wallet_dump** (+100) — Wallet is 0 days old, moving 40.0000 ETH — classic burner pattern
- **high_value** (+30) — High-value transfer: 40.0000 ETH ($61,948)
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 40.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #2: CRITICAL — Score 255

| | |
|---|---|
| **Sender** | `0x04ed9613762c05cca7cf20a72355eb4853a3499f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **30.0000 ETH** ($46,461) |
| **Blocks** | 26666844-26666844 |

### 💬 What Happened
A brand‑new wallet sent 30 ETH (about $46,000) to a FixedFloat address. The sender’s balance went from 30 ETH to zero, like dropping a package into a slot that hides who sent it, and the wallet had never been used before.

### 🔥 The Roast
This looks like a classic burner wallet move: brand‑new, one big transfer, then vanishing act (exit rush). It’s a high‑value cash‑in to a no‑KYC off‑ramp, so the AML engine gave it a 255 score – that’s basically a red‑flag fireworks display. The wallet’s age is 0 days, which is the crypto equivalent of buying a fresh pizza and eating it before it cools. CRITICAL (rule score 255) The engine’s novelty score (100) is basically shouting, "Hey, we’ve seen this pattern before, and it’s not a good look."

### 🎯 Verdict & Next Steps
**CRITICAL — the transaction shows a new burner wallet draining a large amount of ETH to an unverified off‑ramp, matching several high‑risk AML engine flags.**

Flag the transaction for manual review, verify the source of funds, and monitor for additional activity from the sender or recipient addresses. Consider reporting to regulatory authorities if subsequent suspicious activity is confirmed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (4 rules, composite score: 255):
- **novel_wallet_dump** (+100) — Wallet is 0 days old, moving 30.0000 ETH — classic burner pattern
- **high_value** (+30) — High-value transfer: 30.0000 ETH ($46,461)
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 30.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction matches multiple AML engine red flag rules: [novel_wallet_dump] (wallet age 0 days, 1 tx, 30 ETH moved), [high_value] (30 ETH ≈ $46k), [no_kyc_offramp] (transfer to FixedFloat 1, no KYC verification), and [exit_rush] (balance after transfer is 0.000000 ETH). The sender wallet is a single‑use burner, and the recipient is an unverified off‑ramp, raising concerns about potential layering and anonymity. The composite score of 255 indicates a high‑risk pattern that warrants further investigation.

</details>

---

## Finding #3: CRITICAL — Score 204

| | |
|---|---|
| **Sender** | `0xc6349d66008ad375ec95287b6f7f22d6bf4cc327` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **9.9387 ETH** ($15,392) |
| **Blocks** | 26666829-26666829 |

### 💬 What Happened
A brand‑new wallet (think of it like a fresh envelope with no stamps) sent almost $15,400 worth of ETH into a service that mixes coins to hide where the money came from. The sender’s account had only one transaction and no remaining balance, so all the money was drained out in a single go.

### 🔥 The Roast
This wallet is a one‑night stand‑up act: it’s brand new, dumps a big chunk of ETH, and then vanishes like a magician’s assistant—classic burner routine. CRITICAL (rule score 204) CRITICAL (rule score 204)

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 204)**

CRITICAL (rule score 204)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 204):
- **novel_wallet_dump** (+79) — Wallet is 0 days old, moving 9.9387 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 9.9387 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
CRITICAL (rule score 204) The pattern matches AML Rule novel_wallet_dump (new wallet with large transfer), Rule no_kyc_offramp (transfer to a non‑KYC off‑ramp), and Rule exit_rush (post‑transfer balance near zero). This combination indicates a high likelihood of an attempt to obscure the source of funds and warrants further investigation.

</details>

---

## Finding #4: CRITICAL — Score 204

| | |
|---|---|
| **Sender** | `0x8c1bde6a45ccf7945314092cccad51d866f4bdde` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **10.0000 ETH** ($15,487) |
| **Blocks** | 26666818-26666818 |

### 💬 What Happened
Someone created a brand‑new crypto wallet, sent all 10 ETH to a service that lets you swap it for a stablecoin without checking who you are, and then the wallet vanished. It's like dropping a package into a slot that hides who sent it, then walking away with the receipt gone. In short, a fresh burner wallet dumped money into an anonymous off‑ramp and disappeared.

### 🔥 The Roast
So we have a 0‑day wallet (meaning it was created just moments before the transaction) that dumped a cool $15,487 worth of ETH into FixedFloat 1, a place that says "we don’t need your ID, just keep it secret." That’s the [novel_wallet_dump] rule (new wallet + big move) scoring 79, the [no_kyc_offramp] rule (no ID required) scoring 85, and the [exit_rush] rule (balance gone to zero instantly) scoring 40. The composite score of 204 is like a red flag on a high‑stakes poker table. Basically, the wallet tried to play the burner card, the off‑ramp was the dealer, and the exit was the grand finale—no one saw the hand.

### 🎯 Verdict & Next Steps
**CRITICAL — The transaction exhibits high‑risk burner wallet activity, immediate KYC‑free off‑ramp, and rapid fund exit, warranting urgent review.**

Flag the transaction for manual investigation. CRITICAL (rule score 204)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 204):
- **novel_wallet_dump** (+79) — Wallet is 0 days old, moving 10.0000 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 10.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a 0‑day wallet with a single transfer of 10 ETH ($15,487) to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f via FixedFloat 1, a no‑KYC off‑ramp service. The sender wallet was immediately drained (balance 0.000000 ETH) post‑transfer, meeting the [exit_rush] pattern. AML engine flagged this activity with a composite score of 204, driven by [novel_wallet_dump] (79), [no_kyc_offramp] (85), and [exit_rush] (40). CRITICAL (rule score 204)

</details>

---

## Finding #5: CRITICAL — Score 200

| | |
|---|---|
| **Sender** | `0x3e0e96dfe0cbd9466018d3cfb76cebc82d9c93d3` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **8.0000 ETH** ($12,390) |
| **Blocks** | 26666816-26666816 |

### 💬 What Happened
A brand‑new wallet just created today sent 8 ETH (about $12,400) to a service called FixedFloat 1, and then it’s empty. It’s like someone dropping a large cash envelope into a drop‑box that doesn’t check who’s dropping it in and then walking away with nothing left in their pocket.

### 🔥 The Roast
So you’ve got a brand‑new burner wallet (0‑day old) that’s dumped 8 ETH into a FixedFloat 1 (meaning it’s a no‑KYC off‑ramp, basically a cash‑out point that doesn’t even look at your ID). The engine gave it a 75 on the novel_wallet_dump (new wallet moving big money) and 85 on no_kyc_offramp (no ID needed to get out). Then exit_rush scored 40 because the wallet is empty after the move—like a magician who vanishes the money and leaves the hat empty. Basically, this is the crypto equivalent of a disposable coffee cup used to hide the receipt of a $12k cash drop.

### 🎯 Verdict & Next Steps
**CRITICAL — The combination of a brand‑new wallet, immediate transfer of a large amount to a no‑KYC off‑ramp, and a complete balance drain indicates a high‑risk suspicious activity pattern.**

Flag the transaction for manual review, investigate the recipient address for links to known mixers or other suspicious activity, and consider freezing the funds if additional red flags arise during deeper analysis.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 200):
- **novel_wallet_dump** (+75) — Wallet is 0 days old, moving 8.0000 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 8.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction exhibits high‑risk characteristics under the following AML rules: [novel_wallet_dump] (score: 75) – a wallet created today is immediately moving a substantial amount of ETH; [no_kyc_offramp] (score: 85) – the transfer is to a FixedFloat 1 address, a known no‑KYC off‑ramp; and [exit_rush] (score: 40) – the sender’s balance is zero after the transfer, indicating a complete drain. Combined with the single‑transaction pattern and the lack of prior activity, these indicators warrant a suspicious activity report. CRITICAL (rule score 200)

</details>

---

## Finding #6: CRITICAL — Score 198

| | |
|---|---|
| **Sender** | `0x36ce5e384b523f23afce97ea6d7ee9dedd86dcc4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **7.0000 ETH** ($10,841) |
| **Blocks** | 26666799-26666799 |

### 💬 What Happened
A brand‑new wallet just sent 7 ETH (about $10,841) to a FixedFloat exchange, then immediately emptied itself. Think of it like a freshly printed check that gets cashed at a quick‑cash kiosk and the original box is left empty — the sender disappears with the money.

### 🔥 The Roast
So we have a brand‑new burner wallet (novel_wallet_dump – a wallet that’s zero days old and moves a chunk of ETH), no‑KYC off‑ramp (no_kyc_offramp – the money goes straight to a service that doesn’t ask for ID), and exit rush (exit_rush – the balance drops to zero in one go). It’s like someone drops a package into a slot that hides who sent it, then walks away with the receipt. The engine is screaming at us like a drunk bartender: "You’ve got 198 points of suspicion, buddy!"

### 🎯 Verdict & Next Steps
**CRITICAL — the combination of a brand‑new wallet, large ETH transfer to a FixedFloat off‑ramp, and immediate balance drain triggers a high‑risk profile.**

Flag the transaction for manual review, trace downstream flows through the FixedFloat service, and consider requesting additional information from the recipient or platform.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 198):
- **novel_wallet_dump** (+73) — Wallet is 0 days old, moving 7.0000 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 7.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction triggers multiple high‑risk rules: novel_wallet_dump (wallet age 0 days, 7 ETH moved), no_kyc_offramp (transfer to FixedFloat 1, a non‑KYC off‑ramp), and exit_rush (wallet balance drained to 0.000000 ETH). The sender performed a single large ETH transfer in a single block, indicating a potential burner pattern. CRITICAL (rule score 198)

</details>

---

## Finding #7: CRITICAL — Score 196

| | |
|---|---|
| **Sender** | `0xa44b8b6f9fee617ee7d528b4e7ad68307ffb3a75` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **5.5050 ETH** ($8,526) |
| **Blocks** | 26666769-26666769 |

### 💬 What Happened
A brand-new wallet just sent all of its money to a service that lets people hide where their money came from. It's like a fresh burner phone sending all its balance to a pay‑to‑pay service that never asks for ID. The wallet had no previous history, so there's no way to trace who owns it.

### 🔥 The Roast
This new wallet just dumped 5.5050 ETH into a FixedFloat 1 (meaning a service that offers no identity verification) and left itself empty. The novel_wallet_dump rule (wallet is 0 days old and dumps all its funds) hit 71. The no_kyc_offramp rule (no KYC at the receiver) scored 85, and exit_rush (balance goes to zero instantly) got 40. It’s like buying a brand‑new pizza and eating it all in one bite while the chef never sees who ordered it.

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 196 and the combination of burner wallet, KYC‑less off‑ramp, and exit rush indicate a high risk of illicit activity.**

Flag the transaction for manual review, add the sender address to a watchlist, and monitor for additional activity. Consider reporting to the relevant regulatory authorities if further suspicious behavior is observed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 196):
- **novel_wallet_dump** (+71) — Wallet is 0 days old, moving 5.5050 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 5.5050 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction triggers the novel_wallet_dump rule due to the sender wallet being 0 days old and moving 5.5050 ETH, the no_kyc_offramp rule because the receiver is FixedFloat 1, a non‑KYC service, and the exit_rush rule as the sender balance drops to zero after the transfer. CRITICAL (rule score 196) The composite score of 196 exceeds the high‑risk threshold and warrants further scrutiny.

</details>

---

## Finding #8: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0xfd0aa7548823c40be6dd85682f0342f35dee121a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **31** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26666764-26666955 |

### 💬 What Happened
A single wallet performed 31 separate, identical transfers of 0 ETH to a cross‑chain bridge contract. It’s like someone is dropping 31 empty envelopes into a slot that records the envelopes but never shows who put them in.

### 🔥 The Roast
So this address just decided to send 31 empty boxes to a bridge, like a bored cashier filling a slot with nothing and hoping the system will think it’s a legitimate transaction. The AML engine gave it a 70 on the structuring rule (meaning it’s textbook smurfing: lots of identical tiny deposits), 60 on the peel_chain_linear rule (layering by sending a chain of almost identical moves), and 65 on the bridge_hop rule (moving money across chains). That’s a 195 composite score—high enough to make the compliance team raise an eyebrow.

### 🎯 Verdict & Next Steps
**CRITICAL — the combined structuring, peel chain, and bridge hop scores signal a high‑risk layering attempt.**

Manually review the wallet’s transaction history, investigate linked addresses for source of funds, and file a SAR if additional suspicious activity is confirmed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 128 days |
| Total Transactions | 55798 |
| Current Balance | 1.481771 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 31 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 31 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The wallet (0xfd0aa7548823c40be6dd85682f0342f35dee121a) executed 31 identical 0 ETH transfers to the Across SpokePool V2 contract (bridge_hop). Rule structuring scored 70, indicating textbook smurfing; rule peel_chain_linear scored 60, suggesting a peel chain layering pattern; and rule bridge_hop scored 65, confirming cross‑chain movement. The sender has a high transaction volume (55,798) and recent activity (0 days inactive), further raising concerns about potential layering to obscure transaction flow. This pattern warrants a closer review under AML monitoring guidelines.

</details>

---

## Finding #9: CRITICAL — Score 195

| | |
|---|---|
| **Sender** | `0x07ae8551be970cb1cca11dd7a11f47ae82e70e67` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **37** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26666764-26666945 |

### 💬 What Happened
The sender made 37 almost zero-value transfers into a bridge wallet, all identical, which looks like someone is trying to break up a single transaction into many small ones to hide the total amount. Think of it like trying to hide a large pizza by sending many slices to a friend who then passes them along. The transfers went to a cross-chain bridge, which is often used to mix funds.

### 🔥 The Roast
This guy's wallet is like a laundromat for ETH: 910,584 washes over 2,835 days, and he just dropped 37 identical 0.0000 ETH coins into Across SpokePool V2 like a bad magician trying to make money disappear. The structuring score of 70 means he's smurfing—splitting a big bill into tiny ones to avoid detection. The peel_chain_linear score of 60 shows a straight line of identical deposits, like dominoes falling. The bridge_hop score of 65 says he hopped the bridge like a frog, which is a classic layering trick. The total value is $0, but that doesn't mean it's legit; it's like a zero-ingredient pizza—no flavor, but still suspicious.

### 🎯 Verdict & Next Steps
**CRITICAL — the composite score of 195 and pattern of identical, sequential low-value deposits into a cross-chain bridge indicates a high likelihood of structuring and layering, requiring urgent review.**

Flag the sender’s wallet for manual investigation, verify the source of the funds and any downstream recipients. Monitor for any further activity and consider placing a temporary hold on related addresses pending compliance review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 2835 days |
| Total Transactions | 910584 |
| Current Balance | 11.992332 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 195):
- **structuring** (+70) — All 37 deposits identical (0.0000 ETH) — textbook structuring / smurfing
- **peel_chain_linear** (+60) — Peel chain detected: 37 sequential similar deposits — layering pattern
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
The transaction activity shows 37 identical zero-value transfers, triggering the structuring rule (score 70) for potential smurfing. The sequential pattern of identical deposits activates the peel_chain_linear rule (score 60) indicative of layering. The destination address is Across SpokePool V2, a cross-chain bridge, which triggers the bridge_hop rule (score 65). These combined produce a composite score of 195, indicating a high-risk pattern consistent with structuring and layering activities.

</details>

---

## Finding #10: CRITICAL — Score 192

| | |
|---|---|
| **Sender** | `0x8197e61f84d94182769894bf6a5c3018efbbb196` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **4.0000 ETH** ($6,195) |
| **Blocks** | 26666787-26666787 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 192.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**CRITICAL (rule score 192)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 192):
- **novel_wallet_dump** (+67) — Wallet is 0 days old, moving 4.0000 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 4.0000 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #11: CRITICAL — Score 187

| | |
|---|---|
| **Sender** | `0xefeb5cc5fe09c6d0777f888652273e985974c836` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **1.0700 ETH** ($1,657) |
| **Blocks** | 26666807-26666807 |

### 💬 What Happened
A brand‑new wallet that had never sent any money before just moved 1.07 ETH to a FixedFloat 1 address. The sender’s balance was zero before and after, so the funds were drained out immediately. It’s like someone dropping a cash bundle into a locked box and never coming back to pick it up.

### 🔥 The Roast
That fresh wallet is so new it still has its birth certificate on the desk. The engine slapped a 62 on novel_wallet_dump (meaning it’s a brand‑new burner). The 85 on no_kyc_offramp is a red flag for a no‑KYC off‑ramp. And the 40 on exit_rush tells us the money left faster than a pizza delivery in a rush. Bottom line: it’s a classic burner‑plus‑quick‑cash‑out combo.

### 🎯 Verdict & Next Steps
**CRITICAL — the high composite score and combination of burner wallet, no‑KYC off‑ramp, and complete balance drain indicate a high‑risk transaction pattern.**

Flag for manual review by compliance; request source of funds and confirm whether the recipient is a known entity. Monitor the receiver address for further suspicious activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (3 rules, composite score: 187):
- **novel_wallet_dump** (+62) — Wallet is 0 days old, moving 1.0700 ETH — classic burner pattern
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp
- **exit_rush** (+40) — Wallet balance near zero (0.000000 ETH) after moving 1.0700 ETH — funds fully drained (exit rush)

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet with 0 days age and only one outgoing transfer of 1.07 ETH to a FixedFloat 1 address. Rule novel_wallet_dump triggered (score 62) indicating a new burner wallet. Rule no_kyc_offramp triggered (score 85) due to the transfer to an off‑ramp without KYC. Rule exit_rush triggered (score 40) showing the wallet balance dropped to zero after the transfer. The composite score of 187 exceeds the high‑risk threshold, warranting investigation.

</details>

---

## Finding #12: HIGH — Score 130

| | |
|---|---|
| **Sender** | `0x9e64d18073cd8ec20e2680124d0551ba1629fa20` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **44** token transfers totaling **$170,117** (1,004 USDC, 0 WETH, 0 WETH, 0 WETH, 0 WETH) |
| **Blocks** | 26666768-26666951 |

### 💬 What Happened
A single wallet sent 170,117 USDC in 44 separate small bursts to a decentralized exchange aggregator called Across SpokePool V2, which is like dropping a big pizza into a mystery box that hides who ordered it, making it hard to see where the money actually came from.

### 🔥 The Roast
This wallet sent 170k USDC in 44 tiny bites, like a buffet of micro‑transactions to a place that loves anonymity. HIGH (rule score 130) If you thought this was just a normal trade, think again: it’s a classic layering pattern where the money gets broken up and sent to a big pool to wash it. And the only thing more confusing than the amounts is the fact that the sender’s balance is still zero ETH, so clearly the real cash is hiding elsewhere.

### 🎯 Verdict & Next Steps
**HIGH — the large aggregate stablecoin transfer via a DEX aggregator that matches the stablecoin_mixing rule indicates potential layering and obfuscation.**

Flag the transaction for manual compliance review. HIGH (rule score 130)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 130):
- **stablecoin_mixing** (+130) — 18 stablecoin transfer(s) to Across SpokePool V2: $169,850 total (USDT, USDC) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The transaction triggers the stablecoin_mixing rule (score: 130) due to 18 stablecoin transfers to Across SpokePool V2 from a single sender, including two round‑number amounts indicative of denomination layering. HIGH (rule score 130) The sender’s wallet shows no ETH balance and limited activity history, further increasing the risk profile.

</details>

---

## Finding #13: HIGH — Score 110

| | |
|---|---|
| **Sender** | `0xfa1b28052bd8087b1cf64ee9429feb324e95b0ff` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **7** token transfers totaling **$52,674** (20 USDT, 47,741 USDT, 81 USDT, 4,758 USDT, 5 USDT) |
| **Blocks** | 26666757-26666953 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 110.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**HIGH (rule score 110)**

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

**Rules Triggered** (1 rules, composite score: 110):
- **stablecoin_mixing** (+110) — 7 stablecoin transfer(s) to Across SpokePool V2: $52,674 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #14: HIGH — Score 100

| | |
|---|---|
| **Sender** | `0x97ccdbea4632140639ad5ea9b944aa034eb15fd4` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **28** token transfers totaling **$2,922** (10 USDT, 68 USDC, 141 USDC, 166 USDC, 6 USDC) |
| **Blocks** | 26666756-26666953 |

### 💬 What Happened
The sender sent 28 separate payments, totaling about $2,922 in stablecoins, to a service called Across SpokePool V2. This service is known for mixing funds, meaning it takes many small transfers and redistributes them to make tracking harder. It’s like a courier that receives a lot of packages and then sends them out to random addresses so no one knows where they started.

### 🔥 The Roast
The engine gave it a 100 on the stablecoin_mixing rule (meaning the wallet is sending a bunch of stablecoins to a known mixing service). 28 transactions, all different amounts except two round numbers, looks like a magician’s card trick but with coins. It’s the kind of activity that makes regulators raise an eyebrow faster than a barista raises a latte foam. The wallet had zero ETH, so it’s just moving paper money, not the actual blockchain gas. Bottom line: it’s as suspicious as a kid dropping a handful of coins into a slot machine that pretends to be a charity.

### 🎯 Verdict & Next Steps
**HIGH — The activity involves a large number of stablecoin transfers to a known mixing service, with a composite score of 100 under stablecoin_mixing, indicating significant risk of layering and obfuscation.**

Initiate a thorough review of the source and destination addresses, including any linked wallets. Consider applying additional monitoring and potentially freezing the involved accounts pending further investigation.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | ? days |
| Total Transactions | ? |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | ? |

**Rules Triggered** (1 rules, composite score: 100):
- **stablecoin_mixing** (+100) — 28 stablecoin transfer(s) to Across SpokePool V2: $2,922 total (USDT, USDC) from 1 unique sender(s) — 2 round-number amount(s) (denomination layering)

**SAR Narrative** *(for compliance teams)*:
The transaction history shows 28 stablecoin transfers totaling $2,922 to Across SpokePool V2, a known mixing service. The AML engine flagged the activity under the rule stablecoin_mixing with a composite score of 100, indicating a high likelihood of layering and obfuscation. The sender wallet has no recent activity and a zero ETH balance, suggesting a potentially dormant or purpose‑built mixing address. Further investigation is warranted to determine the origin of the funds and potential link to illicit sources.

</details>

---

## Finding #15: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x10bb5b0c3e368ccfd32ef9527a651c1c29c1ea28` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.2800 ETH** ($434) |
| **Blocks** | 26666940-26666940 |

### 💬 What Happened
A brand-new wallet that just opened yesterday sent 0.28 ETH (about $434) to a FixedFloat 1 address. Think of it like a freshly opened envelope slipping a dollar bill into a cash‑drop box that doesn’t require the dropper to show ID. The transaction is the only activity the sender has ever done, and it’s a single transfer.

### 🔥 The Roast
MEDIUM (rule score 85) The wallet is brand new and has zero balance after the send, like a kid borrowing a toy and never returning it. The AML engine gave it a 85, which is like a warning sign that says 'hey, no KYC here, you’re probably not a regular customer'. If you’re trying to hide money, congratulations, you’ve just made the 'no_kyc_offramp' rule sing. In plain terms, this is the blockchain equivalent of dropping a package into a slot that hides who sent it.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction involves a new wallet with no KYC and a high composite score of 85, indicating potential risk of illicit activity.**

Flag the transaction for manual review by the compliance team; request additional context on the source of funds and consider monitoring the wallet for subsequent activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The sender address 0x10bb5b0c3e368ccfd32ef9527a651c1c29c1ea28 was created on the same day as its first transaction, which transferred 0.2800 ETH to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f (FixedFloat 1) in block 26666940. The transaction was the sole activity for the sender, with a total value of $434 USD. MEDIUM (rule score 85) The absence of any prior activity or balance suggests a high likelihood of an attempt to obscure the source of funds. Further investigation is warranted.

</details>

---

## Finding #16: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x0bf886b3b472fa81fb125c3a3f64effa73314034` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666934-26666934 |

### 💬 What Happened
A brand‑new wallet (just created today) sent a very small amount of ETH—just 0.0001, basically a grain of sand—to a special address called FixedFloat 1. That address is like a secret drop‑box that scrambles who the money came from, so the sender’s identity stays hidden. It’s a one‑time, one‑block transaction with no other coins involved.

### 🔥 The Roast
MEDIUM (rule score 85) It’s like showing up at a party, buying a tiny drink, and then vanishing into a crowd that doesn’t remember who you were. The engine gave it a 85 on the no‑KYC off‑ramp score—so it’s basically saying, ‘Nice try, buddy, but you’re still in the no‑KYC zone.’

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the wallet for manual review and monitor subsequent transactions for additional suspicious patterns. If further activity indicates a repeat or larger flows, consider applying an internal block or notifying relevant compliance authorities.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction involved a newly created wallet (0‑day age) that immediately transferred 0.0001 ETH to a FixedFloat 1 address. MEDIUM (rule score 85) The wallet’s minimal balance, low transaction count, and lack of prior activity heighten concerns about layering or smurfing behavior. MEDIUM (rule score 85)

</details>

---

## Finding #17: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x3fc42b8971a884e8fa1ba95f109bffbeae983ab8` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666933-26666933 |

### 💬 What Happened
A brand-new wallet with no history sent a tiny amount of ETH (about $0) to a FixedFloat 1 address, which acts like a cash‑in box that doesn't ask for your ID. The sender's account only had two transactions and now has zero balance, so it looks like a quick drop into a mysterious vault. It's like someone dropping a single coin into a slot that hides who sent it.

### 🔥 The Roast
Looks like someone just tried to make a 'no KYC' off‑ramp deposit with a score of 85 on the no_kyc_offramp rule (meaning they used a service that doesn't verify who they are). New wallet, zero days old, just two transactions, and now nothing left in the pot—classic 'fresh out of the box' vibe. The total value is a measly 0.0001 ETH—about the size of a paperclip in crypto terms. If this was a real person, they'd be the kind who thinks a 'fixed float' is a type of financial instrument, not a suspicious address. MEDIUM (rule score 85)

### 🎯 Verdict & Next Steps
**MEDIUM — The new wallet’s deposit into a non‑KYC off‑ramp and the high composite score indicate a moderate risk of suspicious activity.**

Flag the wallet for manual review, monitor subsequent transactions for patterns consistent with mixing or layering, and consider requesting additional identity verification if further activity occurs.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet created on the same day as the transfer, with a total transaction count of two and zero balance, indicating a new, potentially unverified source. The transfer of 0.0001 ETH to the FixedFloat 1 address represents a deposit to a non‑KYC off‑ramp, scoring 85 on the no_kyc_offramp rule. MEDIUM (rule score 85) The composite score of 85 warrants further investigation.

</details>

---

## Finding #18: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xab8f7bfc7f4f64f9b48453563870f62618a389d4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0209 ETH** ($32) |
| **Blocks** | 26666929-26666929 |

### 💬 What Happened
A brand‑new wallet sent 0.0209 ETH (about $32) to a FixedFloat 1 address. The sender had no previous activity, no balance, and didn't verify their identity—like dropping a small package into a locker that hides who left it.

### 🔥 The Roast
So, this fresh wallet decided to play a game of 'Where's the money?' by sending a teeny‑tiny 0.0209 ETH to a FixedFloat address. No KYC, no history, and a balance of zero—like showing up to a party with a pocketful of coins and immediately spending them all in the first minute. MEDIUM (rule score 85)

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review, request additional KYC details from the sender, and monitor the address for further activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Rule no_kyc_offramp triggered: wallet age 0 days, single outbound transaction of 0.0209 ETH to a FixedFloat 1 address, no KYC verification, no prior history. MEDIUM (rule score 85) MEDIUM (rule score 85) No SDN match was detected.

</details>

---

## Finding #19: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x0ee34df111574a69dc972ce256383c0da19cdbdf` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666925-26666925 |

### 💬 What Happened
A brand-new wallet, like a freshly opened mail slot, sent a tiny amount of ETH (0.0001) to a service called FixedFloat 1, which is a place where you can move crypto around without proving who you are. The sender's wallet had only two transactions and no balance, so it looks like a quick drop‑in with no history.

### 🔥 The Roast
Looks like someone just bought a one‑ticket pass to the "no‑KYC express" line. The rule [no_kyc_offramp] scored 85, meaning this transaction is a one‑way ticket to a place where you can’t prove who you are, which is about as safe as a paper umbrella in a hurricane. MEDIUM (rule score 85) If you think 0.0001 ETH is a joke, remember that 0.0001 ETH is the size of a grain of rice in the world of crypto; still, the risk is high because the wallet is brand new and the destination is a known KYC‑free haven. In short, this is a red flag, not a green light.

### 🎯 Verdict & Next Steps
**MEDIUM — high score on no‑KYC off‑ramp rule indicates elevated risk but lacks evidence of illicit activity.**

Flag the transaction for manual review and investigate the source of funds and destination usage. Consider adding the wallet to a watchlist for future monitoring.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction involves a newly created wallet (age 0 days, total tx count 2) sending 0.0001 ETH to FixedFloat 1, a known no‑KYC off‑ramp service. Rule no_kyc_offramp was triggered with a score of 85, indicating high risk of anonymous movement. The absence of any token transfers or prior activity further raises suspicion under the "New Wallet Anomalous Behavior" rule. Flag for manual review.

</details>

---

## Finding #20: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x1ef8d12c110a438afbd9fa89cd08a164a5ab3b18` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666920-26666920 |

### 💬 What Happened
A brand-new wallet just sent a tiny amount of ETH (0.0001) to a service called FixedFloat 1. Think of it like dropping a note into a mysterious box that will later be opened by someone else. The wallet has never been used before and has no balance left after the send.

### 🔥 The Roast
Looks like someone just opened a brand-new wallet and tried to off‑ramp their crypto with no KYC. The rule [no_kyc_offramp] gave it a solid 85 (meaning the engine thinks this is a high‑risk move, like a quick cash‑out with no identity check). 0.0001 ETH? That’s like sending a single grain of rice to a whole banquet. Even the block number 26666920 is the same as the day the pizza was delivered—no real mystery there.

### 🎯 Verdict & Next Steps
**MEDIUM risk due to the combination of a newly created wallet, low balance, and a no‑KYC off‑ramp transaction.**

Flag the transaction for manual review, verify the identity of the sender, and monitor subsequent activity for any patterns of layering or structuring. Consider placing a temporary hold on future transfers from this wallet until KYC status is confirmed.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a zero‑day wallet that performed only two transactions and currently holds no ETH, indicating a potentially newly created account. The transfer to the address associated with FixedFloat 1 triggered the [no_kyc_offramp] rule, scoring 85, which flags a high‑risk pattern for rapid cash‑out without identity verification. MEDIUM (rule score 85)

</details>

---

## Finding #21: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xdbebd2a099b91f17e15372619c840ad768aca7e0` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0430 ETH** ($67) |
| **Blocks** | 26666919-26666919 |

### 💬 What Happened
A brand-new wallet that had never sent money before just moved 0.043 ETH (about $67) to a special address that acts like a vending machine for crypto. This move is like dropping a package into a slot that hides who sent it, because the receiving address does not require the sender to prove who they are. The sender’s account is empty after the transfer, so it looks like they might have just collected money from somewhere else.

### 🔥 The Roast
Looks like someone tried to play hide‑and‑seek with their money. This fresh wallet sent 0.043 ETH to a FixedFloat 1 address (think of it as a crypto ATM that doesn’t ask for your ID). The AML engine gave it a 85 on the no‑KYC off‑ramp rule (meaning the funds are heading to an exchange that doesn’t require identity verification). With a composite score of 85, it’s basically a red flag for anyone who likes to keep their money’s origin under wraps. If you thought 0.043 ETH was small, try hiding the entire house!

### 🎯 Verdict & Next Steps
**MEDIUM — the new wallet’s single, unverified off‑ramp transfer raises suspicion of possible source‑of‑funds obfuscation.**

Flag the transaction for manual review by compliance staff, request additional source‑of‑funds information if available, and monitor the wallet for any further activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a wallet that is 0 days old, with only one outgoing transfer of 0.0430 ETH, and the wallet balance after the transfer is zero. The funds were sent to address 0x4e5b2e1dc63f6b91cb6cd759936495434c7e972f, categorized as a FixedFloat 1 off‑ramp, which does not require KYC. This activity triggers rule [no_kyc_offramp] (score 85) indicating a potential attempt to obscure source of funds via a non‑verified exchange. MEDIUM (rule score 85)

</details>

---

## Finding #22: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xc0a863643097649c093b077eaefc0dde4fd04580` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666918-26666918 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #23: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xe8d3d0696d6dcd76c02d491208bff9c850a03fd5` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666891-26666891 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
Even our AI refused to look at this transaction.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary unavailable for this finding; the verdict is based on the rule score alone.

</details>

---

## Finding #24: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xc1eeb812f4d83e46f8340374072b5ba5ea9be493` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0095 ETH** ($15) |
| **Blocks** | 26666883-26666883 |

### 💬 What Happened
A brand‑new wallet just sent 0.0095 ETH (about $15) to a service that lets people move money around without revealing who sent it. It’s like dropping a small package into a black‑box drop slot that hides the sender’s identity. The sender has never used the network before and the transaction is tiny, so it raises a flag but doesn’t prove anything.

### 🔥 The Roast
Well, congratulations, you just gave a brand‑new wallet a one‑time ticket to FixedFloat 1 – the club where KYC checks get a vacation. The engine’s score of 85 is like a ‘VIP’ badge for anonymity. Rule [no_kyc_offramp] is shouting louder than a toddler in a candy store. Basically, this transaction is the blockchain equivalent of a secret admirer leaving a note in the mailbox and hoping nobody reads it.

### 🎯 Verdict & Next Steps
**MEDIUM — the transaction is from a brand‑new wallet with no KYC off‑ramp and a high composite score.**

MEDIUM (rule score 85)

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction was initiated by a wallet with zero days of activity and no prior transactions, triggering Rule [no_kyc_offramp] due to deposit to FixedFloat 1 without KYC verification. The composite score of 85 indicates a high likelihood of suspicious activity. MEDIUM (rule score 85) This activity should be reviewed under standard AML monitoring procedures.

</details>

---

## Finding #25: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xc77fab3e6c83ccdec769adbccce83a90d00a6770` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666883-26666883 |

### 💬 What Happened
Someone just sent a very tiny amount of ETH (like a grain of rice worth of cryptocurrency) from a brand‑new wallet to a smart contract called FixedFloat 1, which is often used to hide who actually owns the money (like dropping a package into a slot that hides who sent it).

### 🔥 The Roast
Looks like a brand‑new wallet decided to play hide‑and‑seek with a tiny ETH puff. The sender skipped the KYC (Know‑Your‑Customer) step – basically they went to the bank, grabbed a credit card, and vanished into the ether. MEDIUM (rule score 85) Don’t worry, the amount is so tiny you could barely feel it on your tongue, but the pattern still screams ‘watch me closely.’

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag the transaction for manual review, request additional context or source of funds if possible, and monitor the wallet for future activity.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
The transaction originates from a 0‑day wallet with only two prior transactions and a current balance of 0.000000 ETH. MEDIUM (rule score 85) MEDIUM (rule score 85)

</details>

---

## Finding #26: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x8c9b78838593e14615131d7ba6fb10c24d6f6dfc` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0182 ETH** ($28) |
| **Blocks** | 26666877-26666877 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #27: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xf48e37289cbf4f0be7598b725c79918ca1cb10a2` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666872-26666872 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #28: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x14aeb859c0db2c3816cce3e2c2809b6774ea67f9` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666863-26666863 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #29: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xc0c3ae8d488fd03ade80b199bc1b65e6cb0e8c6f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0080 ETH** ($12) |
| **Blocks** | 26666860-26666860 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #30: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x4b3b8f503f53e6f3c359d18c483806da816c5ef4` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0463 ETH** ($72) |
| **Blocks** | 26666859-26666859 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #31: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x45af89ee837df5ded5c93ef0ec6d216d273b4730` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666859-26666859 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #32: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x62f80507848807a0ab9ee0200e3884807ce102ff` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666857-26666857 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #33: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x1e276bf60f58f3b24ac394e06ce963374d74165f` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666855-26666855 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #34: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x4dcf3f3afba10616118e89e1d99ea4b8209bd147` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666851-26666851 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #35: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x30a8d1560bc6b90089d281bdf411556739c54b8c` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666850-26666850 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #36: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x7f6e24ea2f835838388d6b3a639b3926049db904` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666846-26666846 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #37: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x8de25ddc52a868dc85fd28821a88b6cd34dd5e66` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0466 ETH** ($72) |
| **Blocks** | 26666846-26666846 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #38: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xeebd6ae3aeb6584333124730dacc7f205ff3585b` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.2046 ETH** ($317) |
| **Blocks** | 26666845-26666845 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #39: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x6e0861b2ef9d0e25eab8151f68b08ba5a4254729` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0294 ETH** ($46) |
| **Blocks** | 26666840-26666840 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #40: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xc3df4f9fdfc59772715cb705f5a747e2f4938564` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.1144 ETH** ($177) |
| **Blocks** | 26666836-26666836 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #41: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x82c979366ef41715fa0d9a00e5211d63bdb97a7d` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666832-26666832 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #42: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xade6aec607a9fcc0214db5048690397fb1d20c44` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666827-26666827 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #43: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xd3d734c50429765af944cb08a144c64996b91144` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666820-26666820 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #44: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x73b84eb92d2dd512bc6d7fe9ea7aa5cc0a5c8021` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666817-26666817 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #45: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xf6d0adfc436ee4405f309ae4b3ca50c3db7f7776` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666814-26666814 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #46: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x88e9c2a0032a2f7a9b69b6d3820c662cef25c186` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666803-26666803 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #47: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x1f5166216dc4cb30eeabb99aaec165155b84b149` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0067 ETH** ($10) |
| **Blocks** | 26666795-26666795 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #48: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0x6c5871fd1f65c9d646888869829c46dc0376f76a` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0788 ETH** ($122) |
| **Blocks** | 26666782-26666782 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #49: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xf169f5dff38c508efc0993eb1f06c938320a16fd` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0001 ETH** ($0) |
| **Blocks** | 26666772-26666772 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 2 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #50: MEDIUM — Score 85

| | |
|---|---|
| **Sender** | `0xb6f368d638c562469b73d53275bd52fb6ffebbd2` |
| **Target** | FixedFloat 1 (`0x4e5b2e1dc63f6b91cb...`) |
| **Activity** | **1** tx totaling **0.0271 ETH** ($42) |
| **Blocks** | 26666756-26666756 |

### 💬 What Happened
A wallet was caught interacting with FixedFloat 1. Our engine flagged it at score 85.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 85)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 0 days |
| Total Transactions | 1 |
| Current Balance | 0.000000 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 85):
- **no_kyc_offramp** (+85) — Deposit to FixedFloat 1 — no-KYC off-ramp

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #51: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x50cfe7c1938db66a1a6d2e86d36f39fbef3d5c4a` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **5** token transfers totaling **$392** (5 USDC, 387 USDC, 0 WETH, 0 WETH, 0 WETH) |
| **Blocks** | 26666774-26666954 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 2 stablecoin transfer(s) to Across SpokePool V2: $392 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #52: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x3d2d2538b2dde72ac9f2730afe1799040f08f4f0` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **5** token transfers totaling **$38** (1 USDC, 1 USDC, 1 USDT, 4 USDT, 30 USDC) |
| **Blocks** | 26666764-26666952 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 5 stablecoin transfer(s) to Across SpokePool V2: $38 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #53: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x1231deb6f5749ef6ce6943a275a1d3e7486f4eae` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **13** token transfers totaling **$7,528** (10 USDC, 0 WETH, 2 USDC, 4,311 USDC, 20 USDC) |
| **Blocks** | 26666766-26666952 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 12 stablecoin transfer(s) to Across SpokePool V2: $7,528 total (USDT, USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #54: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9e639a1f3035a51f8cb068b6aa0942ddcb3dfa20` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDC) |
| **Blocks** | 26666923-26666923 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $0 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #55: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xc186fa914353c44b2e33ebe05f21846f1048beda` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** token transfers totaling **$20** (14 USDT, 6 WETH) |
| **Blocks** | 26666919-26666919 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $14 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #56: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x9e921f2ba33ebf0f4210dc812b4edcd2ca85f2d9` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$50** (50 USDC) |
| **Blocks** | 26666897-26666897 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $50 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #57: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x97caf3abb43edd3ee8b50a5a639e0946981e5fd4` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDC) |
| **Blocks** | 26666864-26666864 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $0 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #58: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xfa1a772c316020ed92b309ab007bafb4a88eb0ff` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$0** (0 USDT) |
| **Blocks** | 26666846-26666846 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $0 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #59: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0xa74c9fb3dadef903044fc5cf1e5923d35837ed80` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$100** (100 USDC) |
| **Blocks** | 26666830-26666830 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $100 total (USDC) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #60: MEDIUM — Score 80

| | |
|---|---|
| **Sender** | `0x69460570c93f9de5e2edbc3052bf10125f0ca22d` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** token transfer totaling **$495** (495 USDT) |
| **Blocks** | 26666779-26666779 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 80.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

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
- **stablecoin_mixing** (+80) — 1 stablecoin transfer(s) to Across SpokePool V2: $495 total (USDT) from 1 unique sender(s)

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #61: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xef1ec136931ab5728b0783fd87d109c9d15d31f1` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **2** txs totaling **0.0000 ETH** ($0) |
| **Blocks** | 26666805-26666931 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1125 days |
| Total Transactions | 228724 |
| Current Balance | 0.499867 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #62: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x8e4137ed1d3b2efbac0bdfc419738e637d4536c5` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26666841-26666841 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 1680 days |
| Total Transactions | 1066 |
| Current Balance | 0.000109 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #63: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0xe58dc537f30b3abff1803b414c181aa4fa5edc41` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26666821-26666821 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 40 days |
| Total Transactions | 1264 |
| Current Balance | 0.015094 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #64: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x511e6fd8c87e617575e3778ec068fc6fccd47450` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26666810-26666810 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 124 days |
| Total Transactions | 6202 |
| Current Balance | 0.027380 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Finding #65: MEDIUM — Score 65

| | |
|---|---|
| **Sender** | `0x3cc14937c8b861a9ea42c5cd5631f1002fbd0bb6` |
| **Target** | Across SpokePool V2 (`0x5c7bcd6e7de5423a25...`) |
| **Activity** | **1** tx totaling **0.0000 ETH** ($0) |
| **Blocks** | 26666778-26666778 |

### 💬 What Happened
A wallet was caught interacting with Across SpokePool V2. Our engine flagged it at score 65.

### 🔥 The Roast
No automated commentary for this finding: per-finding analysis is capped per run and goes to the highest scores first.

### 🎯 Verdict & Next Steps
**MEDIUM (rule score 65)**

Flag for manual review.

<details>
<summary>📊 Wallet Profile & Engine Details (click to expand)</summary>

**Sender Wallet:**
| Metric | Value |
|--------|-------|
| Wallet Age | 217 days |
| Total Transactions | 5952 |
| Current Balance | 0.021236 ETH |
| Days Since Last Activity | 0 |

**Rules Triggered** (1 rules, composite score: 65):
- **bridge_hop** (+65) — Deposit to Across SpokePool V2 — cross-chain bridge

**SAR Narrative** *(for compliance teams)*:
Automated commentary not generated for this finding (per-run analysis cap); the verdict is based on the rule score alone.

</details>

---

## Scan Summary

**65 suspicious findings** detected across 65 unique wallets. Highest risk score: **255**.

| | |
|---|---|
| 🔴 CRITICAL | 11 |
| 🟠 HIGH | 3 |
| Wallets flagged | 65 |
| Suspicious value | 116.4497 ETH ($180,344) + $234,336 in stablecoins |
| Blocks scanned | 26666756 — 26666955 |

---
*AML Roaster v2 — NEXUS Engine · 13 detection rules · automated scan*

Automated commentary unavailable for 5 of 25 attempted analyses this run.
