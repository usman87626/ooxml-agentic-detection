# Evaluation report — `v3`

- Models: analysis=`gpt-4o-mini`, aggregator=`gpt-4o-mini`
- RNA policy: **positive** (REQUIRE_NETWORK_ANALYSIS handling)
- Samples scored (classification): 284 (142 clean / 142 malicious)
- Economics (latency/tokens/cost) computed over 283 samples (1 excluded: LLM calls did not complete → retry/backoff would distort timing)

## Confusion matrix

| | Pred + (mal) | Pred − (clean) |
|---|---|---|
| **Actual malicious** | TP = 127 | FN = 15 |
| **Actual clean** | FP = 7 | TN = 135 |
## Classification metrics

| Metric | Value |
|---|---|
| accuracy | 0.9225 |
| precision | 0.9478 |
| recall_tpr | 0.8944 |
| specificity_tnr | 0.9507 |
| fpr | 0.0493 |
| f1 | 0.9203 |
| balanced_accuracy | 0.9225 |
| roc_auc_riskscore | 0.9285 |

## Latency, tokens & cost (paper Results material)

| Quantity | Mean | Median | Min | Max | Total |
|---|---|---|---|---|---|
| End-to-end (ms) | 6099.8035 | 4878.74 | 3105.77 | 119645.61 | — |
| LLM reasoning (ms) | 5962.0345 | 4767.05 | 3050.33 | 119436.72 | — |
| Total tokens | 4726.1519 | 4110 | 2526 | 26470 | 1337501 |
| Cost (USD) | 0.00087 | 0.0008 | 0.0005 | 0.0076 | 0.2462 |

- **Avg tokens/sample:** 4726.2  ·  **Avg $/sample:** 0.00087  ·  **$/1000 samples:** 0.8699
- **Avg end-to-end:** 6.1 s  ·  LLM calls/sample: 2.1307

## Per-run totals (headline for the paper)

| Quantity | Value |
|---|---|
| Samples scored | 283 |
| **Total cost (USD)** | **$0.246183** |
| Avg cost / sample (USD) | $0.00087 |
| Total LLM tokens | 1,337,501 (prompt 1,236,262 / completion 101,239) |
| Avg tokens / sample | 4726.2 |
| Wall-clock for run (s) | 1985.93 |
| Avg end-to-end / sample (s) | 6.1 |
| Throughput (docs/min) | 8.55 |
| Projected cost / 1,000 docs (USD) | $0.8699 |
| Projected cost / 1,000,000 docs (USD) | $869.9 |

## Per-stage token & cost (whole run)

| Stage | Calls | Prompt tok | Completion tok | Total tok | Cost (USD) |
|---|---|---|---|---|---|
| intent | 256 | 343,070 | 12,357 | 355,427 | $0.058875 |
| macro | 64 | 212,569 | 4,327 | 216,896 | $0.034482 |
| aggregator | 283 | 680,623 | 84,555 | 765,178 | $0.152826 |

## Baseline comparison (fill base-paper column from Heß & Graffi 2025)

| Metric | This run | Base paper (single-LLM) |
|---|---|---|
| Samples | 284 | 25 |
| F1 | 0.9203 | 0.929 |
| Precision | 0.9478 | ~0.93 |
| Recall | 0.8944 | ~0.93 |
| Avg latency / doc (s) | 6.1 | 5–9 |
| Avg cost / doc (USD) | 0.00087 | 0.19 |
| Total run cost (USD) | 0.246183 | ~53.96 (est. @ $0.19/doc) |

## Verdict distribution

- CLEAN: 150
- SUSPICIOUS: 90
- MALICIOUS: 44

## Deterministic floor influence
- Verdicts changed/justified by floor: 2 (0.7% of scored)

## Signal firing on true positives

- has_macros: 64
- obfuscation_detected: 57
- template_injection_detected: 34
- has_dangerous_activex: 5
- macroless_attacks_detected: 4
- xlm_detected: 2
- dde_detected: 1

## Missed malicious (false negatives): 15

- 0fba081a041620c29f47805a53d21b06fbd45602e919ea9faf4932d384307e32.xlsx (risk 10, signals: none)
- 30dd7640f02734a767711193cff12b0de100a15180661ed64b7f5e6c8a7325a2.xlsx (risk 5, signals: none)
- 4cce78237c2dd903e6f277f50753aeb2f63e1f856722b5a379a81e306af3ae71.xlsx (risk 5, signals: none)
- 59e868574332d2aae75eef795596950f4c27d5b782b1a83853e66663077050ea.xlsx (risk 5, signals: none)
- 5c8de7c3ff4d9ad542fe30c13e84cfe205122faefb6427cf7323298eb47ab0d3.xlsx (risk 5, signals: none)
- 6940e671332dc30c524c8d856f980a7dc52c08121a54213599a3540d47a82785.pptx (risk 5, signals: none)
- 6eb0c244dd286ae14af2f201e66ff971d8ad21135e2d619751e3755d606eb748.xlsx (risk 1, signals: none)
- 82a6bc0c91753e50d86d70e628559aa98d59ce8d18a54c0096dc4d61570c7313.xlsx (risk 5, signals: none)
- 92779228416f0dce42fd4e3d1ead5cfaecf563694391c01f421c53edd773b72e.pptx (risk 5, signals: none)
- a3e22155f561785a485206de87c68b4a1b15e2103202f0269fb6ac3f0cb661ea.xlsx (risk 5, signals: none)
- b291f17e5402645975b43f5c77bccfe4086521a8692a03416155b67d6c681c2d.xlsx (risk 5, signals: none)
- d7f87f322803a94fe4e9e14cd5d01204ad361b4e5466217194650620fc506cc2.pptx (risk 5, signals: none)
- dd5084a5b4c7e9853eff014ba9fd15ed00493372ec41181a3e5a169be080597a.xlsx (risk 1, signals: none)
- f7824521fa09069c426fb84f0a96ec7f070defa691c5699e2f265e5151d5a458.xlsx (risk 5, signals: none)
- f816fa23310189511527310951896f19f9b4496994b5e7e40df9f9f8e661bc0e.xlsx (risk 5, signals: none)

## Per doc-type

| Doc type | TP | FN | FP | TN |
|---|---|---|---|---|
| Excel Macro-Enabled Workbook (OOXML) | 55 | 0 | 0 | 1 |
| Excel Workbook (OOXML) | 13 | 12 | 0 | 6 |
| PowerPoint Presentation (OOXML) | 3 | 3 | 0 | 57 |
| Word Document (OOXML) | 56 | 0 | 7 | 71 |
