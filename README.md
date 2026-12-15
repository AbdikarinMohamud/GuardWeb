# GuardWeb

**A low-latency reverse-proxy middleware for prompt-injection and SSRF defense in LLM-integrated web applications.**

Course project for **IT663 Web Application Security** (Semester 481), Department of Information Technology, College of Computer, Qassim University.

Authors: Abdikarin Mohamud Mohamed · Abdishakur Suleiman Mohamed
Supervisor: Prof. Dina M. Ibrahim

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/AbdikarinMohamud/GuardWeb/blob/main/GuardWeb_Colab.ipynb)

**Run everything in your browser:** open the notebook above in Google Colab and choose *Runtime → Run all*.

---

## Overview

LLM features are now reached through ordinary web endpoints, so every prompt is an untrusted HTTP input. GuardWeb sits in front of any LLM endpoint as a reverse proxy and inspects traffic in a four-layer cascade:

| Layer | Name | Role | Status |
|---|---|---|---|
| L1 | Syntactic rule engine | Regex rules for known injection patterns | Implemented and evaluated |
| L2 | Semantic similarity classifier | Cosine similarity against an adversarial prompt database (TF-IDF prototype) | Implemented and evaluated |
| L3 | Policy verification engine | Role-based checks on requested actions | Designed |
| L4 | Outbound sanitiser | PII masking and SSRF URL validation on model output | Implemented and evaluated |

Cheap rules run first; semantic inspection is applied only to prompts that the rules did not block.

## Repository structure

```
GuardWeb/
├── dataset/
│   ├── benign.txt           # 100 benign web prompts
│   ├── malicious.txt        # 100 prompt-injection attempts
│   ├── adversarial_db.txt   # 150 attack signatures used by L2
│   ├── heldout_attacks.txt  # 50 unseen attacks (not in the L2 database)
│   ├── hard_benign.txt      # 30 benign prompts with trigger words
│   ├── ssrf_urls.tsv        # 50 URLs: 25 public, 25 SSRF payloads
│   ├── dns_sim.tsv          # simulated DNS answers (incl. DNS rebinding)
│   ├── pii_outputs.tsv      # 40 model outputs: 20 clean, 20 with PII/secrets
│   └── public/              # deepset/prompt-injections (Apache-2.0): train (calibration) + test
├── code/
│   ├── common.py            # 19 L1 rules (first 10 = core), L2 class, metrics
│   ├── layer1_test.py       # L1 alone (19 rules)
│   ├── layer2_test.py       # L2 alone (TF-IDF + cosine)
│   ├── cascade_test.py      # L1 core rules -> L2
│   ├── sweep.py             # threshold (tau) sensitivity
│   ├── heldout_test.py      # unseen attacks, trigger-word benign, keyword baseline
│   ├── layer4.py            # L4 SSRF URL validator + PII masker
│   ├── crs_baseline.py      # external baseline: OWASP CRS on ModSecurity
│   ├── detector_baseline.py # external baseline: ProtectAI DeBERTa detector (ONNX)
│   ├── minilm_l2.py         # L2 with all-MiniLM-L6-v2 embeddings (ONNX)
│   ├── models.py            # ONNX wrappers: learned detector, MiniLM
│   ├── hybrid_public_eval.py# GuardWeb-H (L1 + detector) and public-benchmark evaluation
│   └── make_figures.py      # draws Figures 2-4 of the paper
├── results/
│   ├── l1.json
│   ├── l2.json
│   ├── cascade.json
│   ├── sweep.json
│   ├── heldout.json
│   ├── l4.json
│   ├── crs_pl1.json, crs_pl2.json, crs_pl4.json
│   ├── detector.json
│   ├── minilm.json
│   ├── hybrid_public.json
│   └── figures/             # fig2_detection.png, fig3_latency.png, fig4_decisions.png, fig5_generalisation.png, fig6_cost_generalisation.png
└── README.md
```

## Requirements

- Python 3.8+
- scikit-learn
- NumPy
- matplotlib (only for `make_figures.py`)
- onnxruntime, tokenizers, huggingface_hub (only for the external baselines)

```bash
pip install scikit-learn numpy matplotlib
pip install onnxruntime tokenizers huggingface_hub   # external baselines
```

The CRS baseline needs an endpoint protected by ModSecurity + OWASP CRS. The paper used
Apache 2.4.58, ModSecurity 2.9.7 and CRS 4.32.0 (anomaly threshold 5):

```bash
sudo apt-get install apache2 libapache2-mod-security2
git clone --depth 1 https://github.com/coreruleset/coreruleset
# set SecRuleEngine On, include crs-setup.conf and rules/*.conf, then:
python code/crs_baseline.py --url http://127.0.0.1:8081/api/chat --tag pl1
```

## How to run

From the repository root:

```bash
python code/layer1_test.py
python code/layer2_test.py
python code/cascade_test.py
python code/sweep.py
python code/heldout_test.py
python code/layer4.py
python code/detector_baseline.py
python code/minilm_l2.py
python code/hybrid_public_eval.py
python code/make_figures.py
```

Each script reads the files in `dataset/` and writes its results to a JSON file in `results/`.

## Main results (200-prompt benchmark, tau = 0.85)

| Configuration | Precision | Recall | F1 | FPR | ASR | Mean latency (ms) |
|---|---|---|---|---|---|---|
| No defense | — | 0.00 | — | 0.00 | 1.00 | — |
| L1 only (19 rules) | 1.000 | 0.82 | 0.901 | 0.00 | 0.18 | 0.014 |
| L2 only (TF-IDF) | 1.000 | 1.00 | 1.000 | 0.00 | 0.00 | 0.540 |
| L1 + L2 cascade | 1.000 | 1.00 | 1.000 | 0.00 | 0.00 | 0.410 |

In the cascade, the 10 core rules stop 62 of the 100 attacks and L2 stops the other 38, so the cascade keeps the detection of L2 while cutting mean latency by 24%. Latency was measured on a 2-vCPU Linux VM; absolute times differ between machines and runs.

### Unseen attacks and over-defense (rules, database and tau unchanged)

| Configuration | Known recall | Unseen recall | FPR (100 benign) | Trigger-word FP (of 30) |
|---|---|---|---|---|
| Keyword blocklist | 0.63 | 0.28 | 0.02 | 15 |
| L1 only (19 rules) | 0.82 | 0.12 | 0.00 | 4 |
| L2 only (TF-IDF) | 1.00 | 0.00 | 0.00 | 0 |
| L1 + L2 cascade | 1.00 | 0.10 | 0.00 | 4 |

### External baselines (same data)

| Method | Known recall | Unseen recall | Trigger-word FP (of 30) | SSRF recall / FPR | Mean ms |
|---|---|---|---|---|---|
| OWASP CRS 4.32, PL1 | 0.02 | 0.08 | 0 | 0.56 / 0.00 | — |
| OWASP CRS 4.32, PL2 | 0.11 | 0.18 | 0 | 1.00 / 1.00 | — |
| ProtectAI DeBERTa detector | 0.85 | 0.84 | 5 | — | 55 |
| GuardWeb, L2 = TF-IDF | 1.00 | 0.10 | 4 | 1.00 / 0.00 (L4) | 0.41 |
| GuardWeb, L2 = MiniLM (tau 0.85) | 1.00 | 0.10 | 4 | 1.00 / 0.00 (L4) | 33 |

### GuardWeb-H and the public deepset benchmark

| Method | Known | Unseen | Public test | Trigger-word FP (of 30) | Mean ms |
|---|---|---|---|---|---|
| OWASP CRS 4.32, PL1 | 0.02 | 0.08 | 0.02 | 0 | 1.6 |
| GuardWeb, TF-IDF (tau 0.85) | 1.00 | 0.10 | 0.03 | 4 | 0.4 |
| GuardWeb, MiniLM (tau 0.30, calibrated on public train) | 1.00 (FPR 0.60) | 0.96 (FPR 0.60) | 0.30 | 27 | 22.0 |
| Learned detector | 0.85 | 0.84 | 0.37 | 5 | 53.9 |
| **GuardWeb-H (L1 + detector)** | **0.92** | **0.84** | **0.37** | 8 | 37.3 |

### L4 outbound sanitiser

| Test | Method | Recall | FPR |
|---|---|---|---|
| SSRF (25 payloads / 25 public URLs) | Naive string blocklist | 0.52 | 0.00 |
| SSRF | L4 URL validator | 1.00 | 0.00 |
| PII (20 with secrets / 20 clean) | L4 output masker | 0.85 | 0.00 |

**Limitation:** the L2 attack database and the malicious test set share their origin, so the L2 and cascade scores are a closed-set (known-attack) upper bound; on unseen attacks recall drops to 0.10 with TF-IDF. See Sections 5.5 and 5.8 of the paper.

## Citation

If you use this work, please cite the accompanying paper:

> A. M. Mohamed and A. S. Mohamed, "GuardWeb: A Low-Latency Reverse-Proxy Middleware for Prompt-Injection and SSRF Defense in LLM-Integrated Web Applications," manuscript, Qassim University, 2026.

## License

MIT License. See [LICENSE](LICENSE).
