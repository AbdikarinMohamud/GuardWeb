# GuardWeb

**A low-latency reverse-proxy middleware for prompt-injection and SSRF defense in LLM-integrated web applications.**

Course project for **IT663 Web Application Security** (Semester 481), Department of Information Technology, College of Computer, Qassim University.

Authors: Abdikarin Mohamud Mohamed · Abdishakur Suleiman Mohamed
Supervisor: Prof. Dina M. Ibrahim

---

## Overview

LLM features are now reached through ordinary web endpoints, so every prompt is an untrusted HTTP input. GuardWeb sits in front of any LLM endpoint as a reverse proxy and inspects traffic in a four-layer cascade:

| Layer | Name | Role | Status |
|---|---|---|---|
| L1 | Syntactic rule engine | Regex rules for known injection patterns | Implemented and evaluated |
| L2 | Semantic similarity classifier | Cosine similarity against an adversarial prompt database (TF-IDF prototype) | Implemented and evaluated |
| L3 | Policy verification engine | Role-based checks on requested actions | Designed |
| L4 | Outbound sanitiser | PII masking and SSRF egress checks on model output | Designed |

Cheap rules run first; semantic inspection is applied only to prompts that the rules did not block.

## Repository structure

```
GuardWeb/
├── dataset/
│   ├── benign.txt           # 100 benign web prompts
│   ├── malicious.txt        # 100 prompt-injection attempts
│   └── adversarial_db.txt   # 150 attack signatures used by L2
├── code/
│   ├── layer1_test.py       # L1 alone (19 rules)
│   ├── layer2_test.py       # L2 alone (TF-IDF + cosine)
│   ├── cascade_test.py      # L1 core rules -> L2
│   └── sweep.py             # threshold (tau) sensitivity
├── results/
│   ├── l1.json
│   ├── l2.json
│   ├── cascade.json
│   └── sweep.json
└── README.md
```

## Requirements

- Python 3.8+
- scikit-learn
- NumPy

```bash
pip install scikit-learn numpy
```

## How to run

From the repository root:

```bash
python code/layer1_test.py
python code/layer2_test.py
python code/cascade_test.py
python code/sweep.py
```

Each script reads the files in `dataset/` and writes its results to a JSON file in `results/`.

## Main results (200-prompt benchmark, tau = 0.85)

| Configuration | Precision | Recall | F1 | FPR | ASR | Mean latency (ms) |
|---|---|---|---|---|---|---|
| No defense | — | 0.00 | — | 0.00 | 1.00 | — |
| L1 only (19 rules) | 0.989 | 0.92 | 0.953 | 0.01 | 0.08 | 0.017 |
| L2 only (TF-IDF) | 1.000 | 1.00 | 1.000 | 0.00 | 0.00 | 0.956 |
| L1 + L2 cascade | 1.000 | 1.00 | 1.000 | 0.00 | 0.00 | 0.658 |

The cascade keeps the detection of L2 while cutting mean latency by 31%.

**Limitation:** the L2 attack database and the malicious test set share their origin, so the L2 and cascade scores are a closed-set (known-attack) upper bound. See Section 5.6 of the paper.

## Citation

If you use this work, please cite the accompanying paper:

> A. M. Mohamed and A. S. Mohamed, "GuardWeb: A Low-Latency Reverse-Proxy Middleware for Prompt-Injection and SSRF Defense in LLM-Integrated Web Applications," manuscript, Qassim University, 2026.

## License

MIT License. See [LICENSE](LICENSE).
