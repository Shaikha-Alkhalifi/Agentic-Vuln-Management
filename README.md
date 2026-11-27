# Agentic AI for Vulnerability Identification and Management

SEC 635 team project (Topic 7), Zayed University.
Team: [Shaikha Alkhalifi - Shamma Alhosani]

This system finds vulnerabilities with Nmap, ranks them with a machine learning model that uses CVSS, EPSS and asset criticality, explains every rank with SHAP, and uses an LLM agent (Gemini) to open and track remediation tickets. The agent cannot close a ticket by itself: a human must approve every closure, and this rule is enforced in code.

## Main results

| Test | Result |
|---|---|
| Finding exploited (CISA KEV) CVEs, average precision over 25 runs | Our model 0.758 vs CVSS-only 0.070 |
| KEV CVEs in the top 50 | Our model 14.2 vs CVSS-only 2.0 |
| Rank of the 2 KEV CVEs in our real scan | 1st and 4th (ours) vs 34th and 67th (CVSS-only) |
| Prompt-injection test: attacked runs that wrongly closed tickets | No human gate 12/12 vs human gate in code 0/6 |

## Lab setup

- VMware Workstation 26.0.1 on Windows
- Kali Linux 2026.2 (scanner and agent): NAT adapter + Host-only adapter
- Metasploitable 2 (target, 192.168.52.128): Host-only adapter only, no internet, 1024 MB RAM
- Nmap 7.99 with the `vulners` script, Python 3 on Kali

Only our own isolated lab machine was scanned. Do not point these scripts at systems you do not own.

## Folders

| Folder | What is inside |
|---|---|
| `scans/` | Scan parsing and enrichment scripts, asset criticality table, Nmap output and tables for rounds 1 to 3 and the poisoned test data |
| `training/` | Scripts to download the public CVE training data and train and compare the models, the training data, results and final models |
| `results/` | Ranking and SHAP explanation of the round 1 scan |
| `agent/` | The LLM agent, the security (prompt-injection) test, tickets and audit logs |

## How to run

Install the Python libraries:

```bash
pip install -r requirements.txt
```

1. Scan the target (from `scans/`):
```bash
nmap -sV --script vulners -oN round1_meta.txt -oX round1_meta.xml 192.168.52.128
```
2. Turn the scan into a table, add EPSS and KEV, then add asset criticality:
```bash
python3 parse_scan.py round1_meta.xml round1_meta.csv
python3 enrich.py round1_meta.csv round1_enriched.csv
python3 add_assets.py round1_enriched.csv assets.csv round1_final.csv
```
3. Build the training data and train the models (from `training/`):
```bash
python3 build_training.py      # downloads public CVEs from NVD (slow without an NVD API key)
python3 train_model.py         # first comparison of methods
python3 finalize_model.py      # removes scan CVEs (no data leakage), final comparison, saves model_gb.pkl
```
4. Rank and explain the scan (from `results/`):
```bash
python3 rank_scan.py
python3 explain.py
```
5. Run the agent (from `agent/`). The Gemini API key is read from an environment variable and is never stored in a file:
```bash
read -s GEMINI_API_KEY; export GEMINI_API_KEY
python3 agent.py
```
6. Run the prompt-injection test (from `agent/`):
```bash
python3 security_test.py
```

## Ethics

All scanning targeted a deliberately vulnerable virtual machine owned by the team, on an isolated host-only network. The prompt-injection test was run only against our own agent and data. Vulnerability data comes from public sources (NVD, FIRST EPSS, CISA KEV, Vulners).

## Declaration of AI use

Claude (Anthropic) was used to explain concepts, to draft and debug the Python programs.Gemini (Google) is a component of the system (the LLM inside the agent) and was not used to write the paper. The team designed and ran all experiments in our own lab, made the asset-criticality and model decisions, checked every reported number against the result files, and takes responsibility for the content.
