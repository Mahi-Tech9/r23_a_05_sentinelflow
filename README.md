# SentinelFlow

**SentinelFlow: An Agentic AI-Based Multi-Agent Framework for Intelligent Cyber Threat Detection, Investigation and Automated Incident Response**

Checks links, files and form data for threats using four detection agents (Intel, Signature, ML, Verdict) and returns Safe, Suspicious or Malicious with reasons. Includes user and admin portals and a Chrome/Edge extension.

PACE Institute of Technology and Sciences, Department of AIML, Batch 5, Section A, 2026-27
**Guide:** Mr. P. Gowri Sankar, Assistant Professor

## Team
| Name | Roll number | Work |
|---|---|---|
| Maheswari Istamsetty | 23KQ1A6111 | Literature review, requirements, documentation |
| Sai Rohith Kanamarlapudi | 23KQ1A6147 | ML training, feature extraction, evaluation |
| Suraj Sunkara | 23KQ1A6164 | Architecture, multi-agent framework, backend |
| Vidya Kale | 24KQ5A6105 | User interface, database, admin dashboard |
| Surya Papisetty | 23KQ1A6155 | Browser extension, API integration, testing |

## Setup and run
Needs Python 3.10 or later.

    cd code
    python -m venv .venv
    .venv\Scripts\activate          (Linux/macOS: source .venv/bin/activate)
    pip install -r requirements.txt
    python run.py

The first run prints the admin password once and trains the models. Open the URLs shown in the terminal.
Run tests with `python -m pytest`. Full details: [code/README.md](code/README.md) and [code/extension/README.md](code/extension/README.md).

## Sample output
| Input | Verdict |
|---|---|
| `http://paypal-secure-login.verify-account.xyz/signin.php` | Malicious |
| `https://www.google.com/search?q=weather` | Safe |
| `' OR 1=1 --` | Malicious |

![Sample result](report/sample_output.png)

## Repository layout
`code/` source and tests, `literature_review/`, `report/`, `ppt/`, `dataset_links/`

## Limitation
The models are trained on generated data, so reported accuracy is optimistic.
