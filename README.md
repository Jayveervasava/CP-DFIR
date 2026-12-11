# CP-DFIR: Cross-Platform DFIR Framework

[![tests](https://github.com/jayveervasava/CP-DFIR/actions/workflows/tests.yml/badge.svg)](https://github.com/jayveervasava/CP-DFIR/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.23973649.svg)](https://doi.org/10.5281/zenodo.23973649)
![version](https://img.shields.io/badge/version-1.4-blue.svg)

CP-DFIR collects evidence from **Windows, Linux and AWS**, links it into **one attack timeline** mapped to MITRE ATT&CK, and
records every step in a **tamper-evident chain of custody**. It runs in the browser or from the command line.

**[Live demo](https://cp-dfir-console.onrender.com/)**: click **Try demo**, no password needed. The first visit can take a minute to
wake up. For real evidence, run CP-DFIR on your own computer.

[![CP-DFIR console walkthrough, ending with a changed evidence file being detected](docs/images/demo.gif)](docs/demo/CP-DFIR_demo.mp4)

**[Watch the demo video](docs/demo/CP-DFIR_demo.mp4)** (2 min 20 s, with narration and subtitles)

## The problem it solves

One intrusion often crosses several systems: a Windows server is brute-forced, a Linux host is entered with a stolen password, and
an AWS key found there is used to copy data. Each step leaves a different log in a different format. CP-DFIR joins them into one
incident, and every finding leads back to the original log record.

## Features

- **Collect:** Windows (EVTX, Sysmon, PowerShell), Linux (auth.log, live host state) and AWS (CloudTrail, account state)
- **Correlate:** 74 rules mapped to 41 ATT&CK techniques, linked on an entity graph, with optional community Sigma rules
- **Prove:** HMAC-signed, hash-chained custody ledger and a Merkle proof for each finding
- **Report:** investigation console, printable HTML report and pseudonymised export

## Quick start

Requires Python 3.12 or newer.

```bash
git clone https://github.com/jayveervasava/CP-DFIR.git
cd CP-DFIR
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python webapp/app.py               # web console at http://127.0.0.1:5000
python main.py demo                # or: simulated attack from the command line
python main.py tamper-demo         # or: see tampering being detected
```

To analyse your own logs: `python main.py analyze --input FOLDER` ([details](docs/DETAILS.md#6-analysing-your-own-logs)).

## Results

| Test | Result |
|---|---|
| Simulated attacks S1 to S3, and benign S4 | F1 = 1.000 on the attacks, no false alert on S4 |
| Simulated hard case S5 | F1 = 0.783 |
| **117 unseen real Windows samples, frozen rules** | **22.2% correct technique** (Chainsaw 36.8%, Hayabusa 41.0%) |
| **Same samples, with Sigma rules added** | **46.2% correct technique** |
| Alerts on clean Windows logs | 1.6% of events (2.4% with Sigma) |
| Tampering attempts detected | 30 of 30 |
| Speed | 104,634 records in 7.7 s |

> The simulated results are weak evidence, because the data and the rules were both written in this project. The unseen-sample
> result is the honest baseline.

## Limitations

- Cross-platform correlation was tested on simulated data only; no public dataset covers one real Windows, Linux and AWS incident.
- False alarms were measured on clean lab machines, not production systems.
- The AWS collector was tested with an emulator, not a real account.
- The ledger detects tampering but cannot prevent it, and gives no guarantee if the attacker has the signing key.

[All limitations](docs/DETAILS.md#5-what-is-not-measured-limitations)

## Reproduce the paper

```bash
python main.py evaluate            # simulated scenarios, tampering tests, scalability (about 1 minute)
python main.py real-eval           # real public data and the held-out set (downloads about 44 MB)
python -m pytest tests -v          # 117 tests; first: pip install -r requirements-dev.txt pytest
```

The paper uses **v1.4**. Outputs go to `results/`; the frozen held-out result is `results/heldout_frozen_v1.1.json`.
Commands for every table, including Chainsaw and Hayabusa, are in the [full guide](docs/DETAILS.md#reproduce-the-paper).

## Documentation

| Topic | Link |
|---|---|
| Web console and forensic design | [docs/DETAILS.md](docs/DETAILS.md#the-web-console) |
| Framework layers and supported inputs | [docs/DETAILS.md](docs/DETAILS.md#2-framework-layers) |
| Live host and cloud collection | [docs/DETAILS.md](docs/DETAILS.md#3b-live-host-evidence-collection-hostcollectpy) |
| Full results on real data | [docs/DETAILS.md](docs/DETAILS.md#4-results-on-real-public-data) |
| Version history | [docs/DETAILS.md](docs/DETAILS.md#what-is-new-in-v14) |

## How to cite

```bibtex
@software{vasava_cpdfir_2026,
  author  = {Vasava, Jayveer},
  title   = {CP-DFIR: Cross-Platform DFIR Framework},
  version = {1.4},
  year    = {2026},
  doi     = {10.5281/zenodo.24847064},
  url     = {https://github.com/jayveervasava/CP-DFIR}
}
```

## License

[MIT](LICENSE). Copyright (c) 2026 Jayveer Vasava, M.Tech Cyber Security, Parul University. Downloaded datasets keep their own
licenses and are not part of this repository.
