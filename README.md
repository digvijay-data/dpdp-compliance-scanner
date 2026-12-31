# DPDP Compliance Scanner

[![CI](https://github.com/digvijay-data/dpdp-compliance-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/digvijay-data/dpdp-compliance-scanner/actions/workflows/ci.yml)
[![Live demo](https://img.shields.io/badge/Live%20demo-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](#live-demo)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)

**Finds Indian personal data in databases, files and documents, maps where it lives, and reports gaps against the Digital Personal Data Protection Act, 2023 and the DPDP Rules, 2025, with a suggested fix for each gap.**

It runs entirely on your own machine. Scanned data is never sent to an outside service, and reports carry masked samples only.

![Demo](docs/screenshots/demo.gif)

## The business problem

The main duties under the DPDP Act start on **13 May 2027**, with penalties of up to ₹250 crore for weak security safeguards. Most Indian companies cannot yet answer the first question an auditor or a customer will ask: *what personal data do you hold, and where?*

The customer table is the easy part. The data also sits in a CSV someone exported in March, in payroll sheets, in debug logs that print phone numbers, in support tickets where people typed their Aadhaar number, and in scanned vendor forms.

## How it is solved

| Step | What happens |
|---|---|
| **1. Scan** | Reads PostgreSQL, MySQL and SQLite tables, CSV, Excel, JSON, Parquet, logs, PDF, Word, email, zip files and scanned images (OCR). Sources are only read, never changed. |
| **2. Detect** | 26 types of data, including Aadhaar, PAN, ABHA, UPI, voter ID, passport, driving licence, bank account, health terms and names. Each match needs a pattern, a check digit or prefix where one exists, and the right words nearby. |
| **3. Map** | One row per store, field and data type: how many values, how they are protected, for what purpose and on what lawful basis. |
| **4. Check** | 26 rules compare the scan and a short manifest (`dpdp.yaml`) with the Act and Rules. Each result is a gap, a pass, or "needs evidence". |
| **5. Fix** | SQL for masked views and retention, redacted copies of files, a logging filter, and a draft itemised privacy notice. |
| **6. Answer requests** | Give a phone number or email and get every record about that person across all systems, plus a draft erasure plan. If a store could not be read in full, the answer says it is incomplete. |
| **7. Keep watch** | Compare with the last scan: new stores, new unprotected data, new gaps, and what has been fixed. |

### What makes the detection work

- **A random 12-digit number passes the Aadhaar check digit one time in ten.** So a column counts as Aadhaar only if most of its values pass, and a lone number needs a label or the 4-4-4 spacing. Order IDs and UTRs are left alone.
- **The fourth letter of a PAN says who holds it.** Company PANs are not personal data, so they are not reported.
- **Hindi and other Indic digits** (`९९९९ ४१०५ ७०५८`) are read like ASCII ones.
- **A plain SHA-256 of a phone or Aadhaar number is reported as weak**, because every possible number can be hashed and compared.
- **Names** use a small character n-gram model that ships as JSON and needs no GPU or download.

## Results

Everything below is measured on synthetic data, so expect lower numbers on real documents.

**Finding personal data in text.** The `fresh` set has new wording and names that appear in no training list. It was written after the detector was finished.

| Test set | Precision | Recall | F1 |
|---|---|---|---|
| **Fresh set, first run** | **0.886** | **0.891** | **0.888** |
| Fresh set, after fixing the errors it showed | 0.949 | 0.939 | 0.944 |
| Earlier held-out set, first run | 0.908 | 0.833 | 0.869 |

Trust the first-run row most. Fixes after it included one labelling mistake in the test set itself (HbA1c is health information).

**Compared with plain regular expressions**, on the six types both can find (Aadhaar, PAN, phone, email, card, date of birth), first run on the fresh set:

| | Precision | Recall | F1 |
|---|---|---|---|
| dpdpscan | 0.951 | 0.875 | **0.911** |
| Pattern only | 0.558 | 0.750 | 0.640 |

**Mapping table columns.** On a second schema written after the classifier (43 columns with names such as `stuNm`, `c4`, `rrn`), the first run found 18 of 21 personal columns with no false alarms. After fixes it finds all 21.

**Finding compliance gaps.** Five generated companies with 20 planted gaps each, and the same five after repair: 100 of 100 gaps found, none reported on the repaired versions. The rules and the generator were written together, so this shows that the rules work as designed, not how they do on a real company.

**Weakest spot:** uncommon names with no label beside them. On the fresh set's first run, name recall was 0.83.

First-run files are kept in `eval/first_run*.json`.

## Screenshots

| Gaps, worst first | One gap with evidence and SQL |
|---|---|
| ![Gaps](docs/screenshots/01_gaps.png) | ![Gap detail](docs/screenshots/02_gap_detail.png) |
| **Data map** | **Everything held about one person** |
| ![Data map](docs/screenshots/03_data_map.png) | ![Find a person](docs/screenshots/04_find_person.png) |
| **Redaction, including Hindi digits** | **Draft privacy notice** |
| ![Redact](docs/screenshots/05_redact.png) | ![Notice](docs/screenshots/06_notice.png) |

## Architecture

![Architecture](docs/architecture.png)

## Quick start

```bash
git clone https://github.com/digvijay-data/dpdp-compliance-scanner.git
cd dpdp-compliance-scanner
sudo apt-get install tesseract-ocr        # only for scanned images; macOS: brew install tesseract
pip install -r requirements.txt

streamlit run app/streamlit_app.py        # dashboard with the sample company
```

### Command line

```bash
python -m dpdpscan scan \
  --db shop=sqlite:///data/demo/shop.db --path files=data/demo/files \
  --policy data/demo/dpdp.yaml --today 2026-12-22 --out out
```

```
SwasthCart Retail Pvt Ltd: 22 stores scanned in 0.19s, 17 hold personal data
142 days until the main obligations apply (13 May 2027)
gap: 20  needs evidence: 1  pass: 3  not applicable: 2

  [critical] SEC-1  6 columns hold high-risk identifiers without masking, hashing or encryption  (s.8(5), r.6(1)(a))
  [critical] CHD-1  18 of 18 people under 18 have no recorded parental consent  (s.9(1), r.10)
  [critical] CON-2  18 people withdrew consent and their data is still held  (s.6(6), s.8(7))
  ...
wrote report.html, report.json, data_map.xlsx, draft_notice.md to out
```

| Command | What it does |
|---|---|
| `scan --fail-on high` | Exits with an error if there is a high or critical gap, for use in CI |
| `scan --since last/report.json` | Lists what changed since an earlier scan. Add `--fail-on-new` in a nightly job to hear only about new problems |
| `person --id 9876543210 --sql` | Lists every record about one person and drafts the erasure SQL (add the same `--db` and `--path` options) |
| `redact ./exports --out ./clean` | Writes masked copies of CSV, Excel, JSON, Word, log and text files |
| `notice` | Prints a draft itemised privacy notice |

For PostgreSQL, install `psycopg[binary]` and pass `--db crm=postgresql+psycopg://user:pass@host/db`, preferably with a read-only user. For MySQL, install `pymysql` and use `mysql+pymysql://`.

### The manifest

A scanner can see data, but not a contract or a breach plan. Declare those in `dpdp.yaml`. Anything left out is reported as "needs evidence", never as a pass, and a misspelt key is an error. See [`data/demo/dpdp.yaml`](data/demo/dpdp.yaml) for a full example.

```yaml
systems:
  - match: "shop.customers"
    purpose: Orders and delivery
    basis: consent
    needs: [NAME, PHONE, EMAIL, ADDRESS]
    retention_days: 1095
    date_column: last_active
breach: {plan: true, notify_people: true, board_report_hours: 48}
```

### REST API

```bash
uvicorn api.main:app --port 8000
curl -X POST localhost:8000/detect -H "Content-Type: application/json" -d '{"text": "Aadhaar 9999 4105 7058"}'
curl -F "files=@data/demo/files/logs/app.log" localhost:8000/scan
```

The API has no login. Put it behind your own authentication before anyone else can reach it.

### Docker

```bash
docker build -t dpdpscan .
docker run -p 8000:8000 dpdpscan
docker run -p 8501:8501 dpdpscan streamlit run app/streamlit_app.py --server.address 0.0.0.0
```

## The law behind the checks

Section and rule references, dates and penalty ceilings are in [`dpdpscan/law.yaml`](dpdpscan/law.yaml), with sources and the date they were checked (22 December 2026).

| Area | Checks | Reference |
|---|---|---|
| Security | Plain or weakly hashed identifiers, data in logs, loose files and free text, extra copies, access control, one-year logs, processor contracts | s.8(2), s.8(5), Rule 6 |
| Lawful basis and notice | Purpose and basis for each store, unneeded data, notice compared with what is really held, consent records, withdrawn consent | s.4 to s.7, Rule 3 |
| Lifecycle | Rows past retention, the three-year rule for large platforms, invalid identifiers | s.8(3), s.8(7), Rule 8 |
| Children | Under-18s without parental consent, or with marketing switched on | s.9, Rule 10 |
| Governance | Breach plan and 72-hour report, contact, rights, 90-day grievances, transfers, Significant Data Fiduciary duties | s.8(6), s.10 to s.16, Rules 7, 9, 13 to 15 |

- [Digital Personal Data Protection Act, 2023](https://www.indiacode.nic.in/bitstream/123456789/22037/1/a2023-22.pdf)
- [DPDP Rules, 2025, G.S.R. 846(E)](https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf)
- [UIDAI Aadhaar Data Vault FAQ](https://www.uidai.gov.in/images/FAQs_Aadhaar_Data_Vault_03112025_v10.pdf)

A shorter 12-month window for Significant Data Fiduciaries was reported as a proposal in January 2026. No notification of it was found on the check date, so confirm in the Gazette before you plan.

**This is a technical aid, not legal advice.** A pass means the check found nothing wrong, not that an organisation is compliant.

## Sample data

`data/demo` holds a fictional online grocery and pharmacy: a 10-table database and 11 files. All of it is synthetic. Aadhaar numbers follow the `9999` pattern of UIDAI's published test number, PANs use the serial `0000`, emails use the reserved `.example` domain and cards use a test prefix. Mobile numbers are random, because India has no range reserved for fiction.

```bash
python data/generate.py --out data/demo --seed 7           # company with gaps
python data/generate.py --out /tmp/fixed --seed 7 --fixed  # the same company after repair
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q                  # 71 tests; those for PostgreSQL and MySQL need DPDPSCAN_TEST_PG and DPDPSCAN_TEST_MYSQL
python eval/evaluate.py    # accuracy tables above
```

The tests also check that no raw value from the database appears in any report, and that the generated masking and erasure SQL runs. CI runs everything on Python 3.12 and 3.13 with a real PostgreSQL and MySQL, and fails if accuracy drops.

## Tech stack

Python, SQLAlchemy, Pydantic, pdfplumber, python-docx, openpyxl, Tesseract OCR, scikit-learn (training only), FastAPI, Streamlit, Altair, pytest, GitHub Actions, Docker.

## Project structure

```
dpdpscan/
  checks.py  detect.py  names.py  columns.py   detection
  sources/                                     database and file connectors
  scanner.py  people.py  facts.py  diff.py     inventory, person lookup, row-level facts, changes
  law.yaml  policy.py  rules.py                references, manifest, 26 gap rules
  fixes.py  report.py  cli.py                  SQL, redaction, reports, command line
api/  app/                                     REST API and dashboard
data/  eval/  tests/                           sample company, accuracy tests, unit tests
```

## Live demo

On [share.streamlit.io](https://share.streamlit.io), choose New app, pick this repository, set the main file to `app/streamlit_app.py` and Python to 3.12. Use it with the sample company or test files only: anything uploaded to a public demo leaves your machine.

## Limitations

- Rows are read into memory. A scan reads up to 50,000 per table, the oldest and the newest, and scales the counts up. The report lists tables read in part. `person` reads up to a million rows per table. A 50,000-row table with a free-text column takes about 12 seconds.
- Names written in Hindi or other Indic scripts, handwriting, and PDF redaction are not supported.
- Purposes, contracts and plans are taken from the manifest as declared. The tool does not verify them.

## License

MIT
