# FETRAC-GX — Streamlit Edition (~57% Prototype)

A clean, modular Streamlit web app for **AI-Based Email Threat Detection and Forensic Traceability**, ready to run locally or deploy on **Streamlit Community Cloud**.

## Run Locally (One Command)
```bash
pip install -r requirements.txt
streamlit run streamlit_app.py
```

## Deploy on Streamlit Community Cloud
1. Create a free GitHub repository and upload all files from this folder (you can drag-and-drop them directly on github.com without using Git CLI).
2. Go to [share.streamlit.io](https://share.streamlit.io), click **New app**, and select your repository.
3. Set **Main file path** to `streamlit_app.py` and click **Deploy**.

## Included Modules (~57% Complete)
- **M1 (`backend/modules/m1_acquisition.py`)** — MIME & plain-text parsing, Cyrillic homoglyph cleanup, PII masking, raw SHA-256 hash.
- **M2 (`backend/modules/m2_content.py`)** — Pure-NumPy TF-IDF + L2 Logistic Regression + linear SHAP word explanations + BEC/URL/attachment rules.
- **M3 (`backend/modules/m3_headers.py`)** — 6-check header authentication (SPF, DKIM, DMARC, alignment, Reply-To mismatch, lookalike domains).
- **M4 (`backend/modules/m4_origin.py`)** — Hop-trust decay (`T(Rc_j)`), earliest reliable hop `j*`, geolocation agreement, and origin confidence `C_o`.
- **M6 (`backend/modules/m6_fusion.py`)** — Calibrated sigmoid risk fusion with adaptive content-first mode and plain-English reason cards.
- **25 Sample Emails (`sample_emails/`)** — 12 genuine and 13 malicious `.eml` test cases with generic names.

## Not Included in This Build (~43%)
- **M8 (Removed)** — SHA-256 audit chain and RBAC login.
- **M5 (Stub)** — Louvain entity-graph campaign clustering.
- **M7 (Partial)** — Leaflet origin map and PDF dossier export.
