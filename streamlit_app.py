"""
FETRAC-GX — AI-Based Email Threat Detection & Forensic Traceability (Streamlit Edition)
Run locally:  streamlit run streamlit_app.py
Deploy:       Streamlit Community Cloud (entrypoint: streamlit_app.py)
"""

import html
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import streamlit as st

from backend.config import SAMPLE_DIR
from backend.database import init_db, save_scan
from backend.modules.m1_acquisition import parse_email
from backend.modules.m2_content import ContentDetector
from backend.modules.m3_headers import analyze_headers
from backend.modules.m4_origin import analyze_origin
from backend.modules.m5_graph_stub import correlate_campaign_stub
from backend.modules.m6_fusion import compute_verdict

# ---------------------------------------------------------------------------
# Page Config & Clean Human-Designed Styling
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="FETRAC-GX — Email Threat Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
      .block-container { padding-top: 1.5rem; padding-bottom: 2.5rem; max-width: 1120px; }
      .hero-box {
        background: linear-gradient(135deg, #0f172a 0%, #1e3a8a 100%);
        color: #ffffff;
        padding: 1.4rem 1.8rem;
        border-radius: 14px;
        margin-bottom: 1.2rem;
      }
      .hero-title { font-size: 1.75rem; font-weight: 800; margin: 0 0 0.25rem 0; letter-spacing: -0.01em; }
      .hero-sub { font-size: 0.98rem; color: #cbd5e1; margin: 0; }
      .verdict-card {
        border-radius: 14px;
        padding: 1.2rem 1.5rem;
        margin: 0.8rem 0 1rem 0;
        border: 1.5px solid #e2e8f0;
      }
      .verdict-benign { background: #f0fdf4; border-color: #22c55e; }
      .verdict-suspicious { background: #fffbeb; border-color: #f59e0b; }
      .verdict-malicious { background: #fef2f2; border-color: #ef4444; }
      .verdict-badge {
        display: inline-block;
        padding: 0.25rem 0.75rem;
        border-radius: 999px;
        font-weight: 800;
        font-size: 0.85rem;
        letter-spacing: 0.04em;
        color: #ffffff;
      }
      .badge-benign { background: #16a34a; }
      .badge-suspicious { background: #d97706; }
      .badge-malicious { background: #dc2626; }
      .gauge-track {
        width: 100%;
        height: 14px;
        background: linear-gradient(90deg, #22c55e 0%, #22c55e 39%, #f59e0b 40%, #f59e0b 69%, #ef4444 70%, #ef4444 100%);
        border-radius: 999px;
        position: relative;
        margin: 0.75rem 0 0.35rem 0;
      }
      .gauge-marker {
        position: absolute;
        top: -5px;
        width: 6px;
        height: 24px;
        background: #0f172a;
        border: 2px solid #ffffff;
        border-radius: 4px;
        transform: translateX(-50%);
      }
      .step-card {
        background: #f8fafc;
        border: 1px solid #cbd5e1;
        border-top: 3.5px solid #2563eb;
        border-radius: 10px;
        padding: 0.8rem 0.9rem;
        height: 100%;
      }
      .step-num { font-size: 0.75rem; font-weight: 700; color: #2563eb; text-transform: uppercase; }
      .step-title { font-size: 0.96rem; font-weight: 700; color: #0f172a; margin: 0.15rem 0 0.3rem 0; }
      .step-desc { font-size: 0.84rem; color: #475569; margin: 0; line-height: 1.4; }
      .reason-card {
        border-radius: 10px;
        padding: 0.9rem 1.05rem;
        border: 1px solid #cbd5e1;
        background: #ffffff;
        height: 100%;
      }
      .reason-danger { border-left: 4px solid #dc2626; background: #fef2f2; }
      .reason-warn { border-left: 4px solid #d97706; background: #fffbeb; }
      .reason-safe { border-left: 4px solid #16a34a; background: #f0fdf4; }
      .shap-chip {
        display: inline-block;
        padding: 0.22rem 0.6rem;
        margin: 0.2rem 0.25rem 0.2rem 0;
        border-radius: 999px;
        font-size: 0.84rem;
        font-weight: 600;
      }
      .shap-risk { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
      .shap-safe { background: #dcfce7; color: #166534; border: 1px solid #86efac; }
      .chk-pill {
        border-radius: 8px;
        padding: 0.55rem 0.75rem;
        margin-bottom: 0.45rem;
        font-size: 0.86rem;
        border: 1px solid #e2e8f0;
      }
      .chk-pass { background: #f0fdf4; border-color: #86efac; color: #166534; }
      .chk-fail { background: #fef2f2; border-color: #fca5a5; color: #991b1b; }
      .chk-unknown { background: #f8fafc; border-color: #cbd5e1; color: #475569; }
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------------
# Cached Resources & Pipeline Helper
# ---------------------------------------------------------------------------
@st.cache_resource
def get_detector() -> ContentDetector:
    init_db()
    return ContentDetector()


@st.cache_data
def load_sample_emails() -> List[Dict[str, str]]:
    samples: List[Dict[str, str]] = []
    if SAMPLE_DIR.exists():
        for p in sorted(SAMPLE_DIR.glob("*.eml")):
            raw = p.read_text(encoding="utf-8", errors="replace")
            samples.append(
                {
                    "filename": p.name,
                    "label": p.stem.replace("_", " ").title(),
                    "raw": raw,
                }
            )
    return samples


def run_fetrac_pipeline(raw_email: str, source_tag: str = "paste") -> Dict[str, Any]:
    detector = get_detector()
    t0 = time.perf_counter()
    scan_id = f"FX-{uuid.uuid4().hex[:6].upper()}"

    m1 = parse_email(raw_email)
    m2 = detector.analyze(m1)
    m3 = analyze_headers(m1)
    m4 = analyze_origin(m1)
    m5 = correlate_campaign_stub(scan_id)
    m6 = compute_verdict(m1, m2, m3, m4)

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    created_at = datetime.now(timezone.utc).isoformat()

    result = {
        "id": scan_id,
        "created_at": created_at,
        "latency_ms": latency_ms,
        "source": source_tag,
        "layer1_acquisition": m1,
        "layer2_content": m2,
        "layer2_headers": m3,
        "layer2_origin": m4,
        "layer3_graph_stub": m5,
        "layer4_fusion": m6,
    }

    try:
        save_scan(
            {
                "id": scan_id,
                "created_at": created_at,
                "sha256_raw": m1["sha256_raw"],
                "sender_masked": m1["pii_masked"]["from"] or m1["headers"]["from_domain"] or "Unknown",
                "subject_masked": m1["pii_masked"]["subject"] or "(No Subject)",
                "verdict": m6["verdict"],
                "risk_score": m6["risk_score"],
                "s_c": m2["score"],
                "s_h": m3["score"],
                "s_g": m4["score"],
                "origin_confidence": m4["origin_confidence"],
                "origin_country": m4["country"],
                "latency_ms": latency_ms,
                "result": result,
            }
        )
    except Exception:
        # Read-only or ephemeral cloud environments still return full analysis cleanly
        pass

    return result


# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------
st.markdown(
    """
    <div class="hero-box">
      <p class="hero-title">FETRAC-GX — Email Threat &amp; Forensic Analyzer</p>
      <p class="hero-sub">
        Hybrid Content &amp; BEC AI (TF-IDF + Logistic Regression + SHAP)  •  6-Check Header Auth  •  Hop-Trust Origin Tracing  •  Calibrated Risk Fusion
      </p>
    </div>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Input Section (Sample Selector + Upload + Paste)
# ---------------------------------------------------------------------------
samples = load_sample_emails()
sample_map = {s["label"]: s for s in samples}

if "raw_email_text" not in st.session_state:
    st.session_state["raw_email_text"] = samples[0]["raw"] if samples else ""
if "last_result" not in st.session_state:
    st.session_state["last_result"] = None

col_s1, col_s2 = st.columns([2, 1])
with col_s1:
    chosen_label = st.selectbox(
        "Load a sample test email (25 included)",
        options=["-- Select a sample email --"] + list(sample_map.keys()),
        index=0,
    )
    if chosen_label != "-- Select a sample email --":
        if st.session_state.get("active_sample") != chosen_label:
            st.session_state["active_sample"] = chosen_label
            st.session_state["raw_email_text"] = sample_map[chosen_label]["raw"]

with col_s2:
    uploaded = st.file_uploader("Or upload a .eml / .txt file", type=["eml", "txt"])
    if uploaded is not None:
        file_bytes = uploaded.getvalue().decode("utf-8", errors="replace")
        if file_bytes.strip():
            st.session_state["raw_email_text"] = file_bytes
            st.session_state["active_sample"] = uploaded.name

raw_input = st.text_area(
    "Raw Email Content (Headers + Body)",
    key="raw_email_text",
    height=210,
    placeholder="Paste raw email headers and body here...",
)

col_btn1, col_btn2 = st.columns([1, 5])
with col_btn1:
    analyze_clicked = st.button("Analyze Email", type="primary", use_container_width=True)
with col_btn2:
    if st.button("Clear", use_container_width=False):
        st.session_state["raw_email_text"] = ""
        st.session_state["last_result"] = None
        st.rerun()

if analyze_clicked:
    if len(raw_input.strip()) < 5:
        st.warning("Please paste an email or select a sample before analyzing.")
    else:
        source_name = st.session_state.get("active_sample", "paste")
        st.session_state["last_result"] = run_fetrac_pipeline(raw_input, source_tag=source_name)

# ---------------------------------------------------------------------------
# Results Display
# ---------------------------------------------------------------------------
res = st.session_state.get("last_result")
if res:
    m1 = res["layer1_acquisition"]
    m2 = res["layer2_content"]
    m3 = res["layer2_headers"]
    m4 = res["layer2_origin"]
    m6 = res["layer4_fusion"]

    verdict = m6["verdict"]
    risk_pct = int(round(m6["risk_score"] * 100))
    v_cls = f"verdict-{verdict}"
    b_cls = f"badge-{verdict}"

    # Verdict Banner & 0-100% Risk Gauge
    st.markdown(
        f"""
        <div class="verdict-card {v_cls}">
          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
            <div>
              <span class="verdict-badge {b_cls}">{verdict.upper()}</span>
              <span style="font-size:1.15rem; font-weight:700; color:#0f172a; margin-left:10px;">
                {html.escape(m6.get('friendly_label', verdict.title()))}
              </span>
              <div style="font-size:0.88rem; color:#475569; margin-top:4px;">
                Scan ID: <code>{res['id']}</code>  •  Latency: <strong>{res['latency_ms']} ms</strong>  •  Mode: <code>{html.escape(m6.get('fusion_mode', 'standard'))}</code>
              </div>
            </div>
            <div style="text-align:right;">
              <div style="font-size:0.78rem; font-weight:700; color:#475569; text-transform:uppercase;">Calibrated Risk R</div>
              <div style="font-size:2rem; font-weight:800; color:#0f172a; line-height:1.1;">{risk_pct}%</div>
            </div>
          </div>
          <div class="gauge-track">
            <div class="gauge-marker" style="left:{min(max(risk_pct, 1), 99)}%;"></div>
          </div>
          <div style="display:flex; justify-content:space-between; font-size:0.78rem; color:#475569;">
            <span>0% Benign (&lt;40%)</span>
            <span>40% Suspicious (40–69%)</span>
            <span>70% Malicious (≥70%)</span>
            <span>100%</span>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.download_button(
        label="Download Forensic JSON Report",
        data=json.dumps(res, indent=2),
        file_name=f"FETRAC_GX_Report_{res['id']}.json",
        mime="application/json",
    )

    # 4-Step Internal Pipeline Trace
    st.subheader("Internal Pipeline Execution Trace")
    pii_total = sum(m1["pii_masked"]["counts"].values()) if isinstance(m1["pii_masked"].get("counts"), dict) else 0
    s1, s2, s3, s4 = st.columns(4)
    with s1:
        st.markdown(
            f"""
            <div class="step-card">
              <div class="step-num">Step 1 • M1</div>
              <div class="step-title">Acquisition &amp; Privacy</div>
              <p class="step-desc">{len(m1['urls'])} URL(s), {len(m1['attachments'])} file(s), {pii_total} PII masked. SHA-256: <code>{m1['sha256_raw'][:10]}...</code></p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with s2:
        st.markdown(
            f"""
            <div class="step-card">
              <div class="step-num">Step 2 • M2</div>
              <div class="step-title">Content &amp; BEC AI</div>
              <p class="step-desc">ML prob = {round(m2['ml_probability']*100)}%, combined score <strong>s_c = {m2['score']:.2f}</strong> ({len(m2['rules_fired'])} cue(s)).</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with s3:
        st.markdown(
            f"""
            <div class="step-card">
              <div class="step-num">Step 3 • M3 &amp; M4</div>
              <div class="step-title">Headers &amp; Origin</div>
              <p class="step-desc">{m3['failed_checks']}/6 header checks failed (<strong>s_h = {m3['score']:.2f}</strong>). Origin trust <strong>C_o = {m4['origin_confidence']:.2f}</strong>.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with s4:
        st.markdown(
            f"""
            <div class="step-card">
              <div class="step-num">Step 4 • M6</div>
              <div class="step-title">Risk Fusion</div>
              <p class="step-desc">Fused Risk <strong>R = {risk_pct}%</strong> → <strong>{verdict.upper()}</strong>.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Plain-English Reason Cards
    st.subheader("Why This Verdict Was Chosen")
    cards = m6.get("simple_cards", [])
    if cards:
        cols = st.columns(len(cards))
        for col, card in zip(cols, cards):
            status = card.get("status", "safe")
            cls = "reason-danger" if status == "danger" else ("reason-warn" if status == "warn" else "reason-safe")
            with col:
                st.markdown(
                    f"""
                    <div class="reason-card {cls}">
                      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
                        <strong style="color:#0f172a;">{html.escape(card.get('title', ''))}</strong>
                        <span style="font-size:0.78rem; font-weight:700; color:#334155;">{html.escape(card.get('badge', ''))}</span>
                      </div>
                      <p style="font-size:0.88rem; color:#334155; margin:0;">{html.escape(card.get('summary', ''))}</p>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    # M2 SHAP & M3 Header Checks
    col_left, col_right = st.columns(2)
    with col_left:
        st.subheader("M2 — Top Word Signals (Linear SHAP)")
        tokens = m2.get("token_shap", [])
        if tokens:
            chips_html = ""
            for t in tokens[:12]:
                val = t["shap_value"]
                cls = "shap-risk" if val >= 0 else "shap-safe"
                sign = "+" if val >= 0 else ""
                chips_html += f'<span class="shap-chip {cls}">{html.escape(t["token"])} ({sign}{val:.3f})</span>'
            st.markdown(chips_html, unsafe_allow_html=True)
        else:
            st.info("No strong token attributions for this message.")

        if m2.get("plain_reasons"):
            st.markdown("**Triggered Content Rules:**")
            for r in m2["plain_reasons"]:
                st.markdown(f"- {r}")

    with col_right:
        st.subheader(f"M3 — Six-Check Header Auth (s_h = {m3['score']:.2f})")
        for chk in m3.get("checks", []):
            status = chk.get("status", "unknown")
            cls = "chk-pass" if status == "pass" else ("chk-fail" if status == "fail" else "chk-unknown")
            icon = "PASS" if status == "pass" else ("FAIL" if status == "fail" else "N/A")
            st.markdown(
                f'<div class="chk-pill {cls}"><strong>[{icon}] {html.escape(chk["name"])}</strong> — {html.escape(chk["detail"])}</div>',
                unsafe_allow_html=True,
            )

    # M4 Origin Hop-Trust Table
    st.subheader(f"M4 — Origin Hop-Trust Chain (C_o = {m4['origin_confidence']:.2f}  |  Origin: {m4['country']})")
    hops = m4.get("hop_chain", [])
    if hops:
        hop_rows = [
            {
                "Hop": f"Rc_{h['hop_index']}" + (" ★ j*" if h.get("is_earliest_reliable") else ""),
                "IP Address": h["ip"],
                "rDNS / Host": h["rdns"],
                "Consistency (c_i)": h["consistency_c"],
                "Trust T(Rc_i)": h["trust_T"],
                "Location": f"{h['city']}, {h['country']}",
                "ASN": h["asn"],
                "Notes": h["note"],
            }
            for h in hops
        ]
        st.dataframe(hop_rows, use_container_width=True, hide_index=True)
    else:
        st.info("No raw SMTP Received headers were present in this pasted email (adaptive content-first fusion applied).")

    # M1 SHA-256 & PII-Masked Preview
    with st.expander("M1 — SHA-256 Digest & PII-Masked Preview"):
        st.code(f"Original Raw Email SHA-256: {m1['sha256_raw']}", language="text")
        st.text_area(
            "PII-Masked Body Preview",
            value=m1["pii_masked"]["body"],
            height=150,
            disabled=True,
        )
