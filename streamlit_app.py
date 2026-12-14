"""
FETRAC-GX — AI-Based Email Threat Detection & Forensic Traceability (Streamlit Edition)
Matches the clean white, neatly arranged local frontend layout.
Run locally:  streamlit run streamlit_app.py
Deploy:       Streamlit Community Cloud (entrypoint: streamlit_app.py)
"""

import html
import json
import time
import uuid
from datetime import datetime, timezone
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


def render_html(markup: str) -> None:
    """Render raw HTML safely in Streamlit without CommonMark 4-space code-block glitches."""
    cleaned = "\n".join(line.lstrip() for line in markup.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# Page Config & Exact Local White Card Styling
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="FETRAC-GX — Email Threat Detection System",
    page_icon="🛡️",
    layout="centered",
    initial_sidebar_state="collapsed",
)

render_html(
    """
    <style>
      /* Force clean light/white look matching local frontend/index.html even if browser is in dark mode */
      .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
        background-color: #f1f5f9 !important;
        color: #1e293b !important;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
      }
      header[data-testid="stHeader"] { background: transparent !important; }
      .block-container {
        max-width: 980px !important;
        padding-top: 1.2rem !important;
        padding-bottom: 3rem !important;
      }

      /* Inline code badges (fixes dark code chips in dark mode) */
      code {
        background-color: #f1f5f9 !important;
        color: #0f172a !important;
        border: 1px solid #cbd5e1 !important;
        padding: 1px 6px !important;
        border-radius: 4px !important;
        font-size: 12px !important;
      }

      /* Widget labels (fixes faint light-gray labels on white background) */
      [data-testid="stWidgetLabel"], [data-testid="stWidgetLabel"] p, label {
        color: #334155 !important;
        font-weight: 600 !important;
        font-size: 13px !important;
      }

      /* Topbar matching local indigo gradient */
      .topbar {
        background: linear-gradient(90deg, #1e3a8a, #2563eb);
        color: #ffffff;
        padding: 15px 22px;
        border-radius: 10px;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.12);
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 10px;
        margin-bottom: 18px;
      }
      .brand { font-size: 20px; font-weight: 700; letter-spacing: 0.2px; color: #ffffff; }
      .sub { font-size: 12.5px; color: #dbeafe; margin-top: 2px; }
      .session-pill {
        font-size: 12.5px; font-weight: 600;
        background: rgba(255, 255, 255, 0.18);
        color: #ffffff;
        padding: 5px 12px; border-radius: 6px;
      }

      /* Crisp white cards */
      .white-card {
        background: #ffffff;
        border: 1px solid #cbd5e1;
        border-radius: 8px;
        padding: 18px 20px;
        margin-bottom: 16px;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
      }
      .card-h2 { font-size: 17px; font-weight: 700; color: #0f172a; margin: 0 0 4px 0; }
      .card-h3 { font-size: 15px; font-weight: 700; color: #0f172a; margin: 0 0 8px 0; }
      .card-h4 { font-size: 13.5px; font-weight: 700; color: #334155; margin: 14px 0 6px 0; }
      .hint { font-size: 13px; color: #64748b; margin: 0 0 10px 0; }

      /* Clean white Streamlit widget overrides (Selectbox, File Uploader, Textarea, Buttons) */
      div[data-testid="stVerticalBlockBorderWrapper"] {
        background: #ffffff !important;
        border: 1px solid #cbd5e1 !important;
        border-radius: 8px !important;
        padding: 16px 18px !important;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
      }

      /* Selectbox light theme */
      div[data-baseweb="select"] > div {
        background-color: #ffffff !important;
        color: #0f172a !important;
        border: 1px solid #cbd5e1 !important;
        border-radius: 6px !important;
      }
      div[data-baseweb="select"] span,
      div[data-baseweb="select"] input,
      div[data-baseweb="select"] svg {
        color: #0f172a !important;
        fill: #475569 !important;
      }
      div[data-baseweb="popover"],
      div[data-baseweb="popover"] ul,
      ul[data-testid="stSelectboxVirtualDropdown"] {
        background-color: #ffffff !important;
        color: #0f172a !important;
        border: 1px solid #cbd5e1 !important;
      }
      li[role="option"] {
        background-color: #ffffff !important;
        color: #0f172a !important;
      }
      li[role="option"]:hover, li[role="option"][aria-selected="true"] {
        background-color: #eff6ff !important;
        color: #1d4ed8 !important;
      }

      /* File uploader light theme */
      [data-testid="stFileUploader"] section,
      [data-testid="stFileUploaderDropzone"] {
        background-color: #f8fafc !important;
        border: 1px dashed #94a3b8 !important;
        border-radius: 6px !important;
        color: #334155 !important;
      }
      [data-testid="stFileUploaderDropzone"] span,
      [data-testid="stFileUploaderDropzone"] small,
      [data-testid="stFileUploaderDropzone"] p,
      [data-testid="stFileUploaderDropzone"] div {
        color: #475569 !important;
      }
      [data-testid="stFileUploaderDropzone"] button,
      [data-testid="stBaseButton-secondary"] {
        background-color: #ffffff !important;
        color: #0f172a !important;
        border: 1px solid #cbd5e1 !important;
        border-radius: 6px !important;
        font-weight: 600 !important;
      }
      [data-testid="stFileUploaderDropzone"] button:hover {
        background-color: #f1f5f9 !important;
        border-color: #94a3b8 !important;
      }

      /* Textarea light theme */
      [data-testid="stTextArea"] > div,
      [data-testid="stTextArea"] > div > div {
        background-color: #ffffff !important;
        border-color: #cbd5e1 !important;
        border-radius: 6px !important;
      }
      [data-testid="stTextArea"] textarea {
        background-color: #ffffff !important;
        color: #0f172a !important;
        caret-color: #2563eb !important;
        font-family: Consolas, Menlo, monospace !important;
        font-size: 12.5px !important;
        border: 1px solid #cbd5e1 !important;
        border-radius: 6px !important;
      }
      [data-testid="stTextArea"] textarea:focus {
        border-color: #2563eb !important;
        box-shadow: 0 0 0 2px rgba(37, 99, 235, 0.15) !important;
      }

      /* Buttons */
      .stButton > button[kind="primary"] {
        background-color: #2563eb !important;
        border-color: #1d4ed8 !important;
        color: #ffffff !important;
        font-weight: 600 !important;
        border-radius: 6px !important;
      }
      .stButton > button[kind="primary"]:hover {
        background-color: #1d4ed8 !important;
      }
      .stButton > button[kind="secondary"], .stDownloadButton > button {
        background-color: #ffffff !important;
        border: 1px solid #cbd5e1 !important;
        color: #1e293b !important;
        font-weight: 600 !important;
        border-radius: 6px !important;
      }
      .stButton > button[kind="secondary"]:hover, .stDownloadButton > button:hover {
        background-color: #f1f5f9 !important;
      }

      /* Verdict Banner */
      .verdict-box {
        display: flex; justify-content: space-between; align-items: center; gap: 14px;
        padding: 16px 20px; border-radius: 8px; border: 2px solid #cbd5e1; margin: 14px 0;
      }
      .verdict-malicious { background: #fef2f2; border-color: #ef4444; }
      .verdict-suspicious { background: #fffbeb; border-color: #f59e0b; }
      .verdict-benign { background: #ecfdf5; border-color: #10b981; }
      .verdict-heading { font-size: 19px; font-weight: 800; }
      .verdict-malicious .verdict-heading { color: #b91c1c; }
      .verdict-suspicious .verdict-heading { color: #b45309; }
      .verdict-benign .verdict-heading { color: #047857; }
      .verdict-score {
        font-size: 22px; font-weight: 800; white-space: nowrap; color: #0f172a;
        padding: 6px 14px; border-radius: 7px; background: rgba(255, 255, 255, 0.9);
        border: 1px solid rgba(15, 23, 42, 0.08);
      }
      .meta { font-size: 12px; color: #475569; margin-top: 5px; }

      /* 4-Step Pipeline Visualizer */
      .pipeline-grid {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 10px;
        margin-top: 10px;
      }
      .step-card {
        border: 1.5px solid #cbd5e1;
        border-radius: 7px;
        padding: 11px 12px;
      }
      .done-safe { border-color: #10b981; background: #ecfdf5; }
      .done-warn { border-color: #f59e0b; background: #fffbeb; }
      .done-danger { border-color: #ef4444; background: #fef2f2; }
      .done-neutral { border-color: #6366f1; background: #eef2ff; }
      .step-badge {
        display: inline-block; font-size: 11px; font-weight: 700;
        padding: 1px 7px; border-radius: 4px; background: rgba(255,255,255,0.85);
        color: #334155; margin-bottom: 5px;
      }
      .step-title { font-size: 13px; font-weight: 700; color: #0f172a; margin-bottom: 3px; }
      .step-info { font-size: 12px; color: #475569; line-height: 1.4; }
      .mini-bar-wrap { height: 7px; background: #e2e8f0; border-radius: 99px; overflow: hidden; margin: 7px 0 4px; }
      .mini-bar-fill { height: 100%; border-radius: 99px; width: 0%; }

      /* Risk Gauge */
      .gauge-wrap { margin-top: 16px; }
      .gauge-track {
        height: 14px; border-radius: 99px; position: relative;
        background: linear-gradient(90deg, #10b981 0%, #10b981 40%, #f59e0b 40%, #f59e0b 70%, #ef4444 70%, #ef4444 100%);
      }
      .gauge-marker {
        position: absolute; top: -4px; left: 0%; width: 10px; height: 22px;
        background: #0f172a; border: 2px solid #ffffff; border-radius: 4px;
        transform: translateX(-50%);
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.4);
      }
      .gauge-labels {
        display: flex; justify-content: space-between; font-size: 11.5px; color: #64748b; margin-top: 6px;
      }

      /* 3 Module Metric Cards */
      .metrics-row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 16px; }
      .metric-card {
        background: #ffffff; border: 1px solid #cbd5e1; border-top: 4px solid #3b82f6;
        border-radius: 7px; padding: 12px 14px;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.04);
      }
      .st-danger { border-top-color: #ef4444; }
      .st-warn { border-top-color: #f59e0b; }
      .st-safe { border-top-color: #10b981; }
      .metric-title { font-size: 11.5px; font-weight: 700; color: #64748b; text-transform: uppercase; }
      .metric-val { font-size: 17px; font-weight: 700; margin: 4px 0; color: #0f172a; }
      .metric-note { font-size: 12.5px; color: #475569; line-height: 1.45; }

      /* Clean Tables & Tags */
      .clean-table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 6px; background: #ffffff; }
      .clean-table th, .clean-table td { text-align: left; padding: 8px 9px; border-bottom: 1px solid #e2e8f0; color: #1e293b; }
      .clean-table th { background: #f8fafc; font-size: 12px; color: #475569; font-weight: 700; }
      .tag { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 11.5px; font-weight: 700; }
      .tag-pass { background: #d1fae5; color: #065f46; }
      .tag-fail { background: #fee2e2; color: #991b1b; }
      .tag-muted { background: #e2e8f0; color: #334155; }
      .token-pill {
        display: inline-block; padding: 3px 8px; margin: 3px; border-radius: 5px;
        font-family: Consolas, monospace; font-size: 12px; font-weight: 600;
      }
      .tok-risk { background: #fee2e2; color: #991b1b; border: 1px solid #fca5a5; }
      .tok-safe { background: #d1fae5; color: #065f46; border: 1px solid #6ee7b7; }
      .code-line {
        background: #f8fafc; border: 1px solid #e2e8f0; padding: 7px 10px;
        border-radius: 5px; font-size: 12px; word-break: break-all; margin-bottom: 8px;
        font-family: Consolas, monospace; color: #0f172a;
      }
      .preview-box {
        background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px;
        border-radius: 5px; font-size: 12px; white-space: pre-wrap; max-height: 180px;
        overflow-y: auto; color: #334155; font-family: Consolas, monospace;
      }

      @media (max-width: 760px) {
        .pipeline-grid { grid-template-columns: repeat(2, 1fr); }
        .metrics-row { grid-template-columns: 1fr; }
      }
    </style>
    """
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
        pass

    return result


# ---------------------------------------------------------------------------
# Session State Initialization
# ---------------------------------------------------------------------------
samples = load_sample_emails()
sample_map = {s["label"]: s for s in samples}

if "scan_count" not in st.session_state:
    st.session_state["scan_count"] = 0
if "raw_email_text" not in st.session_state:
    st.session_state["raw_email_text"] = ""
if "last_result" not in st.session_state:
    st.session_state["last_result"] = None

# ---------------------------------------------------------------------------
# Top Navigation Bar (Matches Local frontend/index.html)
# ---------------------------------------------------------------------------
render_html(
    f"""
    <div class="topbar">
      <div>
        <div class="brand">FETRAC-GX</div>
        <div class="sub">AI-Based Email Threat Detection &amp; Forensic Traceability System</div>
      </div>
      <div class="session-pill">Scans: {st.session_state['scan_count']}</div>
    </div>
    """
)

# ---------------------------------------------------------------------------
# White Input Card
# ---------------------------------------------------------------------------
with st.container(border=True):
    render_html('<div class="card-h2">Email Threat Analyzer</div>')
    render_html(
        '<p class="hint">Choose a sample email, upload a <code>.eml</code> file, or paste any email to watch how FETRAC-GX detects if it is genuine or malicious.</p>'
    )

    c1, c2 = st.columns([1.3, 1])
    with c1:
        chosen_label = st.selectbox(
            "Test sample (25 emails):",
            options=["-- Select sample email --"] + list(sample_map.keys()),
            index=0,
        )
        if chosen_label != "-- Select sample email --":
            if st.session_state.get("active_sample") != chosen_label:
                st.session_state["active_sample"] = chosen_label
                st.session_state["raw_email_text"] = sample_map[chosen_label]["raw"]

    with c2:
        uploaded = st.file_uploader("Or upload .eml / .txt:", type=["eml", "txt"])
        if uploaded is not None:
            file_bytes = uploaded.getvalue().decode("utf-8", errors="replace")
            if file_bytes.strip() and st.session_state.get("active_sample") != uploaded.name:
                st.session_state["raw_email_text"] = file_bytes
                st.session_state["active_sample"] = uploaded.name

    raw_input = st.text_area(
        "Raw Email (From, To, Subject, Body — raw server headers optional)",
        key="raw_email_text",
        height=205,
        placeholder="Paste email here (From, To, Subject, Body — raw server headers optional)...",
        label_visibility="collapsed",
    )

    b1, b2, _ = st.columns([1.2, 0.8, 3])
    with b1:
        analyze_clicked = st.button("Analyze Email", type="primary", use_container_width=True)
    with b2:
        clear_clicked = st.button("Clear", type="secondary", use_container_width=True)

if clear_clicked:
    st.session_state["raw_email_text"] = ""
    st.session_state["last_result"] = None
    st.session_state["active_sample"] = None
    st.rerun()

if analyze_clicked:
    if len(raw_input.strip()) < 5:
        st.warning("Please paste an email or choose a sample email first.")
    else:
        src_name = st.session_state.get("active_sample") or "paste"
        st.session_state["last_result"] = run_fetrac_pipeline(raw_input, source_tag=src_name)
        st.session_state["scan_count"] += 1
        st.rerun()

# ---------------------------------------------------------------------------
# Neatly Arranged White Result Cards (with Smooth Keyframe Animations)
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
    sc_pct = int(round(m2["score"] * 100))
    sh_pct = int(round(m3["score"] * 100))
    pii_total = sum(m1["pii_masked"]["counts"].values()) if isinstance(m1["pii_masked"].get("counts"), dict) else 0
    gauge_pos = min(max(risk_pct, 1), 99)
    anim_id = res["id"].replace("-", "")

    # Dynamic per-scan keyframes so animations smoothly replay on every scan
    render_html(
        f"""
        <style>
          @keyframes bar1_{anim_id} {{ from {{ width: 0%; }} to {{ width: 100%; }} }}
          @keyframes bar2_{anim_id} {{ from {{ width: 0%; }} to {{ width: {sc_pct}%; }} }}
          @keyframes bar3_{anim_id} {{ from {{ width: 0%; }} to {{ width: {max(sh_pct, 12)}%; }} }}
          @keyframes bar4_{anim_id} {{ from {{ width: 0%; }} to {{ width: {risk_pct}%; }} }}
          @keyframes slide_{anim_id} {{
            0%   {{ left: 0%; transform: translateX(-50%) scale(0.9); }}
            80%  {{ left: {gauge_pos}%; transform: translateX(-50%) scale(1.12); }}
            100% {{ left: {gauge_pos}%; transform: translateX(-50%) scale(1.0); }}
          }}
          .b1-{anim_id} {{ animation: bar1_{anim_id} 0.55s cubic-bezier(0.22, 1, 0.36, 1) 0.05s forwards; }}
          .b2-{anim_id} {{ animation: bar2_{anim_id} 0.65s cubic-bezier(0.22, 1, 0.36, 1) 0.20s forwards; }}
          .b3-{anim_id} {{ animation: bar3_{anim_id} 0.65s cubic-bezier(0.22, 1, 0.36, 1) 0.35s forwards; }}
          .b4-{anim_id} {{ animation: bar4_{anim_id} 0.75s cubic-bezier(0.22, 1, 0.36, 1) 0.50s forwards; }}
          .gm-{anim_id} {{ animation: slide_{anim_id} 0.95s cubic-bezier(0.22, 1, 0.36, 1) 0.30s forwards; }}
        </style>
        """
    )

    # 1. Verdict Banner
    render_html(
        f"""
        <div class="verdict-box verdict-{verdict}">
          <div style="flex:1;">
            <div class="verdict-heading">{html.escape(m6.get('friendly_label', verdict.upper()))}</div>
            <div style="font-size:13.5px; color:#1e293b; margin-top:2px;">{html.escape(m6.get('headline', ''))}</div>
            <div class="meta">
              Scan ID: <code>{res['id']}</code> &nbsp;•&nbsp; Latency: <strong>{res['latency_ms']} ms</strong> &nbsp;•&nbsp; Fusion Mode: <code>{html.escape(m6.get('fusion_mode', 'standard'))}</code>
            </div>
          </div>
          <div class="verdict-score">{risk_pct}% Risk</div>
        </div>
        """
    )

    # 2. Internal Pipeline Visualizer Card + Animated Risk Gauge
    m2_cls = "done-danger" if sc_pct >= 65 else ("done-warn" if sc_pct >= 35 else "done-safe")
    m2_bar = "#ef4444" if sc_pct >= 65 else ("#f59e0b" if sc_pct >= 35 else "#10b981")
    m3_cls = "done-danger" if m3["failed_checks"] >= 3 else ("done-warn" if m3["failed_checks"] >= 1 else "done-safe")
    m3_bar = "#ef4444" if m3["failed_checks"] >= 3 else ("#f59e0b" if m3["failed_checks"] >= 1 else "#10b981")
    m6_cls = "done-danger" if verdict == "malicious" else ("done-warn" if verdict == "suspicious" else "done-safe")
    m6_bar = "#ef4444" if verdict == "malicious" else ("#f59e0b" if verdict == "suspicious" else "#10b981")

    render_html(
        f"""
        <div class="white-card">
          <div class="card-h3">How FETRAC-GX Detected This Email (Internal Pipeline)</div>
          <div class="pipeline-grid">
            <div class="step-card done-neutral">
              <div class="step-badge">Step 1 • M1</div>
              <div class="step-title">Acquisition</div>
              <div class="mini-bar-wrap"><div class="mini-bar-fill b1-{anim_id}" style="background:#6366f1;"></div></div>
              <div class="step-info">{len(m1['urls'])} URL(s), {len(m1['attachments'])} file(s), {pii_total} PII masked.</div>
            </div>
            <div class="step-card {m2_cls}">
              <div class="step-badge">Step 2 • M2</div>
              <div class="step-title">Content &amp; BEC AI</div>
              <div class="mini-bar-wrap"><div class="mini-bar-fill b2-{anim_id}" style="background:{m2_bar};"></div></div>
              <div class="step-info">Content risk s_c = {sc_pct}% (ML {round(m2['ml_probability']*100)}%).</div>
            </div>
            <div class="step-card {m3_cls}">
              <div class="step-badge">Step 3 • M3 &amp; M4</div>
              <div class="step-title">Headers &amp; Origin</div>
              <div class="mini-bar-wrap"><div class="mini-bar-fill b3-{anim_id}" style="background:{m3_bar};"></div></div>
              <div class="step-info">{m3['failed_checks']}/6 checks failed • Origin C_o = {m4['origin_confidence']:.2f}.</div>
            </div>
            <div class="step-card {m6_cls}">
              <div class="step-badge">Step 4 • M6</div>
              <div class="step-title">Risk Fusion</div>
              <div class="mini-bar-wrap"><div class="mini-bar-fill b4-{anim_id}" style="background:{m6_bar};"></div></div>
              <div class="step-info">Fused Risk R = {risk_pct}% → {verdict.upper()}.</div>
            </div>
          </div>
          <div class="gauge-wrap">
            <div class="gauge-track">
              <div class="gauge-marker gm-{anim_id}"></div>
            </div>
            <div class="gauge-labels">
              <span>0% Benign (&lt;40%)</span>
              <span>40% Suspicious (40–69%)</span>
              <span>70% Malicious (≥70%)</span>
              <span>100%</span>
            </div>
          </div>
        </div>
        """
    )

    # 3. Three Module Summary Cards
    cards = m6.get("simple_cards", [])
    if cards:
        cards_html = '<div class="metrics-row">'
        for card in cards:
            st_cls = "st-danger" if card.get("status") == "danger" else ("st-warn" if card.get("status") == "warn" else "st-safe")
            cards_html += (
                f'<div class="metric-card {st_cls}">'
                f'<div class="metric-title">{html.escape(card.get("title", ""))}</div>'
                f'<div class="metric-val">{html.escape(card.get("badge", ""))}</div>'
                f'<div class="metric-note">{html.escape(card.get("summary", ""))}</div>'
                f'</div>'
            )
        cards_html += "</div>"
        render_html(cards_html)

    # 4. Technical Evidence White Card (SHAP + 6-Check Headers + M4 Hops + M1 Digest)
    tokens = m2.get("token_shap", [])
    if tokens:
        shap_html = "".join(
            f'<span class="token-pill {"tok-risk" if t["shap_value"] >= 0 else "tok-safe"}">'
            f'{html.escape(t["token"])} ({"+" if t["shap_value"] >= 0 else ""}{t["shap_value"]:.3f})</span>'
            for t in tokens[:12]
        )
    else:
        shap_html = '<span class="hint">No strong token attributions for this email.</span>'

    m3_rows = ""
    for chk in m3.get("checks", []):
        status = chk.get("status", "unknown")
        tag_cls = "tag-pass" if status == "pass" else ("tag-fail" if status == "fail" else "tag-muted")
        tag_txt = "PASS" if status == "pass" else ("FAIL" if status == "fail" else "N/A")
        m3_rows += (
            f"<tr><td><strong>{html.escape(chk['name'])}</strong></td>"
            f'<td><span class="tag {tag_cls}">{tag_txt}</span></td>'
            f"<td>{html.escape(chk['detail'])}</td></tr>"
        )

    hops = m4.get("hop_chain", [])
    if hops:
        hop_rows = ""
        for h in hops:
            star = " ★ j*" if h.get("is_earliest_reliable") else ""
            hop_rows += (
                f"<tr><td>Rc_{h['hop_index']}{star}</td>"
                f"<td><code>{html.escape(str(h['ip']))}</code></td>"
                f"<td>{h['consistency_c']}</td>"
                f"<td><strong>{h['trust_T']}</strong></td>"
                f"<td>{html.escape(str(h['city']))}, {html.escape(str(h['country']))} ({html.escape(str(h['asn']))})</td>"
                f"<td>{html.escape(str(h['note']))}</td></tr>"
            )
        m4_html = (
            '<table class="clean-table"><thead><tr>'
            "<th>Hop</th><th>IP Address</th><th>c_i</th><th>Trust T</th><th>Location &amp; ASN</th><th>Notes</th>"
            f"</tr></thead><tbody>{hop_rows}</tbody></table>"
        )
    else:
        m4_html = '<p class="hint">No raw SMTP Received headers were present (content-first adaptive fusion applied).</p>'

    render_html(
        f"""
        <div class="white-card">
          <div class="card-h3">Detailed Forensic Evidence</div>
          <div class="card-h4">M2 — Top Word Signals (Linear SHAP)</div>
          <div>{shap_html}</div>
          <div class="card-h4">M3 — Six-Check Header Authentication (s_h = {m3['score']:.2f})</div>
          <table class="clean-table">
            <thead><tr><th style="width:28%;">Check</th><th style="width:14%;">Status</th><th>Detail</th></tr></thead>
            <tbody>{m3_rows}</tbody>
          </table>
          <div class="card-h4">M4 — Origin Hop-Trust Chain (C_o = {m4['origin_confidence']:.2f} • {html.escape(str(m4['country']))})</div>
          {m4_html}
          <div class="card-h4">M1 — SHA-256 Digest &amp; PII-Masked Preview</div>
          <div class="code-line">Original Email SHA-256: {html.escape(m1['sha256_raw'])}</div>
          <div class="preview-box">{html.escape(m1['pii_masked']['body'])}</div>
        </div>
        """
    )

    st.download_button(
        label="Download Forensic JSON Report",
        data=json.dumps(res, indent=2),
        file_name=f"FETRAC_GX_Report_{res['id']}.json",
        mime="application/json",
    )
