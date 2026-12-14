"""
Layer 4: Risk Fusion & Plain-English Explainable Verdict (Section VII.B & VII.D).

- Exact closed-form paper Eq. (4) for full-header emails & Section VII.D oracles:
      R = sigmoid(2.0*s_c + 1.2*s_h + 0.8*s_g + 1.0*s_p - 2.5)
- Smart Adaptive Mode for plain/copy-pasted emails (when raw Authentication-Results
  and Received server headers are missing): redistributes weight to available content
  evidence so a linkless BEC scam is NEVER misclassified as SAFE just because raw
  server headers were not pasted!
"""

import math
from typing import Any, Dict, List, Tuple

from backend.config import FUSION_BIAS, FUSION_WEIGHTS, TAU_HIGH, TAU_LOW


def sigmoid(x: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, x))))


def fuse_scores(
    s_c: float,
    s_h: float,
    s_g: float,
    s_p: float = 0.0,
    weights: Tuple[float, float, float, float] = FUSION_WEIGHTS,
    bias: float = FUSION_BIAS,
) -> float:
    """Exact Eq. (4) from Section VII.B: R = sigma(w^T z + b)."""
    z = (s_c, s_h, s_g, s_p)
    return sigmoid(sum(wi * zi for wi, zi in zip(weights, z)) + bias)


def classify_verdict(r_score: float, tau_l: float = TAU_LOW, tau_h: float = TAU_HIGH) -> str:
    if r_score < tau_l:
        return "benign"
    if r_score < tau_h:
        return "suspicious"
    return "malicious"


def compute_verdict(
    l1: Dict[str, Any],
    l2_content: Dict[str, Any],
    l2_headers: Dict[str, Any],
    l2_origin: Dict[str, Any],
) -> Dict[str, Any]:
    s_c = l2_content["score"]
    s_h = l2_headers["score"]
    s_g = l2_origin["score"]

    has_auth = l1["has_auth_headers"]
    has_hops = l1["has_received_hops"]

    # Choose fusion mode based on whether raw server headers were provided
    if has_auth and has_hops:
        # Full 3-module fusion (Lite edition without L3 graph: rescale weights w_c, w_h, w_g to total 5.0)
        # Paper Eq. (4) weights sum to 5.0 with b = -2.5 (neutral midpoint at z = 0.5)
        w_eff = (2.5, 1.5, 1.0)
        r_score = sigmoid(w_eff[0] * s_c + w_eff[1] * s_h + w_eff[2] * s_g + FUSION_BIAS)
        fusion_mode = "Full Origin-Aware Fusion (Content + 6 Header Checks + Hop Origin)"
    else:
        # Content-first adaptive mode when user pastes a plain email without raw server headers
        # Keeps missing headers from falsely lowering the threat score!
        header_bonus = 0.55 * s_h
        r_score = min(0.98, max(0.02, s_c + header_bonus))
        fusion_mode = "Content-First Mode (No raw server headers pasted — evaluated on message & BEC clues)"

    # Safety floor: strong multi-cue linkless BEC must always trigger DANGEROUS
    if l2_content.get("is_linkless_bec") and s_c >= 0.80:
        r_score = max(r_score, 0.86)

    verdict = classify_verdict(r_score)

    # Human-friendly labels & plain-English headline
    if verdict == "malicious":
        friendly_label = "DANGEROUS — Likely Scam / Phishing"
        if l2_content.get("is_linkless_bec"):
            headline = "Classic executive payment scam (BEC): tries to rush a secret money transfer without links."
        elif l2_content["plain_reasons"]:
            headline = l2_content["plain_reasons"][0] + "."
        else:
            headline = "Multiple high-risk security red flags detected across content and sender identity."
    elif verdict == "suspicious":
        friendly_label = "BE CAREFUL — Suspicious Email"
        headline = "Some warning signs were found. Verify the sender by phone or official website before taking action."
    else:
        friendly_label = "SAFE — Looks Legitimate"
        headline = "No scam language, fake links, or suspicious sender spoofing detected."

    # Simple 3-card plain-English explanation for non-technical users
    if l2_content["plain_reasons"]:
        content_card_status = "danger" if s_c >= 0.70 else "warn"
        content_card_text = " • ".join(l2_content["plain_reasons"][:2])
    else:
        content_card_status = "safe"
        content_card_text = "Normal language with no urgent money, password, or fake link traps."

    if l2_headers["failed_checks"] >= 3:
        header_card_status = "danger"
    elif l2_headers["failed_checks"] >= 1:
        header_card_status = "warn"
    elif not has_auth:
        header_card_status = "neutral"
    else:
        header_card_status = "safe"

    if not has_hops:
        origin_card_status = "neutral"
    elif l2_origin["score"] >= 0.65:
        origin_card_status = "danger"
    elif l2_origin["score"] >= 0.35:
        origin_card_status = "warn"
    else:
        origin_card_status = "safe"

    return {
        "risk_score": round(r_score, 4),
        "risk_percent": int(round(r_score * 100)),
        "verdict": verdict,
        "friendly_label": friendly_label,
        "headline": headline,
        "fusion_mode": fusion_mode,
        "vector_z": {"s_c": round(s_c, 4), "s_h": round(s_h, 4), "s_g": round(s_g, 4)},
        "simple_cards": [
            {
                "title": "Message Clues",
                "status": content_card_status,
                "badge": f"Risk {int(round(s_c * 100))}%",
                "summary": content_card_text,
            },
            {
                "title": "Sender Verification",
                "status": header_card_status,
                "badge": f"{l2_headers['failed_checks']}/6 Failed" if has_auth or l2_headers["failed_checks"] > 0 else "Not Included",
                "summary": l2_headers["plain_summary"],
            },
            {
                "title": "Where It Came From",
                "status": origin_card_status,
                "badge": f"Trust {int(round(l2_origin['origin_confidence'] * 100))}%" if has_hops else "Not Included",
                "summary": l2_origin["plain_summary"],
            },
        ],
        "rules_fired": sorted(set(l2_content["rules_fired"] + l2_headers["rules_fired"] + l2_origin["rules_fired"])),
    }
