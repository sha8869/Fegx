"""
Layer 2B: Six-Check Header & Authentication Analyzer (Section VII.B).
Exact formula: s_h = (1/6) * sum_{j=1..6} 1[check_j fails]
Unavailable DNS / server authentication results are recorded as 'unknown'.
"""

import re
from typing import Any, Dict, Optional, Tuple

from backend.config import PROTECTED_DOMAINS


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + (0 if ca == cb else 1)))
        prev = curr
    return prev[-1]


def _normalize_leet(s: str) -> str:
    return s.lower().replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("rn", "m")


def _check_lookalike(domain: str) -> Tuple[bool, Optional[str], Optional[str]]:
    if not domain:
        return False, None, None
    dom = domain.lower().strip()
    if dom in PROTECTED_DOMAINS:
        return False, None, None
    dom_label = dom.split(".")[0]
    dom_leet = _normalize_leet(dom_label)

    for brand in PROTECTED_DOMAINS:
        brand_label = brand.split(".")[0]
        if dom_leet == brand_label and dom_label != brand_label:
            return True, brand, f"Fake lookalike spelling impersonating {brand}"
        if brand_label in dom_leet and not dom.endswith("." + brand):
            return True, brand, f"Uses brand name '{brand_label}' inside unrelated domain '{dom}'"
        if len(brand_label) >= 5 and 0 < _levenshtein(dom_label, brand_label) <= 2:
            return True, brand, f"Very similar spelling to protected domain {brand}"
    return False, None, None


def _extract_auth_token(auth_results: str, mechanism: str) -> str:
    m = re.search(rf"\b{mechanism}\s*=\s*([a-zA-Z]+)", auth_results, re.IGNORECASE)
    if not m:
        return "unknown"
    val = m.group(1).lower()
    if val == "pass":
        return "pass"
    if val in ("fail", "softfail", "permerror", "temperror", "hardfail", "none"):
        return "fail"
    return "unknown"


def analyze_headers(parsed: Dict[str, Any]) -> Dict[str, Any]:
    h = parsed["headers"]
    auth_res = h.get("authentication_results", "") or ""
    received_spf = h.get("received_spf", "") or ""

    spf_status = _extract_auth_token(auth_res, "spf")
    if spf_status == "unknown" and received_spf:
        low = received_spf.lower()
        spf_status = "pass" if low.startswith("pass") else ("fail" if any(low.startswith(x) for x in ("fail", "softfail", "none")) else "unknown")

    dkim_status = _extract_auth_token(auth_res, "dkim")
    dmarc_status = _extract_auth_token(auth_res, "dmarc")

    from_dom = h.get("from_domain", "")
    rp_dom = h.get("return_path_domain", "")
    rt_dom = h.get("reply_to_domain", "")

    if not from_dom:
        align_status, align_detail = "unknown", "No sender domain found"
    elif rp_dom and rp_dom != from_dom and not rp_dom.endswith("." + from_dom):
        align_status, align_detail = "fail", f"Return-Path ({rp_dom}) does not match From ({from_dom})"
    elif dmarc_status == "fail":
        align_status, align_detail = "fail", "DMARC domain alignment failed"
    elif spf_status == "pass" and (not rp_dom or rp_dom == from_dom):
        align_status, align_detail = "pass", f"Sender domain aligned on {from_dom}"
    else:
        align_status, align_detail = "unknown", "Raw server authentication headers not included"

    inconsistencies = []
    if rt_dom and from_dom and rt_dom != from_dom:
        inconsistencies.append(f"Replies go to '{rt_dom}' instead of '{from_dom}'")
    if rp_dom and from_dom and rp_dom != from_dom:
        inconsistencies.append(f"Bounce path '{rp_dom}' differs from '{from_dom}'")
    if inconsistencies:
        cons_status, cons_detail = "fail", "; ".join(inconsistencies)
    elif from_dom:
        cons_status, cons_detail = "pass", "From, Reply-To, and Return-Path match"
    else:
        cons_status, cons_detail = "unknown", "Insufficient sender headers"

    lookalike_hit = None
    for label, dom in [("From", from_dom), ("Reply-To", rt_dom), ("Return-Path", rp_dom)]:
        is_la, brand, reason = _check_lookalike(dom)
        if is_la:
            lookalike_hit = (label, dom, reason)
            break
    if lookalike_hit:
        la_status, la_detail = "fail", f"{lookalike_hit[0]} domain '{lookalike_hit[1]}': {lookalike_hit[2]}"
    elif any(d.endswith((".invalid", ".local", ".internal")) for d in (from_dom, rt_dom, rp_dom) if d):
        la_status, la_detail = "fail", f"Invalid or non-existent sender domain ({from_dom or rt_dom})"
    else:
        la_status, la_detail = "pass", "No fake lookalike or invalid domain detected"

    checks = [
        {"id": "spf", "name": "SPF Check", "status": spf_status, "detail": f"SPF = {spf_status}"},
        {"id": "dkim", "name": "DKIM Signature", "status": dkim_status, "detail": f"DKIM = {dkim_status}"},
        {"id": "dmarc", "name": "DMARC Policy", "status": dmarc_status, "detail": f"DMARC = {dmarc_status}"},
        {"id": "alignment", "name": "Domain Alignment", "status": align_status, "detail": align_detail},
        {"id": "consistency", "name": "Sender Field Consistency", "status": cons_status, "detail": cons_detail},
        {"id": "lookalike", "name": "Lookalike Brand Check", "status": la_status, "detail": la_detail},
    ]

    failed = sum(1 for c in checks if c["status"] == "fail")
    unknown = sum(1 for c in checks if c["status"] == "unknown")
    s_h = failed / 6.0

    if not parsed["has_auth_headers"] and failed == 0:
        plain_summary = "No raw server headers pasted — sender identity could not be verified."
    elif failed >= 3:
        plain_summary = f"Failed {failed} of 6 security checks — strong sign of a spoofed or fake sender."
    elif failed >= 1:
        plain_summary = f"Failed {failed} of 6 security checks ({', '.join(c['name'] for c in checks if c['status']=='fail')})."
    else:
        plain_summary = "Passed sender authentication checks (SPF, DKIM, DMARC aligned)."

    return {
        "score": round(s_h, 4),
        "failed_checks": failed,
        "unknown_checks": unknown,
        "checks": checks,
        "plain_summary": plain_summary,
        "rules_fired": [f"HEADER_{c['id'].upper()}_FAIL" for c in checks if c["status"] == "fail"],
    }
