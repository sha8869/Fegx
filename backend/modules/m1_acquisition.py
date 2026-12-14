"""
Layer 1: Acquisition, Smart Email Parsing, Homoglyph Normalization, PII Masking & SHA-256.
Handles BOTH:
  - Full raw RFC 5322 / .eml files (with Received & Authentication-Results headers)
  - Plain human-pasted emails (even with blank lines between From / To / Subject / Body:)
"""

import email
import hashlib
import html
import ipaddress
import re
import unicodedata
from email.header import decode_header
from email.utils import parseaddr, parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple


HOMOGLYPH_MAP = {
    "\u0430": "a", "\u0410": "A",
    "\u0435": "e", "\u0415": "E",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C",
    "\u0445": "x", "\u0425": "X",
    "\u0443": "y", "\u0423": "Y",
    "\u0456": "i", "\u0406": "I",
    "\u0455": "s", "\u0405": "S",
    "\u04bb": "h", "\u041d": "H",
    "\u041c": "M", "\u0422": "T",
    "\u03b1": "a", "\u03bf": "o",
    "\u03c1": "p", "\u0391": "A",
}

INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff\u00ad]")
URL_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
HREF_RE = re.compile(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', re.IGNORECASE | re.DOTALL)
IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")

PII_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
PII_PHONE_RE = re.compile(r"(?<!\w)(\+?\d[\d\s\-()]{8,16}\d)(?!\w)")
PII_ACCOUNT_RE = re.compile(r"\b(?:\d{4}[\s-]){3}\d{4}\b")

KNOWN_HEADER_RE = re.compile(
    r"^(From|To|Subject|Date|Reply-To|Return-Path|Delivered-To|Message-ID|MIME-Version|Content-Type|Received|Authentication-Results|Received-SPF|DKIM-Signature)\s*:",
    re.IGNORECASE,
)


def _preprocess_human_pasted_email(raw_email: str) -> str:
    """
    Fix common formatting in human-pasted emails where users put blank lines between
    From:, To:, Subject:, and a 'Body:' marker (which would otherwise break RFC 5322 parsing).
    Leaves standard raw .eml files untouched.
    """
    lines = raw_email.replace("\r\n", "\n").split("\n")
    # If there's already a Received or MIME-Version header, treat as standard RFC 5322
    if any(re.match(r"^(Received|MIME-Version|Authentication-Results):", l, re.I) for l in lines[:20]):
        return raw_email

    header_lines: List[str] = []
    body_lines: List[str] = []
    in_body = False

    for line in lines:
        stripped = line.strip()
        if not in_body:
            if stripped == "":
                continue
            if re.match(r"^Body\s*:?\s*$", stripped, re.IGNORECASE):
                in_body = True
                continue
            if KNOWN_HEADER_RE.match(stripped):
                header_lines.append(stripped)
                continue
            in_body = True
            body_lines.append(line)
        else:
            body_lines.append(line)

    if header_lines:
        return "\n".join(header_lines) + "\n\n" + "\n".join(body_lines).strip()
    return raw_email


def _decode_mime_header(value: Optional[str]) -> str:
    if not value:
        return ""
    parts = decode_header(value)
    out = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            out.append(chunk.decode(charset or "utf-8", errors="replace"))
        else:
            out.append(chunk)
    return "".join(out).strip()


def normalize_homoglyphs(text: str) -> Tuple[str, int, int]:
    invisible_count = len(INVISIBLE_CHARS_RE.findall(text))
    cleaned = INVISIBLE_CHARS_RE.sub("", text)
    homoglyph_count = 0
    out_chars = []
    for ch in cleaned:
        if ch in HOMOGLYPH_MAP:
            out_chars.append(HOMOGLYPH_MAP[ch])
            homoglyph_count += 1
        else:
            out_chars.append(ch)
    return unicodedata.normalize("NFKC", "".join(out_chars)), homoglyph_count, invisible_count


def mask_pii(text: str) -> Tuple[str, Dict[str, int]]:
    counts = {"emails_masked": 0, "phones_masked": 0, "accounts_masked": 0}

    def _acct(m):
        counts["accounts_masked"] += 1
        return "[REDACTED-ACCOUNT]"

    def _eml(m):
        counts["emails_masked"] += 1
        return f"{m.group(1)}***@{m.group(2)}"

    def _phn(m):
        s = m.group(1)
        if "." in s or ":" in s:
            return s
        digits = re.sub(r"\D", "", s)
        if len(digits) < 10 or len(digits) > 15:
            return s
        counts["phones_masked"] += 1
        return "[REDACTED-PHONE]"

    masked = PII_ACCOUNT_RE.sub(_acct, text)
    masked = PII_EMAIL_RE.sub(_eml, masked)
    masked = PII_PHONE_RE.sub(_phn, masked)
    return masked, counts


def is_public_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private and not (
            ip in ipaddress.ip_network("192.0.2.0/24")
            or ip in ipaddress.ip_network("198.51.100.0/24")
            or ip in ipaddress.ip_network("203.0.113.0/24")
        ):
            return False
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return False


def _parse_received_header(raw_hop: str, index: int) -> Dict[str, Any]:
    collapsed = " ".join(raw_hop.split())
    from_match = re.search(r"\bfrom\s+([^\s(]+)", collapsed, re.IGNORECASE)
    by_match = re.search(r"\bby\s+([^\s(;]+)", collapsed, re.IGNORECASE)
    paren_match = re.search(r"\(([^)]+)\)", collapsed)

    helo_name = from_match.group(1).strip("[]") if from_match else None
    by_host = by_match.group(1).strip("[]") if by_match else None

    rdns_name = None
    ip_addr = None
    if paren_match:
        inside = paren_match.group(1)
        ip_m = IPV4_RE.search(inside)
        if ip_m:
            ip_addr = ip_m.group(1)
        parts = inside.split()
        if parts and not IPV4_RE.fullmatch(parts[0].strip("[]")):
            rdns_name = parts[0].strip("[]")
    if not ip_addr:
        ip_m = IPV4_RE.search(collapsed)
        if ip_m:
            ip_addr = ip_m.group(1)

    ts_iso, ts_epoch = None, None
    if ";" in collapsed:
        try:
            dt = parsedate_to_datetime(collapsed.rsplit(";", 1)[1].strip())
            ts_iso = dt.isoformat()
            ts_epoch = dt.timestamp()
        except Exception:
            pass

    return {
        "hop_index": index,
        "from_helo": helo_name,
        "rdns": rdns_name,
        "by_host": by_host,
        "ip": ip_addr,
        "is_public_ip": is_public_ip(ip_addr),
        "timestamp_iso": ts_iso,
        "timestamp_epoch": ts_epoch,
    }


def _strip_html(raw_html: str) -> str:
    text = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", raw_html, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    return " ".join(html.unescape(text).split())


def parse_email(raw_email: str) -> Dict[str, Any]:
    raw_bytes = raw_email.encode("utf-8", errors="replace")
    sha256_raw = hashlib.sha256(raw_bytes).hexdigest()

    cleaned_raw = _preprocess_human_pasted_email(raw_email)
    msg = email.message_from_string(cleaned_raw)

    from_raw = _decode_mime_header(msg.get("From", ""))
    reply_to_raw = _decode_mime_header(msg.get("Reply-To", ""))
    return_path_raw = _decode_mime_header(msg.get("Return-Path", ""))
    to_raw = _decode_mime_header(msg.get("To", ""))
    subject_raw = _decode_mime_header(msg.get("Subject", ""))
    auth_results = _decode_mime_header(msg.get("Authentication-Results", ""))
    received_spf = _decode_mime_header(msg.get("Received-SPF", ""))
    dkim_sig = _decode_mime_header(msg.get("DKIM-Signature", ""))

    from_name, from_addr = parseaddr(from_raw)
    _, reply_to_addr = parseaddr(reply_to_raw)
    _, return_path_addr = parseaddr(return_path_raw)
    _, to_addr = parseaddr(to_raw)

    from_domain = from_addr.split("@")[1].lower() if "@" in from_addr else ""
    reply_to_domain = reply_to_addr.split("@")[1].lower() if "@" in reply_to_addr else ""
    return_path_domain = return_path_addr.split("@")[1].lower() if "@" in return_path_addr else ""

    received_headers = msg.get_all("Received", [])
    received_hops = [_parse_received_header(h, idx + 1) for idx, h in enumerate(received_headers)]

    plain_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[Dict[str, Any]] = []
    anchor_mismatches: List[Dict[str, str]] = []

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", "")).lower()
            filename = part.get_filename()
            if filename or "attachment" in disp:
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    {
                        "filename": _decode_mime_header(filename or "unnamed.bin"),
                        "content_type": ctype,
                        "size_bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                )
            elif ctype == "text/plain":
                payload = part.get_payload(decode=True)
                if payload is not None:
                    plain_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
            elif ctype == "text/html":
                payload = part.get_payload(decode=True)
                if payload is not None:
                    html_parts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))
    else:
        payload = msg.get_payload(decode=True)
        body_str = (
            payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            if payload is not None
            else str(msg.get_payload() or "")
        )
        if msg.get_content_type() == "text/html":
            html_parts.append(body_str)
        else:
            plain_parts.append(body_str)

    raw_html_joined = "\n".join(html_parts)
    body_text = "\n".join(plain_parts).strip()
    if not body_text and raw_html_joined:
        body_text = _strip_html(raw_html_joined)

    urls_set = set(URL_RE.findall(body_text))
    for href, anchor_html in HREF_RE.findall(raw_html_joined):
        href_clean = href.strip()
        if href_clean.lower().startswith(("http://", "https://")):
            urls_set.add(href_clean)
        anchor_text = _strip_html(anchor_html).strip()
        if anchor_text.lower().startswith(("http://", "https://")):
            a_host = re.sub(r"^https?://", "", anchor_text.lower()).split("/")[0]
            h_host = re.sub(r"^https?://", "", href_clean.lower()).split("/")[0]
            if a_host and h_host and a_host != h_host:
                anchor_mismatches.append({"displayed": anchor_text, "actual_href": href_clean})


    # Extract inline simulated/text attachments (e.g. "Simulated Attachment: Salary_Details_2026.exe")
    for att_m in re.finditer(r"(?:Simulated\s+)?Attachment\s*:\s*([^\s\n,;]+)", body_text, re.IGNORECASE):
        fname = att_m.group(1).strip()
        if not any(a["filename"].lower() == fname.lower() for a in attachments):
            attachments.append(
                {
                    "filename": fname,
                    "content_type": "application/octet-stream",
                    "size_bytes": 0,
                    "sha256": hashlib.sha256(fname.encode("utf-8")).hexdigest(),
                }
            )

    # Extract inline reply-to diversion in body if Reply-To header is absent
    if not reply_to_addr:
        rt_m = re.search(r"reply\s+to\s*:\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})", body_text, re.IGNORECASE)
        if rt_m:
            reply_to_addr = rt_m.group(1).lower()
            reply_to_domain = reply_to_addr.split("@")[1].lower()

    combined_raw = f"{subject_raw}\n{body_text}"
    normalized_text, homoglyph_count, invisible_count = normalize_homoglyphs(combined_raw)
    subject_norm, _, _ = normalize_homoglyphs(subject_raw)
    body_norm, _, _ = normalize_homoglyphs(body_text)

    masked_body, pii_counts = mask_pii(body_norm)
    masked_subject, _ = mask_pii(subject_norm)
    masked_from, _ = mask_pii(from_addr)
    masked_to, _ = mask_pii(to_addr)

    return {
        "sha256_raw": sha256_raw,
        "has_auth_headers": bool(auth_results or received_spf or dkim_sig),
        "has_received_hops": len(received_hops) > 0,
        "headers": {
            "from_raw": from_raw,
            "from_name": from_name,
            "from_addr": from_addr.lower(),
            "from_domain": from_domain,
            "reply_to_addr": reply_to_addr.lower(),
            "reply_to_domain": reply_to_domain,
            "return_path_addr": return_path_addr.lower(),
            "return_path_domain": return_path_domain,
            "to_addr": to_addr.lower(),
            "subject": subject_norm,
            "authentication_results": auth_results,
            "received_spf": received_spf,
            "dkim_signature_present": bool(dkim_sig),
        },
        "received_hops": received_hops,
        "urls": sorted(urls_set),
        "anchor_mismatches": anchor_mismatches,
        "attachments": attachments,
        "body_normalized": body_norm,
        "text_for_model": normalized_text,
        "pii_masked": {
            "from": masked_from,
            "to": masked_to,
            "subject": masked_subject,
            "body": masked_body,
            "counts": pii_counts,
        },
        "obfuscation": {
            "homoglyph_count": homoglyph_count,
            "invisible_char_count": invisible_count,
        },
    }
