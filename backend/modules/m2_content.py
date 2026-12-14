"""
FETRAC-GX Module M2: Content, URL & BEC Detection (CPU TF-IDF + Logistic Regression).
- Calibrated classical core (no LLM prompt-injection surface, < 1 ms CPU inference).
- Correctly distinguishes legitimate transactional security notifications (e.g.
  "Password Successfully Updated — no further action is required") from actual
  credential phishing and linkless BEC payment scams.
"""

import math
import re
from collections import Counter
from typing import Any, Dict, List, Tuple

import numpy as np


TRAINING_CORPUS: List[Tuple[str, int]] = [
    # --- Threats (BEC, CEO Fraud, Phishing, Credential Harvest, Malware) ---
    ("Urgent wire transfer required today. Keep this strictly confidential while I am in board meeting. Send $48,500 to updated vendor IBAN account immediately.", 1),
    ("Confidential Immediate Payment Required. I am attending an important business meeting and cannot take calls. Complete urgent vendor payment today. Transfer to updated bank account details. Do not discuss with other employees.", 1),
    ("Urgent vendor payment required before 5 PM. Please transfer ₹4,85,000 to the updated bank account details provided in the attached payment instructions. Keep confidential and confirm once transfer is processed. Regards CEO.", 1),
    ("Your Microsoft 365 password expires in 2 hours. Verify your account immediately at http://185.220.101.45/login-verify to avoid suspension.", 1),
    ("Action Required: Suspicious sign-in detected on your PayPal account. Confirm billing details and credentials at paypa1-security.xyz to restore access.", 1),
    ("Are you at your desk? Purchase 10 Apple gift cards for a client presentation and send codes right away. Do not call me.", 1),
    ("FINAL NOTICE: Your mailbox quota is 99% full. Click here to upgrade storage or incoming emails will be permanently rejected.", 1),
    ("Updated banking instructions for Invoice #INV-9921. Please remit payment of $84,200 to our new offshore routing number instead of the previous bank.", 1),
    ("Security Alert: Unusual activity detected. Sign in to secure-micros0ft-auth.xyz immediately to verify credentials.", 1),
    ("Scan the attached QR code with your smartphone to complete mandatory MFA re-enrollment before 5 PM today or your payroll portal will be locked.", 1),
    ("Dear Customer, your KYC verification has failed. Update your HDFC bank netbanking password and OTP at hdfc-kyc-update.top within 24 hours.", 1),
    ("DocuSign: You have an urgent settlement agreement waiting for signature. Open the attached Remittance_Advice.pdf.exe to review.", 1),
    ("Confidential acquisition payment: CFO approved urgent same-day SWIFT transfer. Reply with confirmation once funds are wired.", 1),
    ("Immediate action needed: W-2 tax forms for all employees requested by auditors. Email the PDF archive directly to my personal address.", 1),
    ("Account suspended: Unauthorized login attempt detected. Reset your password at paypa1-security-center.info/auth.", 1),
    ("Overdue invoice attached. Confirm wire transfer payment today to avoid legal collection action.", 1),
    # --- Legitimate Corporate, Academic & Transactional Security Notifications ---
    ("Password Successfully Updated. Hello, your university account password was successfully updated. If you initiated this change, no further action is required. If you did not request this change, please contact the university IT support department immediately. We recommend keeping your account credentials confidential. Regards, University IT Security Team.", 0),
    ("Security Notification: Your password was changed on your student portal account. If this was you, no action is needed. If you did not make this change, contact the IT helpdesk.", 0),
    ("Two-factor authentication has been enabled on your account. If you initiated this change, you can safely ignore this message. Never share your password with anyone.", 0),
    ("Hi team, attached are the minutes from Tuesday's architecture review. Please add comments on the sprint roadmap before Thursday afternoon.", 0),
    ("Reminder: Quarterly engineering all-hands starts at 10:30 AM IST in Conference Room B. Slides will be shared on the internal wiki afterward.", 0),
    ("Thanks for submitting your pull request #412. The unit tests passed on CI, and I left two minor suggestions on the parser.", 0),
    ("Hello Priya, confirming our lunch meeting tomorrow at 1 PM near Bandra Kurla Complex. Let me know if the timing still works.", 0),
    ("Your monthly GitHub receipt for November is available in your billing dashboard. No action is required.", 0),
    ("Dear Students, the deadline for the Computer Networks lab report has been extended to Friday at 6 PM. Submit via the university LMS.", 0),
    ("Hi Rohit, here is the updated project schedule for Q1. We moved the database migration dry-run to next Wednesday.", 0),
    ("Good morning, the server maintenance window completed cleanly at 04:15 UTC with zero downtime reported.", 0),
    ("Please review the draft research paper section on evaluation metrics. Let's discuss Table IV during our call.", 0),
    ("Your flight booking confirmation for Mumbai to Bengaluru on 14 December is ready. Check-in opens 48 hours prior to departure.", 0),
    ("Hi Ananya, could you share the latest dataset split script when you get a chance? I want to verify the stratified seed.", 0),
    ("Hello everyone, HR has published the 2027 holiday calendar on the intranet portal. Reach out if you have any questions.", 0),
    ("Automated backup report: Daily PostgreSQL snapshot completed in 42 seconds. Checksum verified successfully.", 0),
]

TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
SUSPICIOUS_TLDS = {".xyz", ".top", ".click", ".ru", ".tk", ".ml", ".ga", ".cf", ".gq", ".info", ".pw", ".buzz"}
INVALID_TLDS = {".invalid", ".local", ".internal", ".localhost"}
SHORTENER_DOMAINS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}
DANGEROUS_EXTS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".hta", ".iso", ".xlsm", ".docm", ".jar", ".lnk"}
IPV4_HOST_RE = re.compile(r"^https?://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)", re.IGNORECASE)

# Safe transactional security notice pattern (linkless confirmation saying "no further action is required")
SAFE_NOTICE_RE = re.compile(
    r"\b(no further action is required|no action is (?:needed|required)|safely ignore this (?:email|message)|if you initiated this change)\b",
    re.IGNORECASE,
)

BEC_CUES = [
    (
        "money_transfer",
        "Requests an urgent money transfer or immediate invoice settlement",
        re.compile(r"\b(wire transfer|swift transfer|remit payment|vendor payment|please transfer|transfer\s+(?:₹|rs\.?|inr|\$|€|£)?\s*[\d,]+|beneficiary account|routing number|iban|updated bank account|payment instructions|outstanding invoice|immediate settlement|complete the payment immediately|avoid service interruption)\b", re.I),
    ),
    (
        "external_doc_lure",
        "Directs recipient to an unverified external document-sharing link",
        re.compile(r"\b(access the document through the following shared workspace|review required|shared workspace|upcoming submission deadline)\b", re.I),
    ),
    (
        "urgency_pressure",
        "Creates artificial urgency or deadline pressure",
        re.compile(r"\b(urgent|immediate payment|same-day|within \d+ hours|expires in \d+|final notice|before \d+\s*(am|pm))\b", re.I),
    ),
    (
        "secrecy_isolation",
        "Asks for secrecy and blocks phone/colleague verification",
        re.compile(r"\b(strictly confidential|transaction is confidential|cannot take (?:phone )?calls|do not call|do not discuss|important business meeting|closed-door|between us|other employees)\b", re.I),
    ),
    (
        "executive_impersonation",
        "Impersonates a senior executive (CEO/CFO/Director)",
        re.compile(r"\b(ceo|cfo|chief executive|managing director)\b", re.I),
    ),
    (
        "gift_card_lure",
        "Requests gift cards or voucher codes",
        re.compile(r"\b(gift card|itunes|apple card|scratch off|google play card)\b", re.I),
    ),
    (
        "credential_harvest",
        "Tries to steal login credentials, passwords, or OTP",
        re.compile(r"\b(verify your (account|credentials|identity)|password expires|account suspended|re-enroll mfa|reset your password|netbanking|otp|kyc verification)\b", re.I),
    ),
    (
        "qr_code_lure",
        "Uses a QR code phishing lure",
        re.compile(r"\b(qr code|scan the attached qr|scan.*smartphone)\b", re.I),
    ),
]


def _tokenize(text: str) -> List[str]:
    return TOKEN_RE.findall(text.lower())


class CalibratedTfidfLogReg:
    def __init__(self, l2_reg: float = 0.2, lr: float = 0.9, epochs: int = 350):
        self.l2_reg = l2_reg
        self.lr = lr
        self.epochs = epochs
        self.vocab: Dict[str, int] = {}
        self.idf: np.ndarray = np.array([])
        self.weights: np.ndarray = np.array([])
        self.bias: float = 0.0
        self.feature_means: np.ndarray = np.array([])

    def _featurize(self, docs: List[str], fit: bool = False) -> np.ndarray:
        tokenized = [_tokenize(d) for d in docs]
        if fit:
            df: Counter = Counter()
            for toks in tokenized:
                for t in set(toks):
                    df[t] += 1
            vocab_tokens = sorted(df.keys())
            self.vocab = {tok: i for i, tok in enumerate(vocab_tokens)}
            n_docs = len(docs)
            self.idf = np.array(
                [math.log((1.0 + n_docs) / (1.0 + df[t])) + 1.0 for t in vocab_tokens],
                dtype=np.float64,
            )

        mat = np.zeros((len(docs), len(self.vocab)), dtype=np.float64)
        for r, toks in enumerate(tokenized):
            if not toks:
                continue
            counts = Counter(toks)
            for tok, cnt in counts.items():
                col = self.vocab.get(tok)
                if col is not None:
                    mat[r, col] = (1.0 + math.log(cnt)) * self.idf[col]
            norm = np.linalg.norm(mat[r])
            if norm > 0:
                mat[r] /= norm
        return mat

    @staticmethod
    def _sigmoid(z: np.ndarray) -> np.ndarray:
        return 1.0 / (1.0 + np.exp(-np.clip(z, -30.0, 30.0)))

    def fit(self, texts: List[str], labels: List[int]) -> None:
        X = self._featurize(texts, fit=True)
        y = np.array(labels, dtype=np.float64)
        n, d = X.shape
        self.weights = np.zeros(d, dtype=np.float64)
        self.bias = 0.0
        for _ in range(self.epochs):
            preds = self._sigmoid(X @ self.weights + self.bias)
            err = preds - y
            self.weights -= self.lr * ((X.T @ err) / n + (self.l2_reg / n) * self.weights)
            self.bias -= self.lr * float(np.mean(err))
        self.feature_means = np.mean(X, axis=0)

    def predict_with_shap(self, text: str, top_k: int = 6) -> Tuple[float, List[Dict[str, Any]]]:
        x = self._featurize([text], fit=False)[0]
        logit = float(np.dot(self.weights, x) + self.bias)
        prob = float(1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit)))))
        inv_vocab = {idx: tok for tok, idx in self.vocab.items()}
        contribs = []
        for idx in np.where(x > 0)[0]:
            phi = float(self.weights[idx] * (x[idx] - self.feature_means[idx]))
            contribs.append({"token": inv_vocab[int(idx)], "shap_value": round(phi, 4)})
        contribs.sort(key=lambda item: abs(item["shap_value"]), reverse=True)
        return prob, contribs[:top_k]


class ContentDetector:
    def __init__(self):
        self.model = CalibratedTfidfLogReg()
        self.model.fit([t for t, _ in TRAINING_CORPUS], [y for _, y in TRAINING_CORPUS])

    def analyze(self, parsed: Dict[str, Any]) -> Dict[str, Any]:
        text = parsed["text_for_model"]
        ml_prob, token_shap = self.model.predict_with_shap(text)

        rules_fired: List[str] = []
        plain_reasons: List[str] = []
        heuristic_boost = 0.0

        # 1. URL checks
        for url in parsed["urls"]:
            if IPV4_HOST_RE.match(url):
                heuristic_boost += 0.18
                rules_fired.append("URL_IP_LITERAL")
                plain_reasons.append("Contains a raw IP address link instead of a real domain")
            host = re.sub(r"^https?://", "", url.lower()).split("/")[0].split(":")[0]
            if host in SHORTENER_DOMAINS:
                heuristic_boost += 0.12
                rules_fired.append("URL_SHORTENER")
                plain_reasons.append("Uses a shortened URL to hide the real destination")
            if any(host.endswith(tld) for tld in INVALID_TLDS):
                heuristic_boost += 0.35
                rules_fired.append("URL_INVALID_DOMAIN")
                plain_reasons.append(f"Contains an invalid or non-existent link domain ({host})")
            elif any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
                heuristic_boost += 0.14
                rules_fired.append("URL_SUSPICIOUS_TLD")
                plain_reasons.append(f"Links to a high-risk domain ({host})")

        if parsed["anchor_mismatches"]:
            heuristic_boost += 0.22
            rules_fired.append("URL_ANCHOR_MISMATCH")
            plain_reasons.append("Link text pretends to be a trusted site but points elsewhere")

        # 2. Attachment checks
        for att in parsed["attachments"]:
            fname = att["filename"].lower()
            if any(fname.endswith(ext) for ext in DANGEROUS_EXTS):
                heuristic_boost += 0.45
                rules_fired.append("ATT_DANGEROUS_EXT")
                plain_reasons.append(f"Contains a dangerous executable/macro attachment ({att['filename']})")
            if "qr" in fname and fname.endswith((".png", ".jpg", ".jpeg", ".pdf")):
                heuristic_boost += 0.25
                rules_fired.append("ATT_QR_IMAGE")
                plain_reasons.append(f"Contains a QR-code image attachment ({att['filename']}) used to bypass URL filters")
            if re.search(r"\.(pdf|docx?|xlsx?|txt)\.(exe|scr|js|vbs|bat|cmd)$", fname):
                heuristic_boost += 0.20
                rules_fired.append("ATT_DOUBLE_EXT")
                plain_reasons.append(f"Attachment uses a disguised double extension ({att['filename']})")

        # 3. BEC & Phishing cues
        bec_matches: List[str] = []
        for cue_id, cue_desc, pattern in BEC_CUES:
            if pattern.search(text):
                bec_matches.append(cue_id)
                rules_fired.append(f"CUE_{cue_id.upper()}")
                plain_reasons.append(cue_desc)
                heuristic_boost += 0.12 if cue_id in ("money_transfer", "secrecy_isolation", "credential_harvest", "gift_card_lure") else 0.08

        high_risk_bec = [
            c for c in bec_matches if c in ("money_transfer", "secrecy_isolation", "urgency_pressure", "executive_impersonation", "gift_card_lure")
        ]
        is_linkless_bec = len(parsed["urls"]) == 0 and len(high_risk_bec) >= 2
        if is_linkless_bec:
            rules_fired.append("BEC_LINKLESS_SCAM")
            heuristic_boost += 0.18

        # 4. Homoglyph / invisible character poisoning
        obf = parsed["obfuscation"]
        if obf["homoglyph_count"] > 0 or obf["invisible_char_count"] > 0:
            rules_fired.append("OBFUSCATION_HOMOGLYPH")
            plain_reasons.append(f"Uses {obf['homoglyph_count']} disguised lookalike characters to evade filters")
            heuristic_boost += min(0.22, 0.06 * (obf["homoglyph_count"] + obf["invisible_char_count"]))

        # Flag invalid/non-existent sender domain as high risk
        from_dom = parsed["headers"].get("from_domain", "")
        if any(from_dom.endswith(tld) for tld in INVALID_TLDS):
            heuristic_boost += 0.28
            rules_fired.append("SENDER_INVALID_DOMAIN")
            plain_reasons.append(f"Sender uses an invalid or unresolvable domain ({from_dom})")

        s_c = min(0.99, max(0.01, 0.65 * ml_prob + min(0.75, heuristic_boost)))
        if "ATT_DANGEROUS_EXT" in rules_fired:
            s_c = max(s_c, 0.85)
        if "CUE_QR_CODE_LURE" in rules_fired and ("ATT_QR_IMAGE" in rules_fired or "SENDER_INVALID_DOMAIN" in rules_fired):
            s_c = max(s_c, 0.82)
        if "URL_INVALID_DOMAIN" in rules_fired and "SENDER_INVALID_DOMAIN" in rules_fired:
            s_c = max(s_c, 0.78)
        if is_linkless_bec and len(high_risk_bec) >= 3:
            s_c = max(s_c, 0.92)

        # Safe transactional notice safeguard: no URLs, no attachments, no BEC cues, explicit "no further action is required"
        if not parsed["urls"] and not parsed["attachments"] and not bec_matches and SAFE_NOTICE_RE.search(text):
            s_c = min(s_c, 0.18)

        return {
            "score": round(s_c, 4),
            "ml_probability": round(ml_prob, 4),
            "token_shap": token_shap,
            "bec_cues": bec_matches,
            "is_linkless_bec": is_linkless_bec,
            "plain_reasons": list(dict.fromkeys(plain_reasons)),
            "rules_fired": sorted(set(rules_fired)),
        }
