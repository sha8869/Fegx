"""
FETRAC-GX Configuration (FETRAC-GX Prototype).
"""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "fetrac_gx.db"
SAMPLE_DIR = BASE_DIR / "sample_emails"

# Report Section 1.9 Eq. (1.11) Fusion Defaults
FUSION_WEIGHTS = (2.0, 1.2, 0.8, 1.0)
FUSION_BIAS = -2.5
TAU_LOW = 0.40
TAU_HIGH = 0.70
THETA_TRUST = 0.50

# Report Eq. (1.5) Noisy-OR Anonymity Weights
ANONYMITY_WEIGHTS = {
    "tor": 0.90,
    "vpn": 0.65,
    "proxy": 0.70,
    "hosting": 0.40,
    "open_relay": 0.75,
    "botnet": 0.92,
}

PROTECTED_DOMAINS = [
    "microsoft.com",
    "paypal.com",
    "google.com",
    "amazon.com",
    "apple.com",
    "hdfcbank.com",
    "icicibank.com",
    "sbi.co.in",
    "docusign.com",
    "stripe.com",
    "acmecorp.com",
]

# Report Table A.2 Audit Chain Genesis Hash
AUDIT_GENESIS_HASH = "0" * 64
