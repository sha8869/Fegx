"""
Layer 2C: Calibrated Origin Tracing, Hop Trust & Anonymity Scoring (Section VII.B & VII.D).
Exact closed-form equations:
  (1) T(Rc_1) = 1,  T(Rc_{i+1}) = T(Rc_i) * c_i
  (2) j* = max{ j : T(Rc_j) >= theta_T, IP_j public }
  (3) C_o = T(Rc_{j*}) * q_geo * (1 - A_n),   A_n = 1 - prod_j (1 - w_j * z_j)
"""

import math
from typing import Any, Dict, List, Optional, Tuple

from backend.config import ANONYMITY_WEIGHTS, THETA_TRUST


IP_INTEL_DB: Dict[str, Dict[str, Any]] = {
    "203.0.113.10": {
        "asn": "AS13335", "org": "AcmeCorp Enterprise MX", "country": "India", "city": "Mumbai",
        "lat": 19.0760, "lon": 72.8777,
        "geo_sources": [{"db": "MaxMind", "country": "India"}, {"db": "IP2Location", "country": "India"}, {"db": "DB-IP", "country": "India"}],
        "flags": {"tor": 0, "vpn": 0, "proxy": 0, "hosting": 0, "open_relay": 0, "botnet": 0},
        "asn_risk": 0.05,
    },
    "103.21.124.18": {
        "asn": "AS45609", "org": "AcmeCorp Relay Mumbai", "country": "India", "city": "Mumbai",
        "lat": 19.0760, "lon": 72.8777,
        "geo_sources": [{"db": "MaxMind", "country": "India"}, {"db": "IP2Location", "country": "India"}, {"db": "DB-IP", "country": "India"}],
        "flags": {"tor": 0, "vpn": 0, "proxy": 0, "hosting": 0, "open_relay": 0, "botnet": 0},
        "asn_risk": 0.04,
    },
    "103.21.125.42": {
        "asn": "AS45609", "org": "AcmeCorp Branch Nashik", "country": "India", "city": "Nashik",
        "lat": 19.9975, "lon": 73.7898,
        "geo_sources": [{"db": "MaxMind", "country": "India"}, {"db": "IP2Location", "country": "India"}, {"db": "DB-IP", "country": "India"}],
        "flags": {"tor": 0, "vpn": 0, "proxy": 0, "hosting": 0, "open_relay": 0, "botnet": 0},
        "asn_risk": 0.04,
    },
    "185.220.101.45": {
        "asn": "AS205100", "org": "Tor Exit Relay", "country": "Germany", "city": "Frankfurt",
        "lat": 50.1109, "lon": 8.6821,
        "geo_sources": [{"db": "MaxMind", "country": "Germany"}, {"db": "IP2Location", "country": "Germany"}, {"db": "DB-IP", "country": "Netherlands"}],
        "flags": {"tor": 1, "vpn": 0, "proxy": 1, "hosting": 1, "open_relay": 0, "botnet": 0},
        "asn_risk": 0.92,
    },
    "45.155.205.88": {
        "asn": "AS49981", "org": "Bulletproof VPS Hosting", "country": "Russia", "city": "Moscow",
        "lat": 55.7558, "lon": 37.6173,
        "geo_sources": [{"db": "MaxMind", "country": "Russia"}, {"db": "IP2Location", "country": "Russia"}, {"db": "DB-IP", "country": "Russia"}],
        "flags": {"tor": 0, "vpn": 0, "proxy": 0, "hosting": 1, "open_relay": 1, "botnet": 1},
        "asn_risk": 0.88,
    },
    "91.134.208.19": {
        "asn": "AS16276", "org": "Commercial VPN Gateway", "country": "France", "city": "Paris",
        "lat": 48.8566, "lon": 2.3522,
        "geo_sources": [{"db": "MaxMind", "country": "France"}, {"db": "IP2Location", "country": "France"}, {"db": "DB-IP", "country": "France"}],
        "flags": {"tor": 0, "vpn": 1, "proxy": 0, "hosting": 1, "open_relay": 0, "botnet": 0},
        "asn_risk": 0.52,
    },
}


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    return 2.0 * r * math.asin(math.sqrt(a))


def compute_hop_trust_chain(
    consistencies: List[float],
    public_flags: Optional[List[bool]] = None,
    theta_t: float = THETA_TRUST,
) -> Tuple[List[float], int]:
    trusts = [1.0]
    for c in consistencies:
        trusts.append(trusts[-1] * float(c))
    if public_flags is None:
        public_flags = [True] * len(trusts)
    j_star = 1
    for idx, (t_val, is_pub) in enumerate(zip(trusts, public_flags), start=1):
        if t_val >= theta_t and is_pub:
            j_star = idx
    return trusts, j_star


def compute_noisy_or_anonymity(flags: Dict[str, int]) -> float:
    prod = 1.0
    for k, w_j in ANONYMITY_WEIGHTS.items():
        z_j = 1.0 if flags.get(k, 0) else 0.0
        prod *= 1.0 - w_j * z_j
    return 1.0 - prod


def _lookup_ip(ip: Optional[str]) -> Dict[str, Any]:
    if ip and ip in IP_INTEL_DB:
        return IP_INTEL_DB[ip]
    return {
        "asn": "AS-EXT", "org": "External Mail Server", "country": "Unknown", "city": "Unknown",
        "lat": 0.0, "lon": 0.0, "geo_sources": [],
        "flags": {"tor": 0, "vpn": 0, "proxy": 0, "hosting": 0, "open_relay": 0, "botnet": 0},
        "asn_risk": 0.35,
    }


def _score_hop_consistency(curr_hop: Dict[str, Any], prev_hop: Dict[str, Any]) -> Tuple[float, str]:
    score = 1.0
    notes = []
    rdns = (curr_hop.get("rdns") or "").lower()
    helo = (curr_hop.get("from_helo") or "").lower()
    if not rdns or rdns == "unknown" or rdns.endswith(".invalid") or helo.endswith(".local"):
        score *= 0.65
        notes.append("Missing/invalid rDNS")
    t_in, t_out = prev_hop.get("timestamp_epoch"), curr_hop.get("timestamp_epoch")
    if t_in is not None and t_out is not None and t_out > t_in + 30:
        score *= 0.55
        notes.append("Forged out-of-order timestamp")
    return round(max(0.10, min(1.0, score)), 4), ("; ".join(notes) if notes else "Consistent hop")


def analyze_origin(parsed: Dict[str, Any], theta_t: float = THETA_TRUST) -> Dict[str, Any]:
    hops = parsed["received_hops"]
    if not hops:
        return {
            "score": 0.50,
            "origin_confidence": 0.0,
            "earliest_reliable_hop": None,
            "origin_ip": None,
            "asn": "N/A",
            "country": "Not Provided",
            "city": "Not Provided",
            "q_geo": 0.0,
            "anonymity_score": 0.0,
            "anonymity_flags": {},
            "hop_chain": [],
            "hop_distances_km": [],
            "plain_summary": "No network relay (Received) headers were included in the pasted email — analyzed by content & sender clues.",
            "rules_fired": [],
        }

    consistencies, notes = [], ["Trusted recipient server (Rc_1)"]
    for i in range(1, len(hops)):
        c_i, note = _score_hop_consistency(hops[i], hops[i - 1])
        consistencies.append(c_i)
        notes.append(note)

    trusts, j_star = compute_hop_trust_chain(consistencies, [h["is_public_ip"] for h in hops], theta_t=theta_t)

    hop_chain = []
    for idx, hop in enumerate(hops):
        intel = _lookup_ip(hop["ip"])
        hop_chain.append(
            {
                "hop_index": idx + 1,
                "ip": hop["ip"],
                "rdns": hop["rdns"] or hop["from_helo"] or "unknown",
                "consistency_c": 1.0 if idx == 0 else consistencies[idx - 1],
                "trust_T": round(trusts[idx], 4),
                "is_earliest_reliable": (idx + 1) == j_star,
                "country": intel["country"],
                "city": intel["city"],
                "asn": intel["asn"],
                "lat": intel["lat"],
                "lon": intel["lon"],
                "note": notes[idx],
            }
        )

    hop_distances_km = []
    for i in range(len(hop_chain) - 1):
        h1, h2 = hop_chain[i], hop_chain[i + 1]
        if (h1["lat"] or h1["lon"]) and (h2["lat"] or h2["lon"]):
            hop_distances_km.append(
                {
                    "route": f"{h2['city']} -> {h1['city']}",
                    "distance_km": round(haversine_km(h1["lat"], h1["lon"], h2["lat"], h2["lon"]), 2),
                }
            )

    rel_hop = hop_chain[j_star - 1]
    origin_intel = _lookup_ip(rel_hop["ip"])
    sources = origin_intel["geo_sources"]
    q_geo = round(max([s["country"] for s in sources].count(c) for c in set(s["country"] for s in sources)) / len(sources), 4) if sources else 0.33
    a_n = compute_noisy_or_anonymity(origin_intel["flags"])
    c_o = max(0.0, min(1.0, trusts[j_star - 1] * q_geo * (1.0 - a_n)))

    s_g = min(0.99, max(0.01, 0.45 * a_n + 0.35 * origin_intel["asn_risk"] + 0.20 * (1.0 - c_o)))

    active_flags = [k.upper() for k, v in origin_intel["flags"].items() if v]
    if active_flags:
        plain_summary = f"Sent from {origin_intel['country']} ({origin_intel['asn']}) via {', '.join(active_flags)} — low origin trust (C_o = {c_o:.2f})."
    else:
        plain_summary = f"Verified corporate relay in {origin_intel['city']}, {origin_intel['country']} ({origin_intel['asn']}) — high origin confidence (C_o = {c_o:.2f})."

    return {
        "score": round(s_g, 4),
        "origin_confidence": round(c_o, 4),
        "earliest_reliable_hop": j_star,
        "origin_ip": rel_hop["ip"],
        "asn": origin_intel["asn"],
        "country": origin_intel["country"],
        "city": origin_intel["city"],
        "q_geo": q_geo,
        "anonymity_score": round(a_n, 4),
        "anonymity_flags": origin_intel["flags"],
        "hop_chain": hop_chain,
        "hop_distances_km": hop_distances_km,
        "plain_summary": plain_summary,
        "rules_fired": [f"ORIGIN_{f}" for f in active_flags],
    }
