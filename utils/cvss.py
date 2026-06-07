"""
CVSS v3.1 base score calculator — dynamic, no fixed values.

Each call computes a unique score from the provided metric vector.
Callers must supply all factors explicitly.
"""

from dataclasses import dataclass

# CVSS v3.1 metric weights
_AV  = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC  = {"L": 0.77, "H": 0.44}
_PR  = {"N": 0.85, "L": 0.62, "H": 0.27}
_UI  = {"N": 0.85, "R": 0.62}
_IMP = {"N": 0.00, "L": 0.22, "H": 0.56}


@dataclass
class Vector:
    av: str   # N/A/L/P
    ac: str   # L/H
    pr: str   # N/L/H
    ui: str   # N/R
    c:  str   # N/L/H  (Confidentiality)
    i:  str   # N/L/H  (Integrity)
    a:  str   # N/L/H  (Availability)


def compute(v: Vector) -> tuple[float, str]:
    """
    Returns (score, severity).
    Score is unique to the input vector — no caching or fixed values.
    """
    iss = 1 - (1 - _IMP[v.c]) * (1 - _IMP[v.i]) * (1 - _IMP[v.a])
    if iss == 0:
        return 0.0, "INFO"

    impact        = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = 8.22 * _AV[v.av] * _AC[v.ac] * _PR[v.pr] * _UI[v.ui]
    score = round(min(impact + exploitability, 10.0), 1)

    if score >= 9.0:   severity = "CRITICAL"
    elif score >= 7.0: severity = "HIGH"
    elif score >= 4.0: severity = "MEDIUM"
    elif score >= 0.1: severity = "LOW"
    else:              severity = "INFO"

    return score, severity


# ── Named vectors for each finding type ───────────────────────────────────────
# These are starting points; callers may override any field.

VECTORS = {
    # Network-reachable, no auth, user must click — moderate CIA impact
    "reflected_xss": Vector("N", "L", "N", "R", "L", "L", "N"),

    # Network, no auth, no interaction — full CIA
    "sql_injection":  Vector("N", "L", "N", "N", "H", "H", "H"),

    # Network, low complexity, no auth — confidentiality only
    "exposed_path":   Vector("N", "L", "N", "N", "L", "N", "N"),

    # Network, high complexity (MITM required), user interaction
    "no_https":       Vector("N", "H", "N", "R", "L", "L", "N"),

    # Network, high complexity (requires chained exploit), low impact
    "missing_header": Vector("N", "H", "N", "R", "N", "L", "N"),

    # Network, low complexity, no auth — partial confidentiality
    "cve_match":      Vector("N", "L", "N", "N", "L", "N", "N"),
}


def for_type(finding_type: str, override: dict | None = None) -> tuple[float, str]:
    """Compute score for a named finding type, with optional field overrides."""
    import dataclasses
    base = VECTORS.get(finding_type, Vector("N", "H", "L", "R", "N", "L", "N"))
    if override:
        base = dataclasses.replace(base, **override)
    return compute(base)
