from enum import Enum


class Severity(str, Enum):
    """Severity levels for security findings"""
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Confidence(str, Enum):
    """Confidence levels for detections"""
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


# CWE mappings for common vulnerabilities
CWE_MAPPINGS = {
    "sql_injection": "CWE-89",
    "code_injection": "CWE-95",
    "hardcoded_credentials": "CWE-798",
    "weak_crypto": "CWE-327",
    "deserialization": "CWE-502",
    "improper_exception": "CWE-703",
    "sensitive_info": "CWE-215"
}


def get_severity_score(severity: str) -> int:
    """Convert severity to numeric score for sorting"""
    scores = {
        "HIGH": 3,
        "MEDIUM": 2,
        "LOW": 1
    }
    return scores.get(severity, 0)