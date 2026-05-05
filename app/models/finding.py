from pydantic import BaseModel
from typing import Optional


class Finding(BaseModel):
    """Structured security finding model"""
    issue: str
    severity: str  # HIGH, MEDIUM, LOW
    line: int
    column: int
    code_snippet: Optional[str] = None
    explanation: str
    recommendation: str
    cwe_id: Optional[str] = None
    confidence: str = "HIGH"  # HIGH, MEDIUM, LOW
    
    class Config:
        json_schema_extra = {
            "example": {
                "issue": "Unsafe use of eval()",
                "severity": "HIGH",
                "line": 10,
                "column": 4,
                "code_snippet": "eval(user_input)",
                "explanation": "Using eval() with untrusted input allows arbitrary code execution",
                "recommendation": "Use ast.literal_eval() or JSON parsing instead",
                "cwe_id": "CWE-95",
                "confidence": "HIGH"
            }
        }


class ScanRequest(BaseModel):
    """Request model for code scanning"""
    code: str
    
    class Config:
        json_schema_extra = {
            "example": {
                "code": "import pickle\ndata = pickle.loads(user_input)"
            }
        }


class ScanResponse(BaseModel):
    """Response model for scan results"""
    findings: list[Finding]
    total_issues: int
    high_severity: int
    medium_severity: int
    low_severity: int
    
    class Config:
        json_schema_extra = {
            "example": {
                "findings": [],
                "total_issues": 0,
                "high_severity": 0,
                "medium_severity": 0,
                "low_severity": 0
            }
        }