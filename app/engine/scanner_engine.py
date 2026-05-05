from typing import List
from app.parser.ast_parser import ASTParser
from app.models.finding import Finding, ScanResponse
from app.rules.unsafe_eval import UnsafeEvalRule
from app.rules.unsafe_pickle import UnsafePickleRule
from app.rules.weak_hash import WeakHashRule
from app.rules.sql_injection import SQLInjectionRule
from app.rules.hardcoded_secret import HardcodedSecretRule
from app.rules.broad_except import BroadExceptRule
from app.rules.debug_mode import DebugModeRule
from app.utils.severity import get_severity_score


class ScannerEngine:
    """Core vulnerability scanning engine"""
    
    def __init__(self):
        self.parser = ASTParser()
        
        # Initialize all detection rules
        self.rule_classes = [
            UnsafeEvalRule,
            UnsafePickleRule,
            WeakHashRule,
            SQLInjectionRule,
            HardcodedSecretRule,
            BroadExceptRule,
            DebugModeRule
        ]
    
    def scan(self, code: str) -> ScanResponse:
        """
        Scan Python code for security vulnerabilities
        
        Args:
            code: Python source code to scan
            
        Returns:
            ScanResponse with findings and statistics
        """
        # Parse code into AST
        tree = self.parser.parse(code)
        
        if tree is None:
            # Return error response for invalid Python code
            return ScanResponse(
                findings=[
                    Finding(
                        issue="Invalid Python syntax",
                        severity="HIGH",
                        line=0,
                        column=0,
                        code_snippet="",
                        explanation="The provided code contains syntax errors and cannot be parsed.",
                        recommendation="Fix syntax errors before scanning.",
                        confidence="HIGH"
                    )
                ],
                total_issues=1,
                high_severity=1,
                medium_severity=0,
                low_severity=0
            )
        
        # Run all rules
        all_findings: List[Finding] = []
        
        for rule_class in self.rule_classes:
            rule = rule_class(code)
            findings = rule.analyze(tree)
            all_findings.extend(findings)
        
        # Sort findings by severity and line number
        all_findings.sort(
            key=lambda f: (-get_severity_score(f.severity), f.line)
        )
        
        # Calculate statistics
        high_count = sum(1 for f in all_findings if f.severity == "HIGH")
        medium_count = sum(1 for f in all_findings if f.severity == "MEDIUM")
        low_count = sum(1 for f in all_findings if f.severity == "LOW")
        
        return ScanResponse(
            findings=all_findings,
            total_issues=len(all_findings),
            high_severity=high_count,
            medium_severity=medium_count,
            low_severity=low_count
        )