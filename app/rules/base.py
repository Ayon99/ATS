import ast
from abc import ABC, abstractmethod
from typing import List
from app.models.finding import Finding


class BaseRule(ABC, ast.NodeVisitor):
    """Base class for all security detection rules"""
    
    def __init__(self, code: str):
        self.code = code
        self.findings: List[Finding] = []
    
    @abstractmethod
    def get_rule_name(self) -> str:
        """Return the name of this rule"""
        pass
    
    def analyze(self, tree: ast.AST) -> List[Finding]:
        """
        Analyze AST tree and return findings
        
        Args:
            tree: Parsed AST tree
            
        Returns:
            List of security findings
        """
        self.findings = []
        self.visit(tree)
        return self.findings
    
    def create_finding(
        self,
        node: ast.AST,
        issue: str,
        severity: str,
        explanation: str,
        recommendation: str,
        cwe_id: str = None,
        confidence: str = "HIGH"
    ) -> Finding:
        """
        Create a Finding object from AST node
        
        Args:
            node: AST node where issue was found
            issue: Brief description of the issue
            severity: HIGH, MEDIUM, or LOW
            explanation: Detailed explanation
            recommendation: How to fix it
            cwe_id: CWE identifier (optional)
            confidence: Detection confidence
            
        Returns:
            Finding object
        """
        line = getattr(node, 'lineno', 0)
        column = getattr(node, 'col_offset', 0)
        
        # Extract code snippet
        try:
            code_snippet = ast.get_source_segment(self.code, node) or ""
        except:
            code_snippet = ""
        
        return Finding(
            issue=issue,
            severity=severity,
            line=line,
            column=column,
            code_snippet=code_snippet,
            explanation=explanation,
            recommendation=recommendation,
            cwe_id=cwe_id,
            confidence=confidence
        )