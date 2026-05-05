import ast
from app.rules.base import BaseRule


class UnsafePickleRule(BaseRule):
    """Detects unsafe deserialization with pickle"""
    
    def get_rule_name(self) -> str:
        return "unsafe_pickle"
    
    def __init__(self, code: str):
        super().__init__(code)
        self.pickle_imported = False
    
    def visit_Import(self, node: ast.Import):
        """Track pickle imports"""
        for alias in node.names:
            if alias.name == 'pickle':
                self.pickle_imported = True
        self.generic_visit(node)
    
    def visit_ImportFrom(self, node: ast.ImportFrom):
        """Track pickle imports"""
        if node.module == 'pickle':
            self.pickle_imported = True
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call):
        """Check for pickle.loads() and pickle.load()"""
        
        # Check for pickle.loads() or pickle.load()
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                if node.func.value.id == 'pickle' and node.func.attr in ['loads', 'load']:
                    finding = self.create_finding(
                        node=node,
                        issue=f"Unsafe deserialization with pickle.{node.func.attr}()",
                        severity="HIGH",
                        explanation=(
                            "Pickle deserialization can execute arbitrary code during unpickling. "
                            "Loading pickle data from untrusted sources allows attackers to execute "
                            "arbitrary Python code on your system."
                        ),
                        recommendation=(
                            "Use JSON for data serialization instead of pickle when dealing with "
                            "untrusted data. If pickle is necessary, validate data sources and "
                            "consider using hmac to verify data integrity."
                        ),
                        cwe_id="CWE-502"
                    )
                    self.findings.append(finding)
        
        self.generic_visit(node)