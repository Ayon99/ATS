import ast
from app.rules.base import BaseRule


class UnsafeEvalRule(BaseRule):
    """Detects unsafe use of eval() and exec()"""
    
    DANGEROUS_FUNCTIONS = {'eval', 'exec', 'compile'}
    
    def get_rule_name(self) -> str:
        return "unsafe_eval"
    
    def visit_Call(self, node: ast.Call):
        """Check for eval() and exec() calls"""
        
        # Check if it's a simple function call
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
            
            if func_name in self.DANGEROUS_FUNCTIONS:
                finding = self.create_finding(
                    node=node,
                    issue=f"Unsafe use of {func_name}()",
                    severity="HIGH",
                    explanation=(
                        f"The {func_name}() function executes arbitrary Python code, "
                        f"which can lead to remote code execution if user input is involved. "
                        f"This is a critical security vulnerability."
                    ),
                    recommendation=(
                        "Avoid using eval() and exec(). For safe evaluation of literals, "
                        "use ast.literal_eval(). For dynamic imports, use importlib. "
                        "For configuration, use JSON or YAML parsing."
                    ),
                    cwe_id="CWE-95"
                )
                self.findings.append(finding)
        
        self.generic_visit(node)