import ast
from app.rules.base import BaseRule


class DebugModeRule(BaseRule):
    """Detects debug mode enabled in production code"""
    
    def get_rule_name(self) -> str:
        return "debug_mode"
    
    def visit_Assign(self, node: ast.Assign):
        """Check for DEBUG = True assignments"""
        
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id.upper()
                
                if 'DEBUG' in var_name:
                    # Check if value is True
                    if isinstance(node.value, ast.Constant):
                        if node.value.value is True:
                            finding = self.create_finding(
                                node=node,
                                issue=f"Debug mode enabled: {target.id} = True",
                                severity="LOW",
                                explanation=(
                                    "Debug mode is enabled, which can expose sensitive information "
                                    "including stack traces, environment variables, and internal "
                                    "application state. This should never be enabled in production."
                                ),
                                recommendation=(
                                    "Set DEBUG to False in production. Use environment variables: "
                                    "DEBUG = os.getenv('DEBUG', 'False') == 'True'"
                                ),
                                cwe_id="CWE-215"
                            )
                            self.findings.append(finding)
        
        self.generic_visit(node)
    
    def visit_Call(self, node: ast.Call):
        """Check for app.run(debug=True)"""
        
        # Check for debug=True in keyword arguments
        for keyword in node.keywords:
            if keyword.arg == 'debug':
                if isinstance(keyword.value, ast.Constant):
                    if keyword.value.value is True:
                        finding = self.create_finding(
                            node=node,
                            issue="Application running with debug=True",
                            severity="LOW",
                            explanation=(
                                "Running the application with debug=True enabled exposes "
                                "sensitive debugging information and can be a security risk "
                                "in production environments."
                            ),
                            recommendation=(
                                "Remove debug=True or set it based on environment: "
                                "app.run(debug=os.getenv('DEBUG', False))"
                            ),
                            cwe_id="CWE-215"
                        )
                        self.findings.append(finding)
        
        self.generic_visit(node)