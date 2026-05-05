import ast
from app.rules.base import BaseRule


class SQLInjectionRule(BaseRule):
    """Detects potential SQL injection vulnerabilities"""
    
    SQL_EXECUTION_METHODS = {
        'execute', 'executemany', 'executescript',
        'raw', 'exec_driver_sql'
    }
    
    def get_rule_name(self) -> str:
        return "sql_injection"
    
    def visit_Call(self, node: ast.Call):
        """Check for SQL execution with string formatting"""
        
        # Check if this is a SQL execution method
        if isinstance(node.func, ast.Attribute):
            method_name = node.func.attr
            
            if method_name in self.SQL_EXECUTION_METHODS:
                # Check if the argument uses string formatting
                if node.args:
                    first_arg = node.args[0]
                    
                    # Check for f-strings
                    if isinstance(first_arg, ast.JoinedStr):
                        finding = self.create_finding(
                            node=node,
                            issue="Potential SQL injection via f-string",
                            severity="HIGH",
                            explanation=(
                                "SQL query constructed using f-string formatting with variables. "
                                "This can lead to SQL injection if user input is included in the query. "
                                "Attackers can manipulate the query to access or modify unauthorized data."
                            ),
                            recommendation=(
                                "Use parameterized queries with placeholders. "
                                "Example: cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))"
                            ),
                            cwe_id="CWE-89",
                            confidence="HIGH"
                        )
                        self.findings.append(finding)
                    
                    # Check for .format() method
                    elif isinstance(first_arg, ast.Call):
                        if isinstance(first_arg.func, ast.Attribute):
                            if first_arg.func.attr == 'format':
                                finding = self.create_finding(
                                    node=node,
                                    issue="Potential SQL injection via .format()",
                                    severity="HIGH",
                                    explanation=(
                                        "SQL query constructed using .format() method. "
                                        "This is vulnerable to SQL injection attacks."
                                    ),
                                    recommendation=(
                                        "Use parameterized queries instead of string formatting."
                                    ),
                                    cwe_id="CWE-89",
                                    confidence="MEDIUM"
                                )
                                self.findings.append(finding)
                    
                    # Check for % formatting
                    elif isinstance(first_arg, ast.BinOp):
                        if isinstance(first_arg.op, ast.Mod):
                            finding = self.create_finding(
                                node=node,
                                issue="Potential SQL injection via % formatting",
                                severity="HIGH",
                                explanation=(
                                    "SQL query constructed using % string formatting. "
                                    "This is vulnerable to SQL injection attacks."
                                ),
                                recommendation=(
                                    "Use parameterized queries instead of % formatting."
                                ),
                                cwe_id="CWE-89",
                                confidence="MEDIUM"
                            )
                            self.findings.append(finding)
        
        self.generic_visit(node)