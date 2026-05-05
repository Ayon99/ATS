import ast
from app.rules.base import BaseRule


class BroadExceptRule(BaseRule):
    """Detects overly broad exception handling"""
    
    def get_rule_name(self) -> str:
        return "broad_except"
    
    def visit_ExceptHandler(self, node: ast.ExceptHandler):
        """Check for bare except or catching Exception"""
        
        # Bare except clause
        if node.type is None:
            finding = self.create_finding(
                node=node,
                issue="Bare except clause",
                severity="LOW",
                explanation=(
                    "Using a bare 'except:' clause catches all exceptions, including "
                    "SystemExit and KeyboardInterrupt. This can hide bugs and make "
                    "debugging difficult. It may also catch exceptions you don't intend "
                    "to handle."
                ),
                recommendation=(
                    "Catch specific exceptions instead: except ValueError, TypeError. "
                    "If you must catch all, use 'except Exception:' which won't catch "
                    "SystemExit or KeyboardInterrupt."
                ),
                cwe_id="CWE-703",
                confidence="HIGH"
            )
            self.findings.append(finding)
        
        # Catching Exception base class
        elif isinstance(node.type, ast.Name):
            if node.type.id == 'Exception':
                # Check if the handler body is just 'pass' (swallowing exception)
                if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
                    finding = self.create_finding(
                        node=node,
                        issue="Broad exception swallowing",
                        severity="LOW",
                        explanation=(
                            "Catching 'Exception' and silently passing hides all errors. "
                            "This makes debugging extremely difficult and can hide serious bugs."
                        ),
                        recommendation=(
                            "Log the exception at minimum. Better: catch specific exceptions. "
                            "Example: except (ValueError, KeyError) as e: logger.error(e)"
                        ),
                        cwe_id="CWE-703",
                        confidence="HIGH"
                    )
                    self.findings.append(finding)
                else:
                    finding = self.create_finding(
                        node=node,
                        issue="Broad exception handling",
                        severity="LOW",
                        explanation=(
                            "Catching the base 'Exception' class is too broad. While not always "
                            "wrong, it's better to catch specific exceptions you expect."
                        ),
                        recommendation=(
                            "Catch specific exceptions when possible. If you need broad catching, "
                            "ensure proper logging and error handling."
                        ),
                        cwe_id="CWE-703",
                        confidence="MEDIUM"
                    )
                    self.findings.append(finding)
        
        self.generic_visit(node)