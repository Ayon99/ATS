import ast
import re
from app.rules.base import BaseRule


class HardcodedSecretRule(BaseRule):
    """Detects hardcoded secrets, passwords, and API keys"""
    
    # Regex patterns for secret detection
    SECRET_PATTERNS = {
        'password': re.compile(r'password\s*=\s*["\'][^"\']{8,}["\']', re.IGNORECASE),
        'api_key': re.compile(r'api[_-]?key\s*=\s*["\'][^"\']{20,}["\']', re.IGNORECASE),
        'secret': re.compile(r'secret\s*=\s*["\'][^"\']{8,}["\']', re.IGNORECASE),
        'token': re.compile(r'token\s*=\s*["\'][^"\']{20,}["\']', re.IGNORECASE),
        'private_key': re.compile(r'private[_-]?key\s*=\s*["\'].+["\']', re.IGNORECASE),
    }
    
    SUSPICIOUS_VAR_NAMES = {
        'password', 'passwd', 'pwd', 'secret', 'api_key', 'apikey',
        'private_key', 'token', 'auth_token', 'access_token'
    }
    
    def get_rule_name(self) -> str:
        return "hardcoded_secret"
    
    def visit_Assign(self, node: ast.Assign):
        """Check for hardcoded secrets in assignments"""
        
        # Check each target in the assignment
        for target in node.targets:
            if isinstance(target, ast.Name):
                var_name = target.id.lower()
                
                # Check if variable name is suspicious
                if any(secret in var_name for secret in self.SUSPICIOUS_VAR_NAMES):
                    # Check if the value is a non-empty string constant
                    if isinstance(node.value, ast.Constant):
                        if isinstance(node.value.value, str) and len(node.value.value) > 4:
                            # Exclude obvious placeholders
                            if not self._is_placeholder(node.value.value):
                                finding = self.create_finding(
                                    node=node,
                                    issue=f"Hardcoded secret in variable '{target.id}'",
                                    severity="HIGH",
                                    explanation=(
                                        f"The variable '{target.id}' appears to contain a hardcoded secret. "
                                        f"Hardcoded credentials in source code can be extracted by anyone "
                                        f"with access to the codebase, including attackers who gain access "
                                        f"to your repository."
                                    ),
                                    recommendation=(
                                        "Store secrets in environment variables or use a secure secret "
                                        "management system (e.g., AWS Secrets Manager, HashiCorp Vault, "
                                        "Azure Key Vault). Load secrets at runtime: "
                                        "os.environ.get('SECRET_KEY') or use python-dotenv."
                                    ),
                                    cwe_id="CWE-798"
                                )
                                self.findings.append(finding)
        
        self.generic_visit(node)
    
    def _is_placeholder(self, value: str) -> bool:
        """Check if string is likely a placeholder"""
        placeholders = {
            'your', 'enter', 'insert', 'paste', 'change', 'replace',
            'example', 'test', 'dummy', 'placeholder', 'xxx', '***',
            'todo', 'fixme', 'tbd'
        }
        value_lower = value.lower()
        return any(placeholder in value_lower for placeholder in placeholders)