import ast
from app.rules.base import BaseRule


class WeakHashRule(BaseRule):
    """Detects use of weak cryptographic hash functions"""
    
    WEAK_HASHES = {'md5', 'sha1', 'sha'}
    HASHLIB_WEAK = {'md5', 'sha1'}
    
    def get_rule_name(self) -> str:
        return "weak_hash"
    
    def visit_Call(self, node: ast.Call):
        """Check for weak hashing algorithms"""
        
        # Check for hashlib.md5() or hashlib.sha1()
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                if node.func.value.id == 'hashlib' and node.func.attr in self.HASHLIB_WEAK:
                    finding = self.create_finding(
                        node=node,
                        issue=f"Weak cryptographic hash: hashlib.{node.func.attr}()",
                        severity="MEDIUM",
                        explanation=(
                            f"{node.func.attr.upper()} is cryptographically broken and unsuitable "
                            f"for secure applications. It's vulnerable to collision attacks and "
                            f"should not be used for password hashing, digital signatures, or "
                            f"any security-critical operations."
                        ),
                        recommendation=(
                            "Use SHA-256, SHA-384, or SHA-512 from hashlib for general hashing. "
                            "For password hashing, use bcrypt, scrypt, or argon2. "
                            "Example: hashlib.sha256() or bcrypt.hashpw()"
                        ),
                        cwe_id="CWE-327"
                    )
                    self.findings.append(finding)
        
        # Check for hashlib.new('md5') or hashlib.new('sha1')
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                if node.func.value.id == 'hashlib' and node.func.attr == 'new':
                    if node.args and isinstance(node.args[0], ast.Constant):
                        hash_name = node.args[0].value
                        if isinstance(hash_name, str) and hash_name.lower() in self.HASHLIB_WEAK:
                            finding = self.create_finding(
                                node=node,
                                issue=f"Weak cryptographic hash: hashlib.new('{hash_name}')",
                                severity="MEDIUM",
                                explanation=(
                                    f"{hash_name.upper()} is cryptographically broken and unsuitable "
                                    f"for secure applications."
                                ),
                                recommendation=(
                                    "Use SHA-256 or stronger: hashlib.new('sha256')"
                                ),
                                cwe_id="CWE-327"
                            )
                            self.findings.append(finding)
        
        self.generic_visit(node)