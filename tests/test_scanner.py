import pytest
from app.engine.scanner_engine import ScannerEngine


class TestScannerEngine:
    """Test suite for vulnerability scanner"""
    
    def setup_method(self):
        """Initialize scanner for each test"""
        self.scanner = ScannerEngine()
    
    def test_eval_detection(self):
        """Test detection of eval() usage"""
        code = """
user_input = input("Enter expression: ")
result = eval(user_input)
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("eval" in f.issue.lower() for f in result.findings)
        assert any(f.severity == "HIGH" for f in result.findings)
    
    def test_exec_detection(self):
        """Test detection of exec() usage"""
        code = """
user_code = get_user_code()
exec(user_code)
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("exec" in f.issue.lower() for f in result.findings)
    
    def test_pickle_detection(self):
        """Test detection of unsafe pickle usage"""
        code = """
import pickle
data = pickle.loads(untrusted_data)
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("pickle" in f.issue.lower() for f in result.findings)
        assert any(f.severity == "HIGH" for f in result.findings)
    
    def test_weak_hash_md5(self):
        """Test detection of MD5 usage"""
        code = """
import hashlib
hash_obj = hashlib.md5(password.encode())
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("md5" in f.issue.lower() for f in result.findings)
        assert any(f.severity == "MEDIUM" for f in result.findings)
    
    def test_weak_hash_sha1(self):
        """Test detection of SHA1 usage"""
        code = """
import hashlib
hash_obj = hashlib.sha1(data.encode())
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("sha1" in f.issue.lower() for f in result.findings)
    
    def test_sql_injection_fstring(self):
        """Test detection of SQL injection via f-string"""
        code = """
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("sql" in f.issue.lower() for f in result.findings)
        assert any(f.severity == "HIGH" for f in result.findings)
    
    def test_sql_injection_format(self):
        """Test detection of SQL injection via .format()"""
        code = """
query = "SELECT * FROM users WHERE name = '{}'".format(username)
cursor.execute(query)
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("sql" in f.issue.lower() for f in result.findings)
    
    def test_hardcoded_password(self):
        """Test detection of hardcoded passwords"""
        code = """
password = "SuperSecret123!"
api_key = "sk-1234567890abcdefghijklmnop"
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 2
        assert any("password" in f.issue.lower() for f in result.findings)
        assert any("api_key" in f.issue.lower() for f in result.findings)
        assert result.high_severity >= 2
    
    def test_bare_except(self):
        """Test detection of bare except clause"""
        code = """
try:
    risky_operation()
except:
    pass
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("except" in f.issue.lower() for f in result.findings)
        assert any(f.severity == "LOW" for f in result.findings)
    
    def test_debug_mode(self):
        """Test detection of debug mode enabled"""
        code = """
DEBUG = True
app.run(debug=True)
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 2
        assert any("debug" in f.issue.lower() for f in result.findings)
    
    def test_clean_code(self):
        """Test that clean code produces no findings"""
        code = """
import hashlib

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def safe_query(cursor, user_id: int):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
"""
        result = self.scanner.scan(code)
        assert result.total_issues == 0
        assert result.high_severity == 0
    
    def test_invalid_syntax(self):
        """Test handling of invalid Python syntax"""
        code = """
def broken_function(
    print("This is invalid"
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 1
        assert any("syntax" in f.issue.lower() for f in result.findings)
    
    def test_multiple_vulnerabilities(self):
        """Test detection of multiple vulnerabilities in one file"""
        code = """
import pickle
import hashlib

password = "hardcoded123"
hash_obj = hashlib.md5(password.encode())

user_data = pickle.loads(untrusted_input)
result = eval(user_code)

try:
    dangerous_operation()
except:
    pass
"""
        result = self.scanner.scan(code)
        assert result.total_issues >= 5
        assert result.high_severity >= 3
        assert result.medium_severity >= 1
        assert result.low_severity >= 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])