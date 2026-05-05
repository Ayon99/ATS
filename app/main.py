from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from app.models.finding import ScanRequest, ScanResponse
from app.engine.scanner_engine import ScannerEngine

app = FastAPI(
    title="Python AST Vulnerability Scanner",
    description="AST-based static analysis API for detecting Python security vulnerabilities",
    version="1.0.0"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize scanner engine
scanner = ScannerEngine()


@app.get("/")
async def root():
    """Root endpoint with API information"""
    return {
        "name": "Python AST Vulnerability Scanner",
        "version": "1.0.0",
        "description": "AST-based static analysis for Python security vulnerabilities",
        "endpoints": {
            "scan": "/scan - POST - Scan Python code for vulnerabilities",
            "health": "/health - GET - Health check",
            "docs": "/docs - GET - Interactive API documentation"
        },
        "supported_detections": [
            "SQL Injection (HIGH)",
            "Hardcoded Secrets (HIGH)",
            "Unsafe Deserialization (HIGH)",
            "Code Injection - eval/exec (HIGH)",
            "Weak Cryptographic Hashing (MEDIUM)",
            "Broad Exception Handling (LOW)",
            "Debug Mode Enabled (LOW)"
        ]
    }


@app.get("/health")
async def health():
    """Health check endpoint"""
    return {"status": "healthy", "service": "scanner-api"}


@app.post("/scan", response_model=ScanResponse)
async def scan_code(request: ScanRequest):
    """
    Scan Python code for security vulnerabilities
    
    - **code**: Python source code to analyze
    
    Returns structured findings with:
    - Issue description
    - Severity (HIGH/MEDIUM/LOW)
    - Line and column numbers
    - Code snippet
    - Explanation and recommendations
    - CWE references
    """
    try:
        # Validate input
        if not request.code or not request.code.strip():
            raise HTTPException(status_code=400, detail="Code cannot be empty")
        
        # Run scan
        result = scanner.scan(request.code)
        
        return result
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Scan failed: {str(e)}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)