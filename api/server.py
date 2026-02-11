"""
FastAPI Web Server - Webhook endpoint for GitHub integration

Receives GitHub webhooks and triggers security scans
"""

import os
import sys
from fastapi import FastAPI, Request, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
import uvicorn
import hmac
import hashlib

# Add parent directory to path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from orchestrator.security_guardian import SecurityGuardianOrchestrator
from tools.github_integration import GitHubIntegration, handle_pr_webhook


app = FastAPI(title="Shift-Left Security Guardian API")

# Initialize components
orchestrator = None
github_client = None


@app.on_event("startup")
async def startup_event():
    """Initialize on startup"""
    global orchestrator, github_client
    
    print("🚀 Starting Security Guardian API...")
    orchestrator = SecurityGuardianOrchestrator()
    github_client = GitHubIntegration()
    print("✅ Security Guardian ready!")


@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "service": "Shift-Left Security Guardian",
        "status": "running",
        "version": "1.0.0"
    }


@app.get("/health")
async def health_check():
    """Detailed health check"""
    return {
        "status": "healthy",
        "orchestrator": "initialized" if orchestrator else "not initialized",
        "github": "connected" if github_client else "not connected"
    }


def verify_github_signature(payload_body: bytes, signature: str, secret: str) -> bool:
    """
    Verify GitHub webhook signature
    
    Args:
        payload_body: Raw request body
        signature: X-Hub-Signature-256 header
        secret: Webhook secret
        
    Returns:
        True if signature is valid
    """
    if not signature:
        return False
    
    hash_object = hmac.new(
        secret.encode('utf-8'),
        msg=payload_body,
        digestmod=hashlib.sha256
    )
    expected_signature = "sha256=" + hash_object.hexdigest()
    
    return hmac.compare_digest(expected_signature, signature)


async def process_pr_scan(pr_info: dict):
    """
    Background task to process PR security scan
    
    Args:
        pr_info: PR information dictionary
    """
    try:
        print(f"🔍 Processing PR #{pr_info['pr_number']}...")
        
        # Get PR diff
        diff = github_client.get_pr_diff(
            pr_info['repo_name'],
            pr_info['pr_number']
        )
        
        if not diff:
            print("⚠️  No diff found")
            return
        
        # Run security scan
        result = orchestrator.scan_pr_diff(diff, pr_info)
        
        # Post results as PR comment
        github_client.post_pr_comment(
            pr_info['repo_name'],
            pr_info['pr_number'],
            result.pr_comment
        )
        
        # Add labels based on severity
        labels = []
        if result.risk_score >= 8.0:
            labels.append('security-critical')
        elif result.risk_score >= 6.0:
            labels.append('security-high')
        elif result.risk_score >= 4.0:
            labels.append('security-medium')
        
        if labels:
            github_client.add_labels(
                pr_info['repo_name'],
                pr_info['pr_number'],
                labels
            )
        
        # Create check run
        conclusion = 'failure' if result.vulnerabilities_found > 0 else 'success'
        github_client.create_check_run(
            pr_info['repo_name'],
            pr_info['commit_sha'],
            'Security Guardian Scan',
            'completed',
            conclusion,
            {
                'title': 'Security Scan Results',
                'summary': f'Found {result.vulnerabilities_found} vulnerabilities. Risk Score: {result.risk_score:.1f}/10.0',
                'text': result.pr_comment
            }
        )
        
        print(f"✅ Completed scan for PR #{pr_info['pr_number']}")
        
    except Exception as e:
        print(f"❌ Error processing PR scan: {e}")


@app.post("/webhook/github")
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    """
    GitHub webhook endpoint
    
    Handles pull_request events
    """
    # Verify signature
    signature = request.headers.get('X-Hub-Signature-256')
    webhook_secret = os.getenv('GITHUB_WEBHOOK_SECRET')
    
    payload_body = await request.body()
    
    if webhook_secret and not verify_github_signature(payload_body, signature, webhook_secret):
        raise HTTPException(status_code=401, detail="Invalid signature")
    
    # Parse payload
    payload = await request.json()
    event_type = request.headers.get('X-GitHub-Event')
    
    # Only process pull_request events
    if event_type != 'pull_request':
        return JSONResponse({"message": "Event ignored"})
    
    # Extract PR info
    pr_info = handle_pr_webhook(payload)
    action = pr_info['action']
    
    # Trigger scan on opened or synchronized (new commits)
    if action in ['opened', 'synchronize', 'reopened']:
        print(f"📥 Received PR webhook: {action} - PR #{pr_info['pr_number']}")
        
        # Add to background tasks
        background_tasks.add_task(process_pr_scan, pr_info)
        
        return JSONResponse({
            "message": "Security scan initiated",
            "pr_number": pr_info['pr_number'],
            "action": action
        })
    
    return JSONResponse({"message": "No action taken"})


@app.post("/scan")
async def manual_scan(request: Request):
    """
    Manual scan endpoint
    
    Body:
    {
        "code": "source code to scan",
        "file_path": "path/to/file.py"
    }
    """
    data = await request.json()
    code = data.get('code')
    file_path = data.get('file_path', 'unknown.py')
    
    if not code:
        raise HTTPException(status_code=400, detail="Code is required")
    
    # Run scan
    result = orchestrator.scan_code(code, file_path)
    
    return {
        "status": result.scan_status,
        "vulnerabilities_found": result.vulnerabilities_found,
        "risk_score": result.risk_score,
        "vulnerabilities": result.vulnerabilities,
        "refactored_code": result.refactored_code
    }


if __name__ == "__main__":
    # Run the server
    port = int(os.getenv('PORT', 8000))
    uvicorn.run(app, host="0.0.0.0", port=port)
