"""
FastAPI Server for AuditCortex Agent Execution Engine
Orchestrates multi-pass static analysis, AST security vulnerability scanning,
and semantic dependency validation using autonomous agent loops.
"""

import hmac
import logging
import os
from typing import Dict, Any, Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from agent_engine.graph.workflow import ReviewGraphWorkflow
from agent_engine.llm.runner import LocalLLMRunner
from agent_engine.sample_prs.fixtures import SAMPLE_PYTHON_PR, SAMPLE_NODE_PR, SAMPLE_PHP_PR
from agent_engine.security import (
    MAX_FILE_BYTES,
    MAX_FILES_COUNT,
    MAX_PAYLOAD_BYTES,
    validate_repo_relative_path,
    validate_unified_diff_paths,
)

logger = logging.getLogger("auditcortex.agent_engine")

app = FastAPI(
    title="AuditCortex Agent Execution Engine",
    description="Autonomous Agentic Code Reviewer & PR Security Auditor API",
    version="1.0.0"
)

_allowed_origins = [
    origin.strip()
    for origin in os.getenv("ALLOWED_CORS_ORIGINS", "http://127.0.0.1:8000,http://localhost:8000").split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Agent-Engine-Token"],
)


@app.middleware("http")
async def enforce_payload_size_limit(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_PAYLOAD_BYTES:
                return JSONResponse(status_code=413, content={"detail": "Request payload too large."})
        except ValueError:
            return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length header."})

    body = await request.body()
    if len(body) > MAX_PAYLOAD_BYTES:
        return JSONResponse(status_code=413, content={"detail": "Request payload too large."})

    return await call_next(request)


def _verify_engine_token(request: Request) -> None:
    expected_token = os.getenv("AGENT_ENGINE_API_TOKEN", "")
    if not expected_token:
        return
    provided = request.headers.get("X-Agent-Engine-Token", "")
    if not provided or not hmac.compare_digest(expected_token, provided):
        raise HTTPException(status_code=401, detail="Unauthorized: invalid agent engine token.")


llm_runner = LocalLLMRunner()
workflow = ReviewGraphWorkflow(llm_runner=llm_runner)


class AnalyzeRequest(BaseModel):
    session_id: Optional[str] = None
    files: Dict[str, str] = Field(..., description="Mapping of relative file path to file string content")
    raw_diff: Optional[str] = Field(default=None, description="Unified git diff string if available")
    repo_name: Optional[str] = Field(default="unknown/repository")
    pr_number: Optional[int] = Field(default=1)

    @field_validator("files")
    @classmethod
    def validate_files(cls, files: Dict[str, str]) -> Dict[str, str]:
        if len(files) > MAX_FILES_COUNT:
            raise ValueError(f"Maximum {MAX_FILES_COUNT} files per request exceeded.")
        sanitized: Dict[str, str] = {}
        total_bytes = 0
        for raw_path, content in files.items():
            safe_path = validate_repo_relative_path(raw_path)
            size = len((content or "").encode("utf-8"))
            if size > MAX_FILE_BYTES:
                raise ValueError(f"File '{safe_path}' exceeds maximum size of {MAX_FILE_BYTES} bytes.")
            total_bytes += size
            if total_bytes > MAX_PAYLOAD_BYTES:
                raise ValueError("Combined file payload exceeds maximum size.")
            sanitized[safe_path] = content
        return sanitized

    @field_validator("raw_diff")
    @classmethod
    def validate_raw_diff(cls, raw_diff: Optional[str]) -> Optional[str]:
        if raw_diff is not None:
            validate_unified_diff_paths(raw_diff)
        return raw_diff


class SynthesizeRequest(BaseModel):
    file_path: str
    code: str
    vulnerability_type: str
    line_start: int
    dangerous_sink: str


@app.get("/health")
@app.get("/api/health")
async def health_check():
    return {
        "status": "online",
        "engine": "AuditCortex Agentic Core v1.0",
        "active_parsers": ["python", "javascript", "typescript", "tsx", "php", "go"],
        "llm_runner": llm_runner.get_status(),
        "zero_code_leak_guarantee": True
    }


@app.post("/api/analyze")
async def analyze_pull_request(payload: AnalyzeRequest, request: Request):
    _verify_engine_token(request)
    try:
        result = await workflow.run(
            files=payload.files,
            session_id=payload.session_id,
            raw_diff=payload.raw_diff
        )
        return result
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception:
        logger.exception("Unhandled error in /api/analyze")
        raise HTTPException(status_code=500, detail="Internal analysis engine error")


@app.get("/api/sample-prs")
async def get_sample_prs():
    return {
        "samples": [
            {
                "id": "python_cloud_service",
                "title": "Add User Profile & Diagnostic Endpoint",
                "repo": "enterprise/auth-service",
                "pr_number": 42,
                "author": "dev-engineer",
                "branch": "feature/user-profiles",
                "files_count": len(SAMPLE_PYTHON_PR),
                "description": "Introduces user management, audit log file exporting, and ping diagnostic routines."
            },
            {
                "id": "node_webhook_relay",
                "title": "Billing Webhook Relay & Backup Worker",
                "repo": "enterprise/billing-service",
                "pr_number": 88,
                "author": "backend-lead",
                "branch": "feat/webhook-forwarder",
                "files_count": len(SAMPLE_NODE_PR),
                "description": "Adds outward webhook forwarding, direct database transactions, and tenant data archiving."
            },
            {
                "id": "php_laravel_reports",
                "title": "Financial Invoices & PDF Document Converter",
                "repo": "enterprise/finance-portal",
                "pr_number": 104,
                "author": "contractor-dev",
                "branch": "fix/invoice-search",
                "files_count": len(SAMPLE_PHP_PR),
                "description": "Invoice search query builder, server document converter, and session cache restoration."
            }
        ]
    }


@app.post("/api/sample-prs/{sample_id}/analyze")
async def analyze_sample(sample_id: str, request: Request):
    _verify_engine_token(request)
    fixtures = {
        "python_cloud_service": SAMPLE_PYTHON_PR,
        "node_webhook_relay": SAMPLE_NODE_PR,
        "php_laravel_reports": SAMPLE_PHP_PR
    }
    selected_fixture = fixtures.get(sample_id)
    if not selected_fixture:
        raise HTTPException(status_code=404, detail=f"Sample fixture '{sample_id}' not found.")

    result = await workflow.run(files=selected_fixture)
    return result


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8080)
