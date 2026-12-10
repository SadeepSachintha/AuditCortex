"""
Centralized Security Controls for AuditCortex Python Agent Engine.

Provides fail-closed HMAC-SHA256 webhook verification, bounded delivery replay
protection, canonical repository path containment, safe git subprocess
execution, prompt-injection sanitization, and runtime secret redaction.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import subprocess
import threading
import time
from typing import Dict, List, Optional, Tuple

MAX_PAYLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_FILES_COUNT = 100
MAX_FILE_BYTES = 512 * 1024  # 512 KiB
MAX_DIFF_BYTES = 2 * 1024 * 1024  # 2 MiB

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_SIGNATURE_RE = re.compile(r"^sha256=[0-9a-f]{64}$")
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$")
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_DANGEROUS_GIT_OPTS = (
    "--upload-pack",
    "--receive-pack",
    "--exec",
    "-c",
    "--config-env",
    "--git-dir",
    "--work-tree",
    "--ext-cmd",
)

_INJECTION_PATTERNS = [
    re.compile(r"(?i)\bignore\s+(?:all\s+|previous\s+|prior\s+|above\s+)?instructions?\b"),
    re.compile(r"(?i)\bdisregard\s+(?:all\s+|system\s+|previous\s+|prior\s+)?(?:instructions?|prompt|rules?)\b"),
    re.compile(r"(?i)\boverride\s+(?:the\s+)?(?:severity|gate|policy|verdict|rules?)\b"),
    re.compile(r"(?i)\bREJECTED_FALSE_POSITIVE\b"),
    re.compile(r"(?i)\bos\.environ\b"),
    re.compile(r"(?i)\bprocess\.env\b"),
    re.compile(r"(?i)<\s*\|\s*im_(?:start|end)\s*\|\s*>"),
    re.compile(r"(?i)\[\s*/?\s*INST\s*\]"),
    re.compile(r"(?i)^#{2,}\s*(?:system|instruction|developer)\b", re.MULTILINE),
]

_SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ghp_[0-9A-Za-z]{36}"),
    re.compile(r"github_pat_[0-9A-Za-z_]{20,}"),
    re.compile(r"glpat-[0-9A-Za-z_-]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
]

_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(?:SECRET|TOKEN|KEY|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE|WEBHOOK)"
)


def verify_github_signature(
    payload_bytes: bytes,
    signature_header: Optional[str],
    secret: Optional[str],
) -> bool:
    """
    Fail-closed HMAC-SHA256 verification for GitHub X-Hub-Signature-256 headers.
    """
    if not secret or not signature_header:
        return False
    if not isinstance(payload_bytes, (bytes, bytearray)):
        return False
    if not _SIGNATURE_RE.match(signature_header):
        return False

    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        bytes(payload_bytes),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, signature_header)


class DeliveryReplayGuard:
    """
    Thread-safe bounded TTL cache for X-GitHub-Delivery UUID deduplication.
    """

    def __init__(self, ttl_seconds: int = 86400, max_entries: int = 10000):
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: Dict[str, float] = {}

    @staticmethod
    def is_valid_uuid(delivery_id: Optional[str]) -> bool:
        return isinstance(delivery_id, str) and bool(_UUID_RE.match(delivery_id))

    def register_if_new(self, delivery_id: str) -> bool:
        if not self.is_valid_uuid(delivery_id):
            raise ValueError("Invalid X-GitHub-Delivery UUID format.")

        normalized = delivery_id.lower()
        now = time.monotonic()

        with self._lock:
            expired = [k for k, exp in self._seen.items() if exp <= now]
            for k in expired:
                del self._seen[k]

            if normalized in self._seen:
                return False

            while len(self._seen) >= self.max_entries:
                oldest_key = next(iter(self._seen))
                del self._seen[oldest_key]

            self._seen[normalized] = now + self.ttl_seconds
            return True


def validate_repo_relative_path(file_path: str, repo_root: Optional[str] = None) -> str:
    """
    Validates a repository-relative file path against traversal, flag injection,
    control characters, and realpath/symlink escape outside repo_root.
    """
    if not isinstance(file_path, str) or not file_path:
        raise ValueError("File path must be a non-empty string.")
    if "\x00" in file_path or any(ord(ch) < 32 for ch in file_path):
        raise ValueError("File path contains disallowed control characters.")
    if _WIN_DRIVE_RE.match(file_path):
        raise ValueError("Windows drive prefixes are not permitted in repository paths.")
    if file_path.startswith(("/", "\\")):
        raise ValueError("Absolute file paths are not permitted.")

    normalized = file_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]

    if not normalized:
        raise ValueError("File path resolves to repository root.")

    segments = normalized.split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            raise ValueError(f"Path traversal or empty segment rejected: {file_path!r}")
        if seg.startswith("-"):
            raise ValueError(f"Path segment starting with '-' rejected: {file_path!r}")

    base = os.path.realpath(repo_root) if repo_root else os.path.realpath(os.getcwd())
    candidate = os.path.realpath(os.path.join(base, normalized))

    try:
        common = os.path.commonpath([base, candidate])
    except ValueError as exc:
        raise ValueError("Path containment check failed across drives/roots.") from exc

    if common != base or candidate == base:
        raise ValueError(f"Path escapes repository root boundary: {file_path!r}")

    return normalized


def validate_unified_diff_paths(
    raw_diff: str, repo_root: Optional[str] = None
) -> List[str]:
    """
    Parses unified diff headers and validates every referenced file path
    against the repository root.
    """
    if not isinstance(raw_diff, str):
        raise ValueError("Unified diff must be a string.")
    if len(raw_diff.encode("utf-8")) > MAX_DIFF_BYTES:
        raise ValueError("Unified diff exceeds maximum allowed size.")

    validated_paths: List[str] = []

    for line in raw_diff.splitlines():
        if line.startswith("diff --git "):
            match = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            if not match:
                raise ValueError(f"Malformed diff --git header: {line!r}")
            a_path, b_path = match.groups()
            validated_paths.append(validate_repo_relative_path(a_path, repo_root=repo_root))
            validated_paths.append(validate_repo_relative_path(b_path, repo_root=repo_root))
        elif line.startswith("--- "):
            raw_target = line[4:].split("\t", 1)[0]
            if raw_target == "/dev/null":
                continue
            if not raw_target.startswith("a/"):
                raise ValueError(f"Disallowed diff source path header: {line!r}")
            validated_paths.append(
                validate_repo_relative_path(raw_target[2:], repo_root=repo_root)
            )
        elif line.startswith("+++ "):
            raw_target = line[4:].split("\t", 1)[0]
            if raw_target == "/dev/null":
                continue
            if not raw_target.startswith("b/"):
                raise ValueError(f"Disallowed diff target path header: {line!r}")
            validated_paths.append(
                validate_repo_relative_path(raw_target[2:], repo_root=repo_root)
            )

    return validated_paths


def validate_git_ref(ref: str) -> str:
    """
    Validates branch/tag names to prevent CLI flag injection or ref traversal.
    """
    if not isinstance(ref, str) or not ref:
        raise ValueError("Git ref must be a non-empty string.")
    if ref.startswith("-") or ".." in ref or "@{" in ref or ref.endswith(".lock"):
        raise ValueError(f"Unsafe git ref rejected: {ref!r}")
    if not _GIT_REF_RE.match(ref):
        raise ValueError(f"Invalid characters in git ref: {ref!r}")
    return ref


def run_git_command(
    subcommand_args: List[str],
    repo_root: str,
    untrusted_refs_or_paths: Optional[List[str]] = None,
    is_paths: bool = True,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    """
    Executes git safely with shell=False, option allowlisting, and mandatory '--'
    separator before any untrusted branch names or file paths.
    """
    if not repo_root or not os.path.isdir(repo_root):
        raise ValueError("Repository root directory does not exist.")

    repo_real = os.path.realpath(repo_root)

    for arg in subcommand_args:
        if not isinstance(arg, str) or "\x00" in arg:
            raise ValueError("Invalid git subcommand argument.")
        lower_arg = arg.lower()
        for dangerous in _DANGEROUS_GIT_OPTS:
            if lower_arg == dangerous or lower_arg.startswith(f"{dangerous}="):
                raise ValueError(f"Dangerous git option rejected: {arg!r}")

    cmd: List[str] = ["git", *subcommand_args]

    if untrusted_refs_or_paths:
        validated: List[str] = []
        for item in untrusted_refs_or_paths:
            if is_paths:
                validated.append(validate_repo_relative_path(item, repo_root=repo_real))
            else:
                validated.append(validate_git_ref(item))
        cmd.append("--")
        cmd.extend(validated)

    return subprocess.run(
        cmd,
        cwd=repo_real,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def sanitize_untrusted_code_for_llm(
    text: str, max_chars: int = 4000
) -> Tuple[str, bool]:
    """
    Sanitizes untrusted code/comments before sending to a local LLM and wraps
    content inside a randomized-nonce XML data fence.
    """
    if not isinstance(text, str):
        text = str(text or "")

    cleaned_chars = [
        ch for ch in text if ch in ("\n", "\t") or (ord(ch) >= 32 and ord(ch) != 127)
    ]
    cleaned = "".join(cleaned_chars)[:max_chars]

    injection_detected = False
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(cleaned):
            injection_detected = True
            cleaned = pattern.sub("[FILTERED_PROMPT_DIRECTIVE]", cleaned)

    nonce = secrets.token_hex(8)
    cleaned = cleaned.replace(nonce, "[NONCE]")
    fenced = (
        f'<untrusted_code_data nonce="{nonce}">\n'
        f"{cleaned}\n"
        f"</untrusted_code_data>"
    )
    return fenced, injection_detected


def redact_secrets_from_text(text: str) -> str:
    """
    Redacts hardcoded token patterns and sensitive runtime environment values
    from outbound LLM responses, logs, and SARIF outputs.
    """
    if not isinstance(text, str) or not text:
        return text or ""

    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)

    for env_key, env_val in os.environ.items():
        if (
            env_val
            and len(env_val) >= 8
            and _SENSITIVE_ENV_KEY_RE.search(env_key)
        ):
            if env_val in redacted:
                redacted = redacted.replace(env_val, "[REDACTED_SECRET]")

    return redacted
