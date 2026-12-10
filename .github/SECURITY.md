# Security Policy

## Supported Versions

AuditCortex follows semantic versioning. The following versions are currently supported with security updates:

| Version | Supported          |
| ------- | ------------------ |
| 1.x     | :white_check_mark: |
| < 1.0   | :x:                |

## Reporting a Vulnerability

We take the security of AuditCortex and its users very seriously. If you discover or suspect a security vulnerability, please do **NOT** open a public issue or pull request.

Instead, please report it responsibly through one of the following channels:

1. **GitHub Private Vulnerability Reporting:**  
   Navigate to the repository's [Security Tab](https://github.com/SadeepSachintha/AuditCortex/security) and click on **"Report a vulnerability"** to open a confidential advisory draft.
2. **Security Contact:**  
   If GitHub private vulnerability reporting is unavailable, please contact the maintainer directly via GitHub profile: [@SadeepSachintha](https://github.com/SadeepSachintha).

### What to Include in Your Report
To help us triage and reproduce the issue quickly, please provide:
- A clear description of the vulnerability and its potential impact.
- Step-by-step instructions or proof-of-concept (PoC) code to reproduce the issue.
- Relevant environment details (OS, Python version, PHP version, local LLM runner used).
- Any proposed remediation or mitigation if known.

### Response Timeline
- **Initial Acknowledgment:** Within 48 hours.
- **Triage & Status Update:** Within 5 business days.
- **Patch Release & Advisory Disclosure:** Coordinated release once fix is validated.

## Built-In Security Controls

AuditCortex ships with the following default hardening controls:
- **Fail-Closed Webhooks**: GitHub (`X-Hub-Signature-256`) and GitLab (`X-Gitlab-Token`) webhooks require configured secrets and are verified before JSON parsing, with 5 MiB payload limits (`413`) and UUID replay deduplication (`409`).
- **Zero-Leak Local LLM Binding**: Ollama/vLLM endpoints are restricted to loopback (`127.0.0.1`, `::1`, `localhost`) or explicitly allowlisted internal hosts (`ALLOWED_INTERNAL_LLM_HOSTS`), with HTTP redirects disabled and optional Bearer token auth.
- **Prompt Injection & Gate Protection**: Untrusted code is sanitized and wrapped in randomized-nonce `<untrusted_code_data>` fences; runtime secrets are redacted from outputs and SARIF exports; deterministic `CRITICAL` AST/manifest findings cannot be suppressed by LLM output.
- **Path & Subprocess Containment**: Git/CLI invocations use argument arrays (`shell=False`) with `--` separators, symlink skipping, and `realpath`/`commonpath` containment.
- **Frontend & SSRF Protection**: Review Terminal blocks Vue CSTI/XSS, hides repository secrets from serialization, enforces security headers, and restricts Slack/Teams outbound alerts to HTTPS allowlisted hosts with private IP blocking.

Thank you for helping keep AuditCortex safe and secure for the community!
