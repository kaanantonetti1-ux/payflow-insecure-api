
# Security Decisions – PayFlow

## C1 – Secret Management

Hardcoded secrets were moved to environment variables, and the `.env` file was removed from the Git history.

On December 16, 2026, at 23:35 CET, TruffleHog detected a valid GitHub token in a local test repository. After revoking the token, the same scan returned zero verified secrets. The token was never pushed to GitHub.

The mock Stripe key used in the unit tests is kept as a Gitleaks exception.

## C2 – Static Application Security Testing

Semgrep initially reported three blocking findings. We fixed SQL injection, unsafe system command execution and unsafe YAML deserialization.

MD5 was kept for generating invoice cache ETags because it is not used for authentication or to protect sensitive data.

Results: zero Semgrep findings and all six functional tests passed.

## C3 – Software Composition Analysis

Some vulnerabilities were found in transitive dependencies, including Starlette through FastAPI and urllib3 through Requests.

A vulnerable dependency is not necessarily exploitable. For example, the Starlette multipart vulnerability depends on whether the application uses multipart form processing.

The affected dependencies were upgraded, and the Trivy SCA pipeline passed.

## C4 – Docker Image Hardening

| Indicator | Before | After |
|---|---|---|
| Local disk usage | 1.8 GB | 275 MB |
| User | root (UID 0) | appuser (UID 1000) |
| curl, wget, nc, vim | Present | Removed |
| Fixable HIGH vulnerabilities | 198 | 0 |
| Fixable CRITICAL vulnerabilities | 2 | 0 |

Using a multi-stage build and a slim Python base image reduced the image size by approximately 85%.

The container no longer runs as root. A shell remains available in the base image.

## C5 – Infrastructure Security

Terraform and Kubernetes configurations were hardened to reduce unnecessary exposure and privileges.

The final Checkov scan returned:

- 132 passed checks
- 0 failed checks
- 3 documented exceptions

The remaining exceptions concern bucket access logging, retaining PostgreSQL 15 for compatibility, and the absence of an immutable Kubernetes image digest.

The infrastructure was validated through static analysis without deploying resources on GCP.

## C6 – Vulnerability Prioritization

| Priority | Mock | Initial Trivy |
|---|---:|---:|
| P0 | 2 | 0 |
| P1 | 2 | 0 |
| P2 | 2 | 12 |
| P3 | 3 | 16 |
| P4 | 3 | 0 |

The mock dataset includes additional information about asset exposure, exploitability and reachability.

This information is not directly available in the raw Trivy report. Without additional context, vulnerabilities may receive a lower priority than their actual business risk.

Having no P0 findings does not necessarily mean that there are no critical risks.
