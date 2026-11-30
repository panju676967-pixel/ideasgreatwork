# Changes (Unified Best Build)

Merged and enhanced the best of `current` (efficiency, accessibility, test suite) and `edited` (security hardening, code quality, problem statement alignment), resolving all unwired hooks and closing documented gaps:

## Security & Tamper-Evident Audit
- **JWT Server-Side Revocation (`POST /api/auth/logout`)**: Wired `revoke_access_token()` into logout to persist `jti` into `revoked_tokens` and emit `AuditAction.TOKEN_REVOKED`, blocking replay of logged-out cookies or Bearer tokens.
- **Rate Limiter Enforcement & Bounded Memory**: Wired `register_rate_limiter` (10/min) and `verify_rate_limiter` (20/min) into registration and HR verification endpoints; added periodic stale-key pruning in `InMemoryRateLimiter`.
- **Active Payload Blocking Without `libmagic`**: Extended `_detect_builtin_magic_type()` to reject HTML, SVG, shebang scripts, and PE/ELF executables even when `libmagic` is unavailable.
- **Audit Chain Verification & Sanitized Logging**: Streamed `verify_audit_log_chain()` via `.yield_per(500)`, added admin endpoint `GET /api/admin/audit/verify`, sanitized error path logging in `app/main.py`, and masked internal DB exception details in `GET /health`.

## Problem Statement Alignment & Code Quality
- **Consent Purpose & One-Time Disclosure**: Wired `ConsentGrant.purpose` and `ConsentGrant.one_time` across schemas, service logic (auto-revoking single-use grants immediately upon first read), and Candidate/Shared frontend views.
- **Official HR Offer Issuance (`POST /api/hr/offers`)**: Enabled verified corporate HR/Company Admins to issue official pre-verified offers directly to candidates with Fernet-encrypted compensation, fraud scoring, HMAC-SHA256 stamp, and `AuditAction.OFFER_ISSUED_BY_HR` logging.
- **Eliminated Magic Numbers**: Replaced hardcoded fraud weights, thresholds, lockout durations, and page limits across `fraud_detection.py`, `auth_service.py`, `consent_service.py`, and `report_blacklist_service.py` with centralized constants from `app/core/constants.py`.

## Efficiency & Accessibility
- **O(1) & Column-Scoped Queries**: Pre-compiled fraud detection regexes at module import, narrowed blacklist/duplicate lookups to needed columns, and preserved banded SimHash O(1) scaling.
- **WCAG 2.2 AA Upgrades**: Resolved the `1.4.11 Non-text Contrast` form border gap (`#64748b`, 4.76:1 on white), implemented Tab/Shift+Tab keyboard focus trapping in `ui.js::openDetailPanel`, and replaced blocking `alert()` calls in `candidate_page.js` with accessible error summaries.
- **Clean Packaging & Tests**: Redirected `UPLOAD_DIR` in `tests/conftest.py` to a temporary directory, added `tests/test_security_hardening.py` and accessibility regression checks in `tests/test_frontend.py`, and removed leftover `uploads/` artifacts.
