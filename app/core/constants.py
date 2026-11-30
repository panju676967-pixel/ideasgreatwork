"""Domain enums, fraud scoring weights, and security policy constants."""

from enum import Enum


class UserRole(str, Enum):
    """Supported user roles enforcing least-privilege access control."""

    CANDIDATE = "candidate"
    HR = "hr"
    COMPANY_ADMIN = "company_admin"
    ADMIN = "admin"


class OfferStatus(str, Enum):
    """Lifecycle states for uploaded and issued recruitment offer letters."""

    PENDING = "pending"
    VERIFIED = "verified"
    FLAGGED = "flagged"
    REJECTED = "rejected"
    REVOKED = "revoked"


class VerificationStatus(str, Enum):
    """Outcome categories for HR authenticity attestations."""

    IN_PROGRESS = "in_progress"
    AUTHENTIC = "authentic"
    SUSPICIOUS = "suspicious"
    FRAUDULENT = "fraudulent"
    UNVERIFIABLE = "unverifiable"


class ConsentStatus(str, Enum):
    """Consent grant lifecycle states."""

    PENDING = "pending"
    GRANTED = "granted"
    REVOKED = "revoked"
    EXPIRED = "expired"


class FraudReportStatus(str, Enum):
    """Triage states for user-submitted fraud reports."""

    SUBMITTED = "submitted"
    UNDER_REVIEW = "under_review"
    ACCEPTED = "accepted"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    DISMISSED = "dismissed"


class BlacklistType(str, Enum):
    """Entity types eligible for evidence-backed fraud blacklisting."""

    ORGANIZATION = "organization"
    RECRUITER = "recruiter"
    DOMAIN = "domain"
    EMAIL = "email"
    PHONE = "phone"


class AuditAction(str, Enum):
    """Canonical action names written to the tamper-evident audit log."""

    USER_REGISTER = "user_register"
    USER_LOGIN = "user_login"
    USER_LOGIN_FAILED = "user_login_failed"
    USER_LOCKED_OUT = "user_locked_out"
    USER_DEMO_LOGIN = "user_demo_login"
    USER_LOGOUT = "user_logout"
    TOKEN_REVOKED = "token_revoked"  # noqa: S105
    OFFER_UPLOAD = "offer_upload"
    OFFER_ISSUED_BY_HR = "offer_issued_by_hr"
    OFFER_VERIFY = "offer_verify"
    CONSENT_REQUEST = "consent_request"
    CONSENT_GRANT = "consent_grant"
    CONSENT_REVOKE = "consent_revoke"
    CONSENT_VIEW = "consent_view"
    CONSENT_VIEW_DENIED = "consent_view_denied"
    FRAUD_REPORTED = "fraud_reported"
    REPORT_REVIEWED = "report_reviewed"
    BLACKLIST_ADDED = "blacklist_added"
    BLACKLIST_APPEALED = "blacklist_appealed"
    BLACKLIST_RESOLVED = "blacklist_resolved"
    DATA_ACCESS = "data_access"


# ---------------------------------------------------------------------------
# Security & Validation Constants
# ---------------------------------------------------------------------------
ALLOWED_JWT_ALGORITHMS: frozenset[str] = frozenset({"HS256", "HS384", "HS512"})
MAX_CONSENT_EXPIRY_DAYS: int = 90
MAX_TEXT_ANALYSIS_CHARS: int = 50_000
MAX_PAGE_SIZE: int = 50
LOCKOUT_MAX_FAILED_ATTEMPTS: int = 5
LOCKOUT_DURATION_MINUTES: int = 15

# ---------------------------------------------------------------------------
# Fraud Scoring Weights, Thresholds & Caps (all deductions from baseline 100)
# ---------------------------------------------------------------------------
FRAUD_SCORE_BASELINE: int = 100
CRITICAL_SCORE_CAP: int = 35

WEIGHT_EXACT_DUPLICATE: int = 65
WEIGHT_NEAR_DUPLICATE: int = 35
WEIGHT_DOMAIN_MISMATCH: int = 25
WEIGHT_FREE_MAIL_SENDER: int = 25
WEIGHT_BLACKLISTED_COMPANY: int = 70
WEIGHT_PAYMENT_REQUEST: int = 65
WEIGHT_URGENCY_PRESSURE: int = 15
WEIGHT_UNREALISTIC_COMPENSATION: int = 20
WEIGHT_MISSING_FIELDS: int = 20
WEIGHT_DATE_INCONSISTENCY: int = 20
WEIGHT_AI_SCAM_LANGUAGE: int = 25

SIMHASH_NEAR_DUPLICATE_MAX_DISTANCE: int = 3
SALARY_OUTLIER_MULTIPLIER: float = 3.0
INR_PER_USD_APPROX: float = 83.0
OFFER_DATE_MAX_FUTURE_DAYS: int = 180
OFFER_DATE_MAX_PAST_DAYS: int = 5 * 365
AI_SCAM_LIKELIHOOD_THRESHOLD: float = 0.70
