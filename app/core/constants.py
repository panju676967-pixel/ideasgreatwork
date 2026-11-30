from enum import Enum


class UserRole(str, Enum):
    CANDIDATE = "candidate"
    HR = "hr"
    COMPANY_ADMIN = "company_admin"
    ADMIN = "admin"


class OfferStatus(str, Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    FLAGGED = "flagged"
    REJECTED = "rejected"
    REVOKED = "revoked"


class VerificationStatus(str, Enum):
    IN_PROGRESS = "in_progress"
    AUTHENTIC = "authentic"
    SUSPICIOUS = "suspicious"
    FRAUDULENT = "fraudulent"
    UNVERIFIABLE = "unverifiable"


class ConsentStatus(str, Enum):
    PENDING = "pending"
    GRANTED = "granted"
    REVOKED = "revoked"
    EXPIRED = "expired"


class FraudReportStatus(str, Enum):
    SUBMITTED = "submitted"
    UNDER_REVIEW = "under_review"
    CONFIRMED = "confirmed"
    DISMISSED = "dismissed"


class BlacklistType(str, Enum):
    ORGANIZATION = "organization"
    RECRUITER = "recruiter"
    DOMAIN = "domain"
    EMAIL = "email"
    PHONE = "phone"


class AuditAction(str, Enum):
    USER_REGISTER = "user_register"
    USER_LOGIN = "user_login"
    USER_LOGIN_FAILED = "user_login_failed"
    USER_LOCKED_OUT = "user_locked_out"
    USER_DEMO_LOGIN = "user_demo_login"
    USER_LOGOUT = "user_logout"
    OFFER_UPLOAD = "offer_upload"
    OFFER_VERIFY = "offer_verify"
    CONSENT_REQUEST = "consent_request"
    CONSENT_GRANT = "consent_grant"
    CONSENT_REVOKE = "consent_revoke"
    FRAUD_REPORTED = "fraud_reported"
    BLACKLIST_ADDED = "blacklist_added"
    DATA_ACCESS = "data_access"
