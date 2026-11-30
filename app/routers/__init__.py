from app.routers.auth import router as auth_router
from app.routers.consent import router as consent_router
from app.routers.health import router as health_router
from app.routers.offers import router as offers_router
from app.routers.reports_blacklist import router as reports_blacklist_router
from app.routers.verification import router as verification_router

__all__ = [
    "auth_router",
    "consent_router",
    "health_router",
    "offers_router",
    "reports_blacklist_router",
    "verification_router",
]
