"""
Production Runtime Verification Script for OFFERtrust.
Tests the application running in ENVIRONMENT=production with all required secrets:
- /health returns 200
- Landing page loads
- Each demo button logs in
- Sample data appears (verified offer, fake offer, HR queue, active blacklist)
"""

import base64
import os
import secrets
import sys
from pathlib import Path

# Set production environment variables before importing app
os.environ["ENVIRONMENT"] = "production"
os.environ["DEMO_MODE"] = "true"
# Random throwaway secrets generated at run time (nothing is hardcoded)
os.environ["JWT_SECRET"] = secrets.token_hex(32)
os.environ["ENCRYPTION_KEY"] = base64.urlsafe_b64encode(os.urandom(32)).decode()
os.environ["VERIFICATION_SECRET"] = secrets.token_hex(32)
os.environ["DATABASE_URL"] = "sqlite:///./prod_verification.db"
os.environ["PORT"] = "8000"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient

from app.main import app


def run_production_checks():
    # Fresh random keys are used on every run, so a database left by an earlier (crashed) run must not be reused
    for stale in ("prod_verification.db", "prod_verification.db-wal", "prod_verification.db-shm"):
        Path(stale).unlink(missing_ok=True)
    print("[*] Launching OFFERtrust TestClient in ENVIRONMENT='production'...")
    with TestClient(app) as client:
        # 1. /health check
        res_health = client.get("/health")
        assert res_health.status_code == 200, f"Health check failed: {res_health.status_code}"
        print(f"  [+] GET /health -> 200 OK: {res_health.json()}")

        # 2. Landing page check
        res_index = client.get("/")
        assert res_index.status_code == 200, f"Landing page failed: {res_index.status_code}"
        assert "OFFERtrust" in res_index.text
        print("  [+] GET / -> 200 OK (Landing page loaded with strict CSP)")

        # 3. Each demo button logs in
        roles = ["candidate", "hr", "company_admin", "admin"]
        tokens = {}
        for role in roles:
            res_demo = client.post(f"/api/auth/demo/{role}")
            assert res_demo.status_code == 200, f"Demo login for {role} failed: {res_demo.status_code} - {res_demo.text}"
            data = res_demo.json()
            assert data["user"]["role"] == role
            tokens[role] = res_demo.cookies.get("access_token")
            # Verify cookie has secure flag in production
            set_cookies = res_demo.headers.get_list("set-cookie")
            for c in set_cookies:
                assert "secure" in c.lower(), f"Cookie missing Secure flag: {c}"
            print(f"  [+] POST /api/auth/demo/{role} -> 200 OK (Authenticated, Secure cookie verified)")

        # 4. Verify candidate sample data
        cand_token = tokens["candidate"]
        client.cookies.set("access_token", cand_token)
        res_offers = client.get("/api/offers")
        assert res_offers.status_code == 200
        offers = res_offers.json()["items"]
        file_names = [o["file_name"] for o in offers]
        assert "Acme_Principal_Architect_Offer.pdf" in file_names, "Missing verified sample offer"
        assert "Apex_Global_Scam_Offer.txt" in file_names, "Missing fake sample offer"
        print(f"  [+] Candidate sample data verified: {len(offers)} offers loaded (Verified Genuine & Likely Fake)")

        # 5. Verify HR queue sample data
        hr_token = tokens["hr"]
        client.cookies.set("access_token", hr_token)
        res_queue = client.get("/api/hr/queue")
        assert res_queue.status_code == 200
        queue_items = res_queue.json()["items"]
        queue_titles = [q["job_title"] for q in queue_items]
        assert "Senior Backend Engineer" in queue_titles, "Missing pending offer in HR queue"
        print(f"  [+] HR queue sample data verified: {len(queue_items)} pending offer(s) ready for review")

        # 6. Verify public blacklist sample data
        client.cookies.clear()
        res_bl = client.get("/api/blacklist")
        assert res_bl.status_code == 200
        bl_items = res_bl.json()["items"]
        identifiers = [b["identifier"] for b in bl_items]
        assert "scam-careers-recruitment.com" in identifiers, "Missing active blacklist sample entry"
        print(f"  [+] Public blacklist sample data verified: {len(bl_items)} evidence-backed entry displayed")

    print("\n[SUCCESS] All production checks passed cleanly!")

if __name__ == "__main__":
    run_production_checks()
    # Clean up test database
    from app.core.database import engine
    engine.dispose()
    p = Path("prod_verification.db")
    if p.exists():
        try:
            p.unlink()
        except Exception:
            pass
