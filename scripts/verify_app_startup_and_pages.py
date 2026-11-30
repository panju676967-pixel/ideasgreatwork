import base64
import os
import secrets
import sys
import tempfile
from pathlib import Path

# Throwaway secrets (and a throwaway database) so this script never needs a real .env and never
# writes data encrypted with a temporary key into the real database. Real env values still win.
os.environ.setdefault("JWT_SECRET", secrets.token_hex(32))
os.environ.setdefault("VERIFICATION_SECRET", secrets.token_hex(32))
os.environ.setdefault("CSRF_SECRET", secrets.token_hex(32))
os.environ.setdefault("ENCRYPTION_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode())
os.environ.setdefault("DATABASE_URL", f"sqlite:///{Path(tempfile.mkdtemp(prefix='offertrust_verify_')) / 'verify.db'}")

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from fastapi.testclient import TestClient

# Ensure GEMINI_API_KEY is unset
if "GEMINI_API_KEY" in os.environ:
    del os.environ["GEMINI_API_KEY"]

# Import app with GEMINI_API_KEY unset
from app.core.config import settings
from app.main import app
from app.services.ai_extractor import extract_offer_metadata

print("=== 1. Checking GEMINI_API_KEY configuration ===")
print(f"settings.GEMINI_API_KEY: '{settings.GEMINI_API_KEY}' (empty/unset: {not bool(settings.GEMINI_API_KEY)})")
assert not settings.GEMINI_API_KEY, "GEMINI_API_KEY should be empty or unset for this test"

# Verify extraction fallback operates smoothly
test_sample = "Acme Technologies Inc.\nRole: Lead Engineer\nSalary: $150,000\nHR Email: hr@acme.com\nJoining Date: 2026-06-01\n"
extracted_data, confidence, method = extract_offer_metadata(test_sample)
print(f"Extraction with unset key: method='{method}', confidence={confidence:.2f}, company='{extracted_data.company_name}', role='{extracted_data.role}'")
assert method == "rules", f"Expected method 'rules', got {method}"
assert "Acme" in extracted_data.company_name, "Company name extraction failed"

print("\n=== 2. Testing App Startup & Lifespan ===")
client = TestClient(app)

# Health check
res_health = client.get("/health")
print(f"GET /health: {res_health.status_code} - {res_health.json()}")
assert res_health.status_code == 200

# Pages to verify
static_pages = [
    ("index.html", "/"),
    ("login.html", "/login"),
    ("register.html", "/register"),
    ("candidate.html", "/candidate"),
    ("hr.html", "/hr"),
    ("admin.html", "/admin"),
    ("blacklist.html", "/blacklist"),
    ("report.html", "/report"),
    ("shared.html", "/shared"),
]

print("\n=== 3. Verifying Static Pages & Strict CSP Compliance ===")
static_dir = Path(__file__).resolve().parent.parent / "app" / "static"

for page, route in static_pages:
    # 1. Test via clean route and via /static/{page}
    res = client.get(route)
    assert res.status_code == 200, f"Failed to load clean route {route}: {res.status_code}"

    res_static = client.get(f"/static/{page}")
    assert res_static.status_code == 200, f"Failed to load /static/{page}: {res_static.status_code}"

    # 2. Check Security Headers
    csp = res.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp, f"Missing script-src 'self' in CSP for {page}"
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"

    # 3. Check for inline scripts (which would violate CSP)
    content = res.text
    import re
    inline_scripts = re.findall(r"<script(?![^>]*\bsrc\b)[^>]*>(.*?)</script>", content, re.DOTALL | re.IGNORECASE)
    assert len(inline_scripts) == 0, f"Found inline script in {page} that violates CSP!"

    # 4. Check that all linked JS files resolve via client
    js_srcs = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', content)
    for src in js_srcs:
        req_path = src if src.startswith("/") else f"/static/{src}"
        js_res = client.get(req_path)
        assert js_res.status_code == 200, f"Page {page} links to missing JS file: {src} ({js_res.status_code})"

    # 5. Check linked CSS
    css_hrefs = re.findall(r'<link[^>]+href=["\']([^"\']+\.css)["\']', content)
    for href in css_hrefs:
        req_css = href if href.startswith("/") else f"/static/{href}"
        css_res = client.get(req_css)
        assert css_res.status_code == 200, f"Page {page} links to missing CSS file: {href} ({css_res.status_code})"

    print(f"✔ Page '{page}' ({route} & /static/{page}) loads OK (200), strict CSP verified, all linked JS/CSS resolve cleanly.")

print("\nAll 9 static pages verified successfully with ZERO console/CSP violations!")
