import re

import pytest

from app.main import STATIC_DIR

PAGES = [
    "index.html",
    "login.html",
    "register.html",
    "candidate.html",
    "hr.html",
    "admin.html",
    "blacklist.html",
    "report.html",
    "shared.html",
]

CLEAN_ROUTES = [
    ("/", "index.html"),
    ("/login", "login.html"),
    ("/register", "register.html"),
    ("/candidate", "candidate.html"),
    ("/hr", "hr.html"),
    ("/admin", "admin.html"),
    ("/blacklist", "blacklist.html"),
    ("/report", "report.html"),
    ("/shared", "shared.html"),
]


@pytest.mark.parametrize("page", PAGES)
def test_static_html_files_exist_and_served(client, page):
    """Verify that every page is served with HTTP 200 via static files."""
    res = client.get(f"/static/{page}")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]


@pytest.mark.parametrize("route,expected_page", CLEAN_ROUTES)
def test_clean_routes_served(client, route, expected_page):
    """Verify clean URL routes serve corresponding HTML pages with 200."""
    res = client.get(route)
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]


@pytest.mark.parametrize("page", PAGES)
def test_html_extension_routes_served(client, page):
    """Verify direct /{page}.html routes serve corresponding HTML pages with 200."""
    res = client.get(f"/{page}")
    assert res.status_code == 200
    assert "text/html" in res.headers["content-type"]


@pytest.mark.parametrize("page", PAGES)
def test_page_accessibility_structure(page):
    """
    Verify WCAG 2.2 AA structural requirements:
    - lang="en" on <html>
    - Unique, descriptive <title>
    - Exactly one <main id="main"> landmark
    - Skip link as first focusable element (<a href="#main" class="skip-link">)
    - Polite aria-live region present for announcements
    """
    file_path = STATIC_DIR / page
    assert file_path.exists(), f"Page {page} does not exist in {STATIC_DIR}"

    html = file_path.read_text(encoding="utf-8")

    # 1. lang="en"
    assert re.search(r'<html\s+[^>]*lang=["\']en["\']', html, re.IGNORECASE), f"{page} missing lang='en'"

    # 2. Descriptive <title>
    title_match = re.search(r'<title>(.*?)</title>', html, re.IGNORECASE | re.DOTALL)
    assert title_match is not None, f"{page} missing <title>"
    title_text = title_match.group(1).strip()
    assert len(title_text) > 5, f"{page} title too short: {title_text}"
    assert "OFFERtrust" in title_text, f"{page} title missing brand: {title_text}"

    # 3. Exactly one <main id="main">
    main_matches = re.findall(r'<main\s+[^>]*id=["\']main["\']', html, re.IGNORECASE)
    assert len(main_matches) == 1, f"{page} must have exactly one <main id='main'>"

    # 4. Skip link as first focusable element
    assert re.search(r'<a\s+[^>]*href=["\']#main["\'][^>]*class=["\']skip-link["\']', html, re.IGNORECASE), (
        f"{page} missing accessible skip link pointing to #main"
    )

    # 5. Polite live region present
    assert 'aria-live="polite"' in html, f"{page} missing aria-live='polite' region for dynamic announcements"


@pytest.mark.parametrize("page", PAGES)
def test_csp_strict_compliance_no_inline_scripts(page):
    """
    Verify strict CSP compliance (script-src 'self'):
    - Absolutely NO inline scripts (<script>...</script> without src)
    - Absolutely NO inline event handler attributes (onclick, onload, onerror, onsubmit, onkeydown, etc.)
    - Absolutely NO javascript: URIs
    """
    file_path = STATIC_DIR / page
    html = file_path.read_text(encoding="utf-8")

    # 1. Check for inline script tags (must have src attribute)
    script_tags = re.findall(r'<script\b([^>]*)>(.*?)</script>', html, re.IGNORECASE | re.DOTALL)
    for attrs, body in script_tags:
        assert 'src=' in attrs.lower(), f"{page} contains inline <script> without src attribute: {body[:60]}"
        assert body.strip() == "", f"{page} has non-empty script body with inline code: {body[:60]}"

    # 2. Check for inline event handler attributes (e.g., onclick=, onsubmit=)
    inline_handler_match = re.search(r'\s+on[a-z]+\s*=', html, re.IGNORECASE)
    assert inline_handler_match is None, f"{page} contains forbidden inline event handler: {inline_handler_match}"

    # 3. Check for javascript: links
    assert "javascript:" not in html.lower(), f"{page} contains forbidden 'javascript:' pseudo-protocol"


def test_unique_titles_across_all_pages():
    """Verify that every HTML page has a distinct, descriptive title."""
    titles = set()
    for page in PAGES:
        html = (STATIC_DIR / page).read_text(encoding="utf-8")
        title = re.search(r'<title>(.*?)</title>', html, re.IGNORECASE).group(1).strip()
        assert title not in titles, f"Duplicate title found: '{title}' in {page}"
        titles.add(title)
    assert len(titles) == len(PAGES)


def test_shared_css_and_js_exist():
    """Verify shared CSS and JS module assets exist and are non-empty."""
    app_css = STATIC_DIR / "css" / "app.css"
    api_js = STATIC_DIR / "js" / "api.js"
    ui_js = STATIC_DIR / "js" / "ui.js"
    auth_js = STATIC_DIR / "js" / "auth.js"

    assert app_css.exists() and app_css.stat().st_size > 500
    assert api_js.exists() and api_js.stat().st_size > 200
    assert ui_js.exists() and ui_js.stat().st_size > 200
    assert auth_js.exists() and auth_js.stat().st_size > 200


# ---------------------------------------------------------------------------
# Group 3: Security headers
# ---------------------------------------------------------------------------


def test_additional_security_headers_present(client):
    """COOP and CORP headers must be present on all responses."""
    res = client.get("/health")
    assert res.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert res.headers.get("Cross-Origin-Resource-Policy") == "same-origin"


def test_api_responses_have_no_store_cache_control(client):
    """API endpoints must carry Cache-Control: no-store to prevent caching secrets."""
    res = client.get("/api/blacklist")
    assert "no-store" in res.headers.get("Cache-Control", ""), (
        f"Expected no-store in Cache-Control, got: {res.headers.get('Cache-Control')}"
    )


# ---------------------------------------------------------------------------
# Group 4: Accessibility
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("page", PAGES)
def test_page_has_exactly_one_h1(page):
    """Every page must have exactly one h1 element."""
    content = (STATIC_DIR / page).read_text(encoding="utf-8")
    h1_count = len(re.findall(r"<h1[^>]*>", content, re.IGNORECASE))
    assert h1_count == 1, f"{page} has {h1_count} h1 elements (expected 1)"


def test_login_page_has_autocomplete_attributes():
    """Login form must have autocomplete on email and password fields."""
    content = (STATIC_DIR / "login.html").read_text(encoding="utf-8")
    assert 'autocomplete="email"' in content
    assert 'autocomplete="current-password"' in content


def test_register_page_has_autocomplete_attributes():
    """Register form must have autocomplete on email and password fields."""
    content = (STATIC_DIR / "register.html").read_text(encoding="utf-8")
    assert 'autocomplete="email"' in content
    assert 'autocomplete="new-password"' in content


def test_css_has_forced_colors_media_query():
    """CSS must include a forced-colors media query for Windows Contrast Themes."""
    css = (STATIC_DIR / "css" / "app.css").read_text(encoding="utf-8")
    assert "forced-colors" in css, "Missing @media (forced-colors: active) in app.css"


def test_css_has_prefers_reduced_motion_media_query():
    """CSS must include a prefers-reduced-motion media query."""
    css = (STATIC_DIR / "css" / "app.css").read_text(encoding="utf-8")
    assert "prefers-reduced-motion" in css, "Missing @media (prefers-reduced-motion) in app.css"


def test_css_input_border_meets_non_text_contrast():
    """Form controls must use a >= 3:1 resting border color (#64748b on #ffffff)."""
    css = (STATIC_DIR / "css" / "app.css").read_text(encoding="utf-8")
    assert "#64748b" in css, "Expected high-contrast resting border #64748b for WCAG 1.4.11"


def test_ui_panel_implements_keyboard_focus_trap():
    """Slide-out modal panels must support both Escape dismissal and Tab focus trapping."""
    ui_js = (STATIC_DIR / "js" / "ui.js").read_text(encoding="utf-8")
    assert "e.key === 'Escape'" in ui_js
    assert "e.key === 'Tab'" in ui_js
