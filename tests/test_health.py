def test_health_endpoint_success(client):
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["app_name"] == "OFFERtrust"
    assert data["database"] == "connected"
    assert "timestamp" in data
    assert "details" in data


def test_security_headers_present(client):
    response = client.get("/health")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("X-XSS-Protection") == "0"
    assert response.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "default-src 'self'" in response.headers.get("Content-Security-Policy", "")


def test_root_serves_landing_page(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "OFFERtrust" in response.text
