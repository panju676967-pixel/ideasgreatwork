import http.cookiejar
import json
import urllib.parse
import urllib.request

cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

def test_url(url, method="GET", data=None, headers=None):
    req = urllib.request.Request(url, method=method)
    if data:
        req.data = data
        req.add_header("Content-Type", "application/json")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    resp = opener.open(req)
    return resp.status, resp.read().decode("utf-8")

print("--- 1. Testing Public & Static Pages ---")
pages = [
    "/",
    "/index.html",
    "/login",
    "/login.html",
    "/register",
    "/register.html",
    "/blacklist",
    "/blacklist.html",
    "/candidate",
    "/candidate.html",
    "/hr",
    "/hr.html",
    "/admin",
    "/admin.html",
    "/report",
    "/report.html",
    "/shared",
    "/shared.html",
]

for p in pages:
    status, body = test_url(f"http://127.0.0.1:8000{p}")
    assert status == 200, f"Page {p} returned {status}"
    print(f"✔ {p.ljust(18)}: HTTP {status} (OK), size: {len(body)} bytes")

print("\n--- 2. Testing Candidate Sample Flow ---")
status, body = test_url("http://127.0.0.1:8000/api/auth/demo/candidate", method="POST")
assert status == 200
print(f"✔ Candidate Sample Login: HTTP {status}")

status, body = test_url("http://127.0.0.1:8000/api/auth/me")
user_data = json.loads(body)
print(f"✔ Current User: {user_data.get('email')} ({user_data.get('role')})")
assert user_data.get("role") == "candidate"

status, body = test_url("http://127.0.0.1:8000/api/offers")
offers_data = json.loads(body)
items = offers_data.get("items", [])
print(f"✔ Candidate Offers Returned: {len(items)} offer(s) (total: {offers_data.get('total')})")
for o in items:
    print(f"   - Offer ID: {o.get('id')} | Company: {o.get('company_name')} | Status: {o.get('status')} | Score: {o.get('trust_score')} ({o.get('verdict')})")

print("\n--- 3. Testing HR Sample Flow ---")
status, body = test_url("http://127.0.0.1:8000/api/auth/demo/hr", method="POST")
assert status == 200
print(f"✔ HR Sample Login: HTTP {status}")

status, body = test_url("http://127.0.0.1:8000/api/hr/queue")
hr_queue = json.loads(body)
print(f"✔ HR Verification Queue: {hr_queue.get('total')} pending offer(s)")
for item in hr_queue.get("items", []):
    print(f"   - Queue Offer ID: {item.get('id')} | Candidate: {item.get('candidate_name')} | Role: {item.get('role')} | Verdict: {item.get('verdict')}")

print("\n--- 4. Testing Admin Sample Flow ---")
status, body = test_url("http://127.0.0.1:8000/api/auth/demo/admin", method="POST")
assert status == 200
print(f"✔ Admin Sample Login: HTTP {status}")

status, body = test_url("http://127.0.0.1:8000/api/admin/reports")
reports = json.loads(body)
print(f"✔ Admin Reports Queue: {reports.get('total')} report(s)")

status, body = test_url("http://127.0.0.1:8000/api/blacklist/public")
blacklist = json.loads(body)
print(f"✔ Public Blacklist: {blacklist.get('total')} active blacklisted entities")

print("\n=======================================================")
print("ALL FRONTEND PAGES AND BACKEND APIS ARE 100% OPERATIONAL!")
print("=======================================================")
