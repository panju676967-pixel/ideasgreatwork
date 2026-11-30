import base64
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path

# Throwaway secrets (and a throwaway database) so this script never needs a real .env and never
# writes data encrypted with a temporary key into the real database. Real env values still win.
os.environ.setdefault("JWT_SECRET", secrets.token_hex(32))
os.environ.setdefault("VERIFICATION_SECRET", secrets.token_hex(32))
os.environ.setdefault("CSRF_SECRET", secrets.token_hex(32))
os.environ.setdefault("ENCRYPTION_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode())
os.environ.setdefault("DATABASE_URL", f"sqlite:///{Path(tempfile.mkdtemp(prefix='offertrust_baseline_')) / 'baseline.db'}")

# Ensure project root in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi import Request
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.core.database import Base, SessionLocal, engine
from app.core.init_db import init_db_and_seed
from app.models.models import Offer, User
from app.services.offer_service import analyze_offer_by_id, list_candidate_offers
from app.services.verification_service import get_company_hr_queue


# Query Counter using SQLAlchemy events
class QueryCounter:
    def __init__(self):
        self.count = 0
        self.queries = []

    def __call__(self, conn, cursor, statement, parameters, context, executemany):
        self.count += 1
        self.queries.append(statement)

    def reset(self):
        self.count = 0
        self.queries.clear()

counter = QueryCounter()
# Throwaway database: create the schema first
Base.metadata.create_all(bind=engine)

event.listen(engine, "before_cursor_execute", counter)

db: Session = SessionLocal()

print("=== BASELINE MEASUREMENTS ===")

# 1. Seed re-run measurement
counter.reset()
t0 = time.perf_counter()
init_db_and_seed(db)
t_seed = (time.perf_counter() - t0) * 1000
seed_queries = counter.count
print(f"1. init_db_and_seed (idempotent re-run): {seed_queries} queries, {t_seed:.2f} ms")

# Get candidate user
candidate = db.query(User).filter(User.email == "candidate.user@example.com").first()
hr_user = db.query(User).filter(User.email == "hr@acme.com").first()
sample_offer = db.query(Offer).filter(Offer.candidate_id == candidate.id).first()

# 2. Candidate Offer List (N+1 audit check)
counter.reset()
t0 = time.perf_counter()
res = list_candidate_offers(db, candidate, page=1, page_size=10)
t_list = (time.perf_counter() - t0) * 1000
list_queries = counter.count
print(f"2. list_candidate_offers ({len(res.items)} items): {list_queries} queries, {t_list:.2f} ms")

# 3. HR Queue List
counter.reset()
t0 = time.perf_counter()
res_hr = get_company_hr_queue(db, hr_user, page=1, page_size=10)
t_hr = (time.perf_counter() - t0) * 1000
hr_queries = counter.count
print(f"3. get_company_hr_queue ({len(res_hr.items)} items): {hr_queries} queries, {t_hr:.2f} ms")

# 4. Analyze offer
class MockScope:
    client = ("127.0.0.1", 50000)
    headers = []

dummy_req = Request({"type": "http", "client": ("127.0.0.1", 50000), "headers": []})
counter.reset()
t0 = time.perf_counter()
_, analysis_res = analyze_offer_by_id(db, sample_offer.id, candidate, dummy_req)
t_analyze = (time.perf_counter() - t0) * 1000
analyze_queries = counter.count
print(f"4. analyze_offer_by_id: {analyze_queries} queries, {t_analyze:.2f} ms")

db.close()
