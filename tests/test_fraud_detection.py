import json
from unittest.mock import MagicMock, patch

import pytest

from app.core.config import settings
from app.core.constants import OfferStatus, UserRole
from app.core.hashing import compute_sha256, compute_simhash, get_simhash_bands
from app.core.security import create_access_token
from app.models.models import BlacklistEntry, Company, Offer, User
from app.schemas.offer import ExtractedOfferData
from app.services.fraud_detection import (
    Signal,
    evaluate_offer_fraud,
    signal_ai_scam_language,
    signal_blacklisted_company,
    signal_date_inconsistency,
    signal_domain_mismatch,
    signal_exact_duplicate,
    signal_free_mail_sender,
    signal_missing_fields,
    signal_near_duplicate,
    signal_payment_request,
    signal_unrealistic_compensation,
    signal_urgency_pressure,
)
from app.services.rule_extractor import extract_with_rules
from tests.test_offers import GENUINE_OFFER, NEAR_DUPLICATE_OFFER, SCAM_OFFER


@pytest.fixture
def test_company(db_session):
    company = Company(
        name="Acme Technologies Inc.",
        domain="acme.com",
        is_verified=True,
    )
    db_session.add(company)
    db_session.commit()
    db_session.refresh(company)
    return company


@pytest.fixture
def candidate1(db_session):
    user = User(
        email="candidate1@test.com",
        full_name="Candidate One",
        hashed_password="hashed_pass",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def candidate2(db_session):
    user = User(
        email="candidate2@test.com",
        full_name="Candidate Two",
        hashed_password="hashed_pass",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def matching_hr_user(db_session, test_company):
    hr = User(
        email="recruiter@acme.com",
        full_name="Acme Recruiter",
        hashed_password="hashed_pass",
        role=UserRole.HR.value,
        company_id=test_company.id,
        is_active=True,
    )
    db_session.add(hr)
    db_session.commit()
    return hr


@pytest.fixture
def other_hr_user(db_session):
    other_comp = Company(name="Other Corp", domain="other.com", is_verified=True)
    db_session.add(other_comp)
    db_session.commit()

    hr = User(
        email="hr@other.com",
        full_name="Other Recruiter",
        hashed_password="hashed_pass",
        role=UserRole.HR.value,
        company_id=other_comp.id,
        is_active=True,
    )
    db_session.add(hr)
    db_session.commit()
    return hr


# -------------------------------------------------------------
# 1. Unit Tests per Signal (Triggered & Not Triggered)
# -------------------------------------------------------------

def test_signal_exact_duplicate_different_vs_same_candidate(db_session, candidate1, candidate2):
    sha = "test_sha_duplicate_12345"
    offer1 = Offer(
        candidate_id=candidate1.id,
        company_name="Acme",
        job_title="Dev",
        file_sha256=sha,
        file_name="file1.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=100,
    )
    db_session.add(offer1)
    db_session.commit()

    # Case A: Same candidate re-upload -> Not triggered (informational only)
    offer_same = Offer(candidate_id=candidate1.id, file_sha256=sha)
    sig_same = signal_exact_duplicate(offer_same, ExtractedOfferData(), "", db_session)
    assert sig_same.triggered is False
    assert "same candidate" in sig_same.explanation

    # Case B: Different candidate re-upload -> Triggered (critical)
    offer_other = Offer(candidate_id=candidate2.id, file_sha256=sha)
    sig_other = signal_exact_duplicate(offer_other, ExtractedOfferData(), "", db_session)
    assert sig_other.triggered is True
    assert sig_other.severity == "critical"
    assert "Exact binary file match" in sig_other.explanation


def test_signal_near_duplicate_detection(db_session, candidate1, candidate2):
    sim = compute_simhash(GENUINE_OFFER)
    b0, b1, b2, b3 = get_simhash_bands(sim)

    offer_base = Offer(
        candidate_id=candidate1.id,
        company_name="Acme",
        job_title="Dev",
        file_sha256="sha_unique_1",
        simhash=sim,
        simhash_band_0=b0,
        simhash_band_1=b1,
        simhash_band_2=b2,
        simhash_band_3=b3,
        file_name="base.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=100,
    )
    db_session.add(offer_base)
    db_session.commit()

    # Near-duplicate from candidate 2
    sim_dup = compute_simhash(NEAR_DUPLICATE_OFFER)
    offer_dup = Offer(candidate_id=candidate2.id, simhash=sim_dup)
    sig_dup = signal_near_duplicate(offer_dup, ExtractedOfferData(), "", db_session)
    assert sig_dup.triggered is True
    assert sig_dup.severity == "high"
    assert "Textual near-duplicate template detected" in sig_dup.explanation

    # Unrelated offer text from candidate 2
    sim_unrelated = compute_simhash("Totally unrelated document about culinary recipes and baking sourdough bread.")
    offer_unrelated = Offer(candidate_id=candidate2.id, simhash=sim_unrelated)
    sig_unrelated = signal_near_duplicate(offer_unrelated, ExtractedOfferData(), "", db_session)
    assert sig_unrelated.triggered is False


def test_signal_domain_mismatch(db_session, test_company):
    offer = Offer(company_id=test_company.id)

    # 1. Mismatch
    ext_mismatch = ExtractedOfferData(hr_email="hr@fraud-impostor.com")
    sig1 = signal_domain_mismatch(offer, ext_mismatch, "", db_session)
    assert sig1.triggered is True
    assert "does not match registered company domain" in sig1.explanation

    # 2. Match
    ext_match = ExtractedOfferData(hr_email="recruiter@acme.com")
    sig2 = signal_domain_mismatch(offer, ext_match, "", db_session)
    assert sig2.triggered is False


def test_signal_free_mail_sender():
    # Triggered on free mail domain
    ext_free = ExtractedOfferData(hr_email="recruiter.google@gmail.com")
    sig_free = signal_free_mail_sender(None, ext_free, "", None)
    assert sig_free.triggered is True
    assert sig_free.severity == "high"

    # Not triggered on corporate domain
    ext_corp = ExtractedOfferData(hr_email="recruiter@google.com")
    sig_corp = signal_free_mail_sender(None, ext_corp, "", None)
    assert sig_corp.triggered is False


def test_signal_blacklisted_company(db_session, candidate1):
    # Add active blacklist entry
    entry = BlacklistEntry(
        entity_type="domain",
        identifier="scamagency.com",
        reason="Advance fee recruiter fraud ring",
        evidence_summary="Candidate wired $500",
        added_by_id=candidate1.id,
        is_active=True,
    )
    db_session.add(entry)
    db_session.commit()

    # Triggered
    ext_blacklisted = ExtractedOfferData(hr_email="fake@scamagency.com")
    sig_bad = signal_blacklisted_company(None, ext_blacklisted, "", db_session)
    assert sig_bad.triggered is True
    assert sig_bad.severity == "critical"

    # Not triggered
    ext_clean = ExtractedOfferData(hr_email="recruiter@legit-company.com")
    sig_clean = signal_blacklisted_company(None, ext_clean, "", db_session)
    assert sig_clean.triggered is False


@pytest.mark.parametrize("payment_text,should_trigger", [
    ("Please submit a refundable security fee of $500 for equipment.", True),
    ("Registration fee of $150 is mandatory prior to onboarding.", True),
    ("You must deposit a training cost charge to our account.", True),
    ("Laptop fee of $300 will be refunded after 90 days.", True),
    ("We provide full health insurance and 401k match with no deduction.", False),
    ("Your base compensation will be deposited into your bank account monthly.", False),
])
def test_signal_payment_request_parametrized(payment_text, should_trigger):
    sig = signal_payment_request(None, ExtractedOfferData(), payment_text, None)
    assert sig.triggered is should_trigger


@pytest.mark.parametrize("urgency_text,should_trigger", [
    ("You must accept within 24 hours or the offer is void.", True),
    ("Offer expires today. Immediate acceptance required.", True),
    ("Limited slots available for this position.", True),
    ("Confirm immediately to secure your joining date.", True),
    ("Please take your time to review the agreement and reply by next week.", False),
    ("Our team looks forward to welcoming you on your start date.", False),
])
def test_signal_urgency_pressure_parametrized(urgency_text, should_trigger):
    sig = signal_urgency_pressure(None, ExtractedOfferData(), urgency_text, None)
    assert sig.triggered is should_trigger


def test_signal_unrealistic_compensation():
    # 1. Unrealistic: Data entry job offering $300,000 (max band is $50,000; 3x is $150,000)
    ext_huge = ExtractedOfferData(role="Data Entry Specialist", ctc="$300,000 per annum")
    sig_huge = signal_unrealistic_compensation(None, ext_huge, "", None)
    assert sig_huge.triggered is True
    assert "exceeds 3x" in sig_huge.explanation

    # 2. Realistic: Software engineer offering $150,000
    ext_normal = ExtractedOfferData(role="Software Engineer", ctc="$150,000 per annum")
    sig_normal = signal_unrealistic_compensation(None, ext_normal, "", None)
    assert sig_normal.triggered is False


def test_signal_missing_fields():
    # Missing role, CTC, joining_date
    ext_missing = ExtractedOfferData(company_name="Acme", role=None, ctc=None, joining_date=None)
    sig_missing = signal_missing_fields(None, ext_missing, "", None)
    assert sig_missing.triggered is True

    # Complete
    ext_complete = ExtractedOfferData(
        company_name="Acme Corp",
        role="Backend Engineer",
        ctc="$160,000",
        joining_date="2026-07-01",
        hr_email="hr@acme.com",
    )
    sig_complete = signal_missing_fields(None, ext_complete, "", None)
    assert sig_complete.triggered is False


def test_signal_date_inconsistency():
    # 1. Joining date before offer date
    ext_inverted = ExtractedOfferData(offer_date="2026-06-01", joining_date="2026-05-01")
    sig_inverted = signal_date_inconsistency(None, ext_inverted, "", None)
    assert sig_inverted.triggered is True
    assert "precedes offer" in sig_inverted.explanation

    # 2. Offer date in distant future (> 180 days)
    ext_future = ExtractedOfferData(offer_date="2028-01-01", joining_date="2028-02-01")
    sig_future = signal_date_inconsistency(None, ext_future, "", None)
    assert sig_future.triggered is True
    assert "far into the future" in sig_future.explanation

    # 3. Coherent dates
    ext_coherent = ExtractedOfferData(offer_date="2026-05-01", joining_date="2026-06-01")
    sig_coherent = signal_date_inconsistency(None, ext_coherent, "", None)
    assert sig_coherent.triggered is False


def test_signal_ai_scam_language_mock_and_fallback():
    # 1. Missing key fallback -> Not triggered
    settings.GEMINI_API_KEY = ""
    sig_fallback = signal_ai_scam_language(None, ExtractedOfferData(), "some text", None)
    assert sig_fallback.triggered is False
    assert "not triggered" in sig_fallback.explanation

    # 2. Mock high scam score
    settings.GEMINI_API_KEY = "test-key"
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.text = json.dumps({"scam_likelihood": 0.85, "reasons": ["suspicious wording", "fee solicitation"]})
    mock_client.models.generate_content.return_value = mock_resp

    with patch("google.genai.Client", return_value=mock_client):
        sig_ai = signal_ai_scam_language(None, ExtractedOfferData(), "scam text", None)
        assert sig_ai.triggered is True
        assert "score 0.85" in sig_ai.explanation


# -------------------------------------------------------------
# 2. Scorer Engine, Clamping & Critical Floor Tests
# -------------------------------------------------------------

def test_scorer_clamping_and_verdict_thresholds(db_session):
    dummy_offer = Offer(candidate_id=999, file_sha256="dummy_sha", simhash="0"*16)

    # 1. Clamping at 100 with zero penalties -> "Likely Genuine"
    res_clean = evaluate_offer_fraud(
        dummy_offer,
        ExtractedOfferData(
            company_name="Acme Technologies Inc.",
            role="Software Engineer",
            ctc="$150,000",
            joining_date="2026-07-01",
            hr_email="hr@acme.com",
            offer_date="2026-05-01",
        ),
        "Clean offer text with no fees and standard conditions.",
        db_session,
    )
    assert res_clean.trust_score == 100.0
    assert res_clean.verdict == "Likely Genuine"

    # 2. Boundary test: Score exactly at 75 -> "Likely Genuine"
    # Create fake detector triggering 25 weight
    fake_detector = lambda o, e, t, d: Signal("test_25", "test", 25, True, "medium", "penalty 25")
    with patch("app.services.fraud_detection.SIGNAL_REGISTRY", [fake_detector]):
        res_75 = evaluate_offer_fraud(dummy_offer, ExtractedOfferData(), "", db_session)
        assert res_75.trust_score == 75.0
        assert res_75.verdict == "Likely Genuine"

    # 3. Boundary test: Score at 74 -> "Needs Review"
    fake_detector_26 = lambda o, e, t, d: Signal("test_26", "test", 26, True, "medium", "penalty 26")
    with patch("app.services.fraud_detection.SIGNAL_REGISTRY", [fake_detector_26]):
        res_74 = evaluate_offer_fraud(dummy_offer, ExtractedOfferData(), "", db_session)
        assert res_74.trust_score == 74.0
        assert res_74.verdict == "Needs Review"

    # 4. Boundary test: Score at 40 -> "Needs Review"
    fake_detector_60 = lambda o, e, t, d: Signal("test_60", "test", 60, True, "medium", "penalty 60")
    with patch("app.services.fraud_detection.SIGNAL_REGISTRY", [fake_detector_60]):
        res_40 = evaluate_offer_fraud(dummy_offer, ExtractedOfferData(), "", db_session)
        assert res_40.trust_score == 40.0
        assert res_40.verdict == "Needs Review"

    # 5. Boundary test: Score at 39 -> "Likely Fake"
    fake_detector_61 = lambda o, e, t, d: Signal("test_61", "test", 61, True, "medium", "penalty 61")
    with patch("app.services.fraud_detection.SIGNAL_REGISTRY", [fake_detector_61]):
        res_39 = evaluate_offer_fraud(dummy_offer, ExtractedOfferData(), "", db_session)
        assert res_39.trust_score == 39.0
        assert res_39.verdict == "Likely Fake"

    # 6. Clamping at 0
    fake_detector_massive = lambda o, e, t, d: Signal("test_200", "test", 200, True, "medium", "penalty 200")
    with patch("app.services.fraud_detection.SIGNAL_REGISTRY", [fake_detector_massive]):
        res_0 = evaluate_offer_fraud(dummy_offer, ExtractedOfferData(), "", db_session)
        assert res_0.trust_score == 0.0
        assert res_0.verdict == "Likely Fake"


def test_scorer_critical_signal_floor_enforcement(db_session):
    dummy_offer = Offer(candidate_id=999, file_sha256="dummy_sha", simhash="0"*16)

    # Even if penalty is small, a critical signal MUST cap score at <= 35 and force "Likely Fake"
    fake_critical_detector = lambda o, e, t, d: Signal("critical_test", "test", 10, True, "critical", "Critical penalty")
    with patch("app.services.fraud_detection.SIGNAL_REGISTRY", [fake_critical_detector]):
        res_crit = evaluate_offer_fraud(dummy_offer, ExtractedOfferData(), "", db_session)
        assert res_crit.critical_signals_triggered >= 1
        assert res_crit.trust_score <= 35.0
        assert res_crit.verdict == "Likely Fake"


# -------------------------------------------------------------
# 3. End-to-End Fixture Scoring (Genuine vs Scam)
# -------------------------------------------------------------

def test_genuine_vs_scam_fixture_verdicts(db_session, test_company):
    settings.GEMINI_API_KEY = ""

    # 1. Genuine offer
    ext_genuine, _ = extract_with_rules(GENUINE_OFFER)
    offer_genuine = Offer(
        candidate_id=1,
        company_id=test_company.id,
        file_sha256=compute_sha256(GENUINE_OFFER.encode()),
        simhash=compute_simhash(GENUINE_OFFER),
    )
    res_genuine = evaluate_offer_fraud(offer_genuine, ext_genuine, GENUINE_OFFER, db_session)
    assert res_genuine.trust_score >= 75.0
    assert res_genuine.verdict == "Likely Genuine"

    # 2. Scam offer
    ext_scam, _ = extract_with_rules(SCAM_OFFER)
    offer_scam = Offer(
        candidate_id=2,
        file_sha256=compute_sha256(SCAM_OFFER.encode()),
        simhash=compute_simhash(SCAM_OFFER),
    )
    res_scam = evaluate_offer_fraud(offer_scam, ext_scam, SCAM_OFFER, db_session)
    assert res_scam.trust_score < 40.0
    assert res_scam.verdict == "Likely Fake"
    assert res_scam.critical_signals_triggered >= 1


# -------------------------------------------------------------
# 4. API Endpoint: POST /api/offers/{id}/analyze & Permissions
# -------------------------------------------------------------

def test_analyze_endpoint_permissions_and_idempotency(
    client,
    db_session,
    candidate1,
    candidate2,
    test_company,
    matching_hr_user,
    other_hr_user,
):
    # Upload an offer for Candidate 1
    offer = Offer(
        candidate_id=candidate1.id,
        company_id=test_company.id,
        company_name=test_company.name,
        job_title="Engineer",
        file_sha256="sha_perm_test",
        simhash=compute_simhash(SCAM_OFFER),
        file_name="scam_letter.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=200,
        status=OfferStatus.PENDING.value,
    )
    db_session.add(offer)
    db_session.commit()
    db_session.refresh(offer)

    headers = {"X-CSRF-Token": "test-csrf"}
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")

    # 1. Candidate 2 (other candidate) gets 404
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": candidate2.email, "role": "candidate", "uid": candidate2.id}))
    res_cand2 = client.post(f"/api/offers/{offer.id}/analyze", headers=headers)
    assert res_cand2.status_code == 404

    # 2. Other HR (different company) gets 404
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": other_hr_user.email, "role": "hr", "uid": other_hr_user.id}))
    res_other_hr = client.post(f"/api/offers/{offer.id}/analyze", headers=headers)
    assert res_other_hr.status_code == 404

    # 3. Matching HR (same company) gets 200
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": matching_hr_user.email, "role": "hr", "uid": matching_hr_user.id}))
    res_hr = client.post(f"/api/offers/{offer.id}/analyze", headers=headers)
    assert res_hr.status_code == 200
    hr_data = res_hr.json()
    assert hr_data["offer_id"] == offer.id
    assert "trust_score" in hr_data
    assert "verdict" in hr_data

    # 4. Owner Candidate 1 gets 200
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": candidate1.email, "role": "candidate", "uid": candidate1.id}))
    res_owner = client.post(f"/api/offers/{offer.id}/analyze", headers=headers)
    assert res_owner.status_code == 200
    owner_data = res_owner.json()

    # Idempotency: scores match
    assert owner_data["trust_score"] == hr_data["trust_score"]
    assert owner_data["verdict"] == hr_data["verdict"]

    # 5. Privacy: ensure analysis payload never leaks other candidates' emails or filenames
    raw_analysis_str = json.dumps(owner_data["analysis"])
    assert "candidate2@test.com" not in raw_analysis_str
    assert "other_candidate" not in raw_analysis_str


def test_constant_query_count_for_analysis_as_offers_scale(db_session):
    """
    Assert that the database query count for offer fraud evaluation remains
    strictly constant O(1) regardless of the number of existing offers in the database.
    Verifies that banded SimHash indexing prevents table scans and O(N) queries.
    """
    from sqlalchemy import event

    from app.core.hashing import get_simhash_bands

    query_counter = {"count": 0}

    def count_queries(conn, cursor, statement, parameters, context, executemany):
        query_counter["count"] += 1

    # Setup 1 candidate and 1 target offer
    cand = User(
        email="perf_target@example.com",
        full_name="Perf Target",
        hashed_password="hash",
        role="candidate",
    )
    db_session.add(cand)
    db_session.commit()

    target_text = "Acme Technologies Inc. Senior Staff Architect Appointment. Salary: $180,000. Location: Remote."
    target_sim = compute_simhash(target_text)
    b0, b1, b2, b3 = get_simhash_bands(target_sim)
    target_offer = Offer(
        candidate_id=cand.id,
        company_name="Acme Technologies Inc.",
        job_title="Senior Staff Architect",
        file_sha256=compute_sha256(target_text.encode()),
        simhash=target_sim,
        simhash_band_0=b0,
        simhash_band_1=b1,
        simhash_band_2=b2,
        simhash_band_3=b3,
        file_name="target_offer.pdf",
        file_path="/uploads/target.pdf",
        mime_type="application/pdf",
        file_size_bytes=1024,
    )
    db_session.add(target_offer)
    db_session.commit()

    extracted = ExtractedOfferData(
        company_name="Acme Technologies Inc.",
        role="Senior Staff Architect",
        ctc="$180,000",
        hr_email="recruiter@acme.com",
        joining_date="2026-06-01",
        offer_date="2026-05-01",
    )

    # Attach SQLAlchemy query listener to active session engine
    target_engine = db_session.get_bind()
    event.listen(target_engine, "before_cursor_execute", count_queries)
    try:
        # Measure initial queries with 1 offer
        query_counter["count"] = 0
        evaluate_offer_fraud(target_offer, extracted, target_text, db_session)
        baseline_queries = query_counter["count"]
        assert baseline_queries > 0

        # Now add 40 additional offers from different candidates with various SimHashes
        bulk_offers = []
        for i in range(40):
            other_user = User(
                email=f"other_cand_{i}@scale.test",
                full_name=f"Other Cand {i}",
                hashed_password="hash",
                role="candidate",
            )
            db_session.add(other_user)
            db_session.flush()

            text_i = f"Different Company {i} Offer for Developer {i}. Annual compensation: ${100000 + i * 1000}."
            sim_i = compute_simhash(text_i)
            sb0, sb1, sb2, sb3 = get_simhash_bands(sim_i)
            bulk_offers.append(
                Offer(
                    candidate_id=other_user.id,
                    company_name=f"Company {i}",
                    job_title="Developer",
                    file_sha256=compute_sha256(text_i.encode()),
                    simhash=sim_i,
                    simhash_band_0=sb0,
                    simhash_band_1=sb1,
                    simhash_band_2=sb2,
                    simhash_band_3=sb3,
                    file_name=f"offer_{i}.pdf",
                    file_path=f"/uploads/offer_{i}.pdf",
                    mime_type="application/pdf",
                    file_size_bytes=500,
                )
            )
        db_session.add_all(bulk_offers)
        db_session.commit()

        # Re-measure query count with 41 total offers stored
        query_counter["count"] = 0
        evaluate_offer_fraud(target_offer, extracted, target_text, db_session)
        scaled_queries = query_counter["count"]

        # The query count must remain strictly constant O(1)!
        assert scaled_queries == baseline_queries, (
            f"Query count scaled with database size! Baseline: {baseline_queries}, Scaled: {scaled_queries}"
        )
    finally:
        event.remove(target_engine, "before_cursor_execute", count_queries)
