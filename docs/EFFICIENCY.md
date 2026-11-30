# OFFERtrust — Efficiency Notes

## Measured Optimizations

| Optimization | Before | After | Method |
|---|---|---|---|
| `init_db_and_seed` idempotent re-run | ~9 queries, ~52 ms | ~2 queries, ~41 ms | Early-exit guard: 2 existence checks → return |
| `list_candidate_offers` (3 items) | 5 queries | 3 queries | Pre-fetch active blacklist IDs once; defer blobs |
| SimHash near-duplicate lookup | O(N) full ORM scan | O(1) column-only | `db.query(Offer.simhash)` with banded index |
| Config load | Re-instantiated per call | Cached | `functools.lru_cache` on `get_settings()` |
| Response bodies | Uncompressed | GZip ≥ 1 KB | `GZipMiddleware(minimum_size=1024)` |

## SQLite PRAGMAs

Applied on every connection via `event.listens_for(engine, "connect")`:

```sql
PRAGMA journal_mode = WAL;        -- concurrent reads + writes
PRAGMA synchronous   = NORMAL;    -- durable but not fsync-on-every-write
PRAGMA foreign_keys  = ON;        -- enforce FK constraints
PRAGMA busy_timeout  = 5000;      -- wait 5 s before SQLITE_BUSY error
```

## Composite Indexes

```python
Index("idx_offers_candidate_created", Offer.candidate_id, Offer.created_at)
Index("idx_offers_company_status",    Offer.company_id,   Offer.status)
Index("idx_consent_offer_grantee_revoked", ConsentGrant.offer_id,
      ConsentGrant.grantee_email, ConsentGrant.revoked_at)
Index("idx_reports_target_status", FraudReport.target_type,
      FraudReport.target_id, FraudReport.status)
Index("idx_audit_target_created",  AuditLog.resource_type,
      AuditLog.resource_id, AuditLog.created_at)
```

## Query Count Test

`tests/test_fraud_detection.py::test_constant_query_count_for_analysis_as_offers_scale`
asserts that the SQL query count during `analyze_offer_by_id` stays constant as the number of stored offers grows from 1 to 41. This guards against N+1 regressions in the SimHash lookup path.

## Known Limits

- **SQLite**: single-writer; suitable for sample / free-tier deployments. Migrate to PostgreSQL for production scale.
- **Ephemeral filesystem** on Render free tier: SQLite database and uploaded files reset on each deploy/restart. Seed runs idempotently on startup.
- **Gemini API**: called synchronously via `run_in_threadpool`; a cold Gemini request adds ~1–3 s latency. Rule-based fallback activates when `GEMINI_API_KEY` is unset.
