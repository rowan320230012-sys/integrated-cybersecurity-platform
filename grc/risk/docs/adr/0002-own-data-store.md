# ADR 0002: Own data store
**Status:** accepted by Member 5 on 2026-12-24, subject to the SRS
**Context:** M01 is the only writer of the shared database (M01 ADR 0002), and this part must run alone (SRS A-04).
**Decision:** Keep risks, treatments, approvals, BIA and reviews in our own database through SQLAlchemy: PostgreSQL as the main database, SQLite as a simple fallback. In Docker it has its own container, `grc-risk-db`. Without Docker, PostgreSQL runs locally from the `pixeltable-pgserver` package. Assets are read from the shared registry and referred to by `asset_id`.
**Consequences:** Works with M01 off. The database cannot enforce asset links, so the code must check them.
