# ADR 0002: Own data store
**Status:** proposed
**Context:** M01 is the only writer of the shared database (M01 ADR 0002), and this part must run alone (SRS A-04).
**Decision:** Keep risks, treatments, approvals, BIA and reviews in our own database through SQLAlchemy: SQLite locally, PostgreSQL in Docker. Assets are read from the shared registry and referred to by `asset_id`.
**Consequences:** Works with M01 off. The database cannot enforce asset links, so the code must check them.
