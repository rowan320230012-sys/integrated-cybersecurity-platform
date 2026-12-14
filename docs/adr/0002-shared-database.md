# ADR 0002: One shared database, owned by M01
**Status:** proposed
**Context:** Findings, incidents and assets must refer to the same IDs.
**Decision:** M01 is the only writer of the shared database (PostgreSQL in Docker, SQLite for local work). Other teams use the APIs. The asset registry is `fixtures/assets.json`.
**Consequences:** One place to check references and duplicates. The API is a single point of failure; standalone mode (each team runs its own copy) covers separate grading (A-04).
