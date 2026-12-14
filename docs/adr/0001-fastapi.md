# ADR 0001: FastAPI and Pydantic for the shared API
**Status:** proposed
**Context:** Four contracts must be validated strictly and documented in OpenAPI before the schema freeze (DEP-01).
**Decision:** Python, FastAPI and Pydantic v2. Unknown fields are rejected.
**Consequences:** OpenAPI and HTTP 422 come from the same models. Every team sends JSON that matches them exactly.
