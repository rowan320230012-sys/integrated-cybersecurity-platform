# ADR 0006: Usage metering is kept in memory
**Status:** proposed
**Context:** E05-01 asks for cost and usage per run, budgets, and unit economics on the admin page.
**Decision:** A middleware records path, role, status and time of each call (`shared/services/meter.py`). Paths are grouped into the API-01 to API-04 and admin modules. `GET /api/v1/admin/usage` returns calls, errors, p95 and a synthetic cost (`PRICE_PER_1000_CALLS`, default 0.50). `CALL_BUDGET_PER_HOUR` optionally limits each role; the admin is exempt; over the limit gives 429 `BUDGET_EXCEEDED`.
**Consequences:** Simple and fast, but the numbers reset when the server restarts, and M01 has no AI tokens to count. The price is invented. If the team wants history, store the rows in the database.
