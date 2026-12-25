# ADR 0001: Recompute risk from stored evidence
**Status:** accepted by Member 5 on 2026-12-24, subject to the SRS
**Context:** M01 delivers at least once, and sends an incident again when it changes. Late and repeated events are expected (Gate 3).
**Decision:** Store each finding and the current state of each incident, then recompute from all of them. Never add to the previous score. Every result is kept as a new history row. Inherent and residual risk are separate values.
**Consequences:** Repeats and different arrival orders of separate events give the same result. Two versions of one incident still need an `updated_at` to be ordered (Q9).
