# ADR 0004: Exercise tags are never ML features
**Status:** proposed
**Context:** `X-Exercise-Run-ID` would tell a model which traffic is the attack (DEP-02).
**Decision:** Blue calls `extract_tags()` for correlation and then `strip_tags()` before feature extraction (`shared/tagging.py`).
**Consequences:** Proven for the helper by `tests/test_exercises.py`. It is only true for the platform once Blue's pipeline calls it; link to that line of Blue's code here: ____
