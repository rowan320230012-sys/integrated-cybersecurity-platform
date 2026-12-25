# ADR 0005: Read the compliance part's file, share nothing else
**Status:** accepted by Member 5 on 2026-12-25; the file format is not yet confirmed by Member 4
**Context:** M09-04 needs a path from a clause to a risk. Both GRC parts must also run alone (SRS A-04).
**Decision:** Risk reads `GET /export.json` of the compliance part when a person asks for it, or a saved copy of that file. It checks the format `compliance-export/0.1`, keeps every copy, and uses the newest. A person links a control to a risk by its `control_id`. No shared database, and no import of the other part's code.
**Consequences:** Either part can be off. Data is as old as the last read, so the screen shows both times. The state of a control changes no risk level, because the SRS gives no rule (Q21).
