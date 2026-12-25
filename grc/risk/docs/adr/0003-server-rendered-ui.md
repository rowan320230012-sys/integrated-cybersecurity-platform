# ADR 0003: Server-rendered interface
**Status:** accepted by Member 5 on 2026-12-24, subject to the SRS. Replaced for the main screens by ADR 0006 on 2026-12-25
**Context:** The part needs its own screens, must work with the network off, and is defended by one person. The SRS does not name a frontend technology.
**Decision:** Jinja2 pages served by FastAPI, with small local JavaScript for graphs and countdowns.
**Consequences:** One language, one container, no Node build. Less interactive than React.
**So far:** no JavaScript was needed. Pages that show live data reload every 5 seconds. Sign-in sessions are kept in memory, so a restart signs everyone out.
