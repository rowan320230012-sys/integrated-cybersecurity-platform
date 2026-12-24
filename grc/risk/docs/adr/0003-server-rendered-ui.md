# ADR 0003: Server-rendered interface
**Status:** proposed, waiting for Member 5 to choose between this and React
**Context:** The part needs its own screens, must work with the network off, and is defended by one person. The SRS does not name a frontend technology.
**Decision:** Jinja2 pages served by FastAPI, with small local JavaScript for graphs and countdowns.
**Consequences:** One language, one container, no Node build. Less interactive than React.
