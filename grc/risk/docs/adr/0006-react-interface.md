# ADR 0006: React interface
**Status:** accepted by Member 5 on 2026-12-25. Replaces ADR 0003 for the main screens; the older pages stay under `/ui`.
**Context:** Member 5 asked for a complete React interface over the existing API. It must still work with the network off and run from one container.
**Decision:** React and TypeScript in `frontend/`, built by Vite and served by FastAPI under `/app/`. Types are generated from `docs/openapi.json`. The browser signs in once with an API key and then holds only a random cookie that scripts cannot read. A change made with the cookie also needs the header `X-GRC-UI`, which another website cannot add. Node is used only to build: it runs in Docker and is not in the final image.
**Consequences:** Screens react at once and share one design. A build step and more packages to keep up to date. No screen calculates a level: every result comes from the API.
