# Build context is the repository root (see docker-compose.yml).
# The React interface is built here. Node is not part of the final image.
FROM node:24-alpine AS frontend
WORKDIR /build/frontend
COPY grc/risk/frontend/package.json grc/risk/frontend/package-lock.json ./
RUN npm ci --no-fund --no-audit
COPY grc/risk/docs/openapi.json ../docs/openapi.json
COPY grc/risk/frontend ./
RUN npm run build

FROM python:3.14-slim
WORKDIR /app
COPY grc/risk/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY shared ./shared
COPY fixtures ./fixtures
# Copy named items only, so a local database or .env never enters the image.
COPY grc/risk/alembic.ini ./grc/risk/
COPY grc/risk/app ./grc/risk/app
COPY grc/risk/config ./grc/risk/config
COPY grc/risk/migrations ./grc/risk/migrations
COPY --from=frontend /build/frontend/dist ./grc/risk/frontend/dist
RUN useradd --create-home appuser
USER appuser
EXPOSE 8005
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8005/health')"
# Bring the database up to date first. If that fails, the service does not start.
CMD ["sh", "-c", "python -m alembic -c grc/risk/alembic.ini upgrade head && exec uvicorn grc.risk.app.main:app --host 0.0.0.0 --port 8005"]
