# Build context is the repository root (see docker-compose.yml).
FROM python:3.14-slim
WORKDIR /app
COPY grc/compliance/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY shared ./shared
COPY fixtures ./fixtures
# Copy named items only, so a local database (var/) or licensed PDFs never enter the image.
COPY grc/compliance/*.py ./grc/compliance/
COPY grc/compliance/data ./grc/compliance/data
COPY grc/compliance/mock ./grc/compliance/mock
COPY grc/compliance/templates ./grc/compliance/templates
RUN useradd --create-home appuser && mkdir -p grc/compliance/var && chown appuser grc/compliance/var
USER appuser
EXPOSE 8004
HEALTHCHECK --interval=5s --timeout=3s --retries=12 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8004/health')"
CMD ["uvicorn", "grc.compliance.web:app", "--host", "0.0.0.0", "--port", "8004"]
