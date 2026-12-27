# Red Team engine (CNC 418, Member 2) — standalone image.
# Build:  docker build -t red-engine ./red
# The container runs everything on loopback / the lab subnet; the hard-coded allowlist
# (redteam/safety/allowlist.py) still gates every outbound request.

FROM python:3.11-slim

WORKDIR /app

# deps first for layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# (optional) real-browser XSS proof. Uncomment to enable Playwright in the image:
# RUN pip install --no-cache-dir playwright && playwright install --with-deps chromium

COPY . .

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app

# Default: serve the Workspace page. Override with e.g.
#   docker run --rm red-engine python -m redteam.console.cli run
EXPOSE 8900
CMD ["python", "-m", "redteam.console.cli", "workspace"]
