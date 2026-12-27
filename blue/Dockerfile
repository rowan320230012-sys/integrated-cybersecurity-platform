# Lab container of the Blue part. Build context is the repository root (see docker-compose.yml).
# It runs as root because iptables needs it. The rules change only the network of this container.
FROM python:3.14-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends iptables && rm -rf /var/lib/apt/lists/*
COPY blue/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY shared ./shared
COPY fixtures ./fixtures
COPY blue ./blue
ENV BLUE_LAB_CONTAINER=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "-m", "blue.soc"]
CMD ["--help"]
