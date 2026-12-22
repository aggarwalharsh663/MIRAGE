FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# No HEALTHCHECK: tool containers are ephemeral one-shot processes that exit after running /tool/tool.py.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --gid 10001 mirage && \
    useradd --uid 10001 --gid 10001 --create-home --home-dir /home/mirage --shell /bin/sh mirage

WORKDIR /app

COPY container_runner.py /app/container_runner.py
COPY mock_server.py /app/mock_server.py

RUN mkdir -p /tool /out && \
    chown -R mirage:mirage /app /home/mirage /out

USER mirage

ENTRYPOINT ["python", "-B", "/app/container_runner.py"]
