FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

# No HEALTHCHECK: tool containers are ephemeral one-shot processes that exit after running /tool/tool.py.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONSAFEPATH=1

RUN groupadd --gid 10001 mirage && \
    useradd --uid 10001 --gid 10001 --create-home --home-dir /home/mirage --shell /usr/sbin/nologin mirage

WORKDIR /app

COPY container_runner.py /app/container_runner.py
COPY mock_server.py /app/mock_server.py

# Runner/mock code is root-owned and read-only even if a container is ever
# started without --read-only; only /out and the (mount-shadowed) home are
# writable by the unprivileged user.
RUN mkdir -p /tool /out && \
    chown -R mirage:mirage /home/mirage /out && \
    chown root:root /app /app/container_runner.py /app/mock_server.py /tool && \
    chmod 0555 /app /tool && \
    chmod 0444 /app/container_runner.py /app/mock_server.py

USER 10001:10001

ENTRYPOINT ["python", "-B", "/app/container_runner.py"]
