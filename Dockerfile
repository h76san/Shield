# syntax=docker/dockerfile:1
# Usage:
#   docker build -t webshield .
#   docker run --rm webshield scan https://example.com
#   docker run --rm -v "$PWD:/out" webshield scan https://example.com -o /out/report.html

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE CHANGELOG.md ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
LABEL org.opencontainers.image.title="WebShield" \
      org.opencontainers.image.description="Passive website security scanner" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/OWNER/webshield"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    WEBSHIELD_CONFIG_DIR=/tmp/webshield

COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl \
    && useradd --create-home --uid 10001 webshield \
    && mkdir -p /out && chown webshield /out

USER webshield
WORKDIR /out
ENTRYPOINT ["webshield"]
CMD ["--help"]
