# The control-plane API image (ADR 0010). Build from the repository root:
#   docker build -t <registry>/ardoq-sync-api:<version> .
# Deploy it by digest; infra/terraform rejects tags. The base image is pinned by
# digest too, so a rebuild cannot pick up a different one; Dependabot moves it.

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS build
WORKDIR /src
RUN pip install --no-cache-dir "build>=1.2,<2"
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m build --wheel --outdir /dist

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ARDOQ_API_HOST=0.0.0.0 \
    ARDOQ_API_PORT=8080
RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin app
COPY --from=build /dist/ /tmp/dist/
RUN pip install "$(ls /tmp/dist/ardoq_sync-*.whl)[api]" && rm -rf /tmp/dist
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["ardoq-sync-api"]
