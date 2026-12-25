# syntax=docker/dockerfile:1

# The proxy (Go: Coraza with the OWASP Core Rule Set) is cross-compiled on the machine that builds, for the platform
# being built, with the pinned toolchain the script checks against its checksum (ADR 0027, 0069). Go fetches Coraza and
# the rule set as proxy/go.sum pins them, which needs the CA certificates.
FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS proxy
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY scripts/proxy.ts scripts/
COPY proxy proxy
RUN node scripts/proxy.ts linux "${TARGETARCH:-amd64}" /out

FROM --platform=$BUILDPLATFORM ghcr.io/openasy/base-build:0.1.0 AS build
COPY . .
RUN --mount=type=cache,target=/root/.npm openasy-build

# Node runs the TypeScript sources directly; only production dependencies are copied. The proxy is one static binary,
# so the image needs nothing else (ADR 0069).
FROM ghcr.io/openasy/base:0.1.0
COPY --from=proxy /out/waf-proxy ./vendor/waf-proxy
COPY --from=build /out /
# SQLite lives in /data; the proxy's config and the request bodies Coraza buffers to disk are in /tmp (tmpfs in
# compose), so the root filesystem can be read-only (ADR 0022).
ENV WAF_PROXY_PORT=8000 WAF_DATA=/data
VOLUME /data
# 8080: UI and API. 8000: the sites, for the TLS proxy in front.
EXPOSE 8080 8000
