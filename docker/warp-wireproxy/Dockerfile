FROM alpine:3.21

ARG TARGETARCH
ARG WIREPROXY_VERSION=1.1.3
ARG WGCF_VERSION=2.3.1

RUN apk add --no-cache ca-certificates curl \
    && case "${TARGETARCH}" in \
        amd64) \
            WP_SHA="e88c1d090740373fc606c1bafd81d9a5eadc642cce5667616e20e9d7a444f51c"; \
            WGCF_SHA="4fb7a136aa470ece11d17949c7db07b040ec9c604742dc8680bcf1889f85d0c8"; \
            ;; \
        arm64) \
            WP_SHA="370e00bd2167960d1ecd1c3c1439715bbaa94a0a110a2040468670c9af6021b6"; \
            WGCF_SHA="710ab2d8ac145d81a4cf0c11bdb0e05914f77ae2a45f67b87e718d84b4cb7301"; \
            ;; \
        *) echo "Unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/windtf/wireproxy/releases/download/v${WIREPROXY_VERSION}/wireproxy_linux_${TARGETARCH}.tar.gz" -o /tmp/wireproxy.tar.gz \
    && echo "${WP_SHA}  /tmp/wireproxy.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/wireproxy.tar.gz -C /usr/local/bin wireproxy \
    && chmod 755 /usr/local/bin/wireproxy \
    && rm -f /tmp/wireproxy.tar.gz \
    && curl -fsSL "https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VERSION}/wgcf_${WGCF_VERSION}_linux_${TARGETARCH}" -o /usr/local/bin/wgcf \
    && echo "${WGCF_SHA}  /usr/local/bin/wgcf" | sha256sum -c - \
    && chmod 755 /usr/local/bin/wgcf \
    && addgroup -g 1000 warp \
    && adduser -D -H -u 1000 -G warp warp \
    && mkdir -p /data \
    && chown -R warp:warp /data

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/entrypoint.sh \
    && chmod 755 /usr/local/bin/entrypoint.sh

USER warp
WORKDIR /data
EXPOSE 1080

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS --max-time 4 http://127.0.0.1:9080/readyz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
