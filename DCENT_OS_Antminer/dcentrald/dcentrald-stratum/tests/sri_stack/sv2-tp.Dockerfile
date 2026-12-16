# =============================================================================
# sv2-tp image for the SRI interop harness (wave 12, 2026-10-14)
#
# sv2-tp (github.com/stratum-mining/sv2-tp) is SRI's Stratum v2 Template
# Provider: a Bitcoin-Core-derived C++ process that connects to a Core node
# over IPC and serves the Template Distribution Protocol over TCP+Noise.
# It is the only real-SRI TCP TDP endpoint that exists today (sv2-apps
# dropped its standalone Rust TP; the pool consumes bitcoind IPC directly),
# so it is what our JdClient's Template-Provider side interoperates with.
#
# No official container image is published for sv2-tp (checked 2026-10-14:
# the stratumv2 Docker Hub org carries pool/jdc/translator/sv2-ui only), so
# this image wraps the OFFICIAL v1.1.2 release binary.
#
# PINS (load-bearing — see LANE-NOTE.md):
#   base: debian:bookworm-slim @ sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587
#   sv2-tp: v1.1.2 x86_64-linux-gnu (official GitHub release asset)
#   tarball sha256 (computed from the release asset at harness-build time;
#   the release page publishes no checksum file — provenance is the GitHub
#   release download URL pinned below):
#     927e9a4dc985fe1ad747feca5f1736198d18c138ba46787cdcb8013bf547b57f
#
# Scope: regtest-only lab TP. Listens on 18447 (sv2-tp regtest default).
# =============================================================================
FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587

ARG SV2TP_VERSION=1.1.2
ARG SV2TP_TARBALL_SHA256=927e9a4dc985fe1ad747feca5f1736198d18c138ba46787cdcb8013bf547b57f

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    curl -fsSL -o /tmp/sv2-tp.tar.gz \
      "https://github.com/stratum-mining/sv2-tp/releases/download/v${SV2TP_VERSION}/sv2-tp-${SV2TP_VERSION}-x86_64-linux-gnu.tar.gz"; \
    echo "${SV2TP_TARBALL_SHA256}  /tmp/sv2-tp.tar.gz" | sha256sum -c -; \
    mkdir -p /usr/local/bin; \
    tar -xzf /tmp/sv2-tp.tar.gz -C /tmp --strip-components=2 \
      "sv2-tp-${SV2TP_VERSION}/bin/sv2-tp"; \
    install -m 755 /tmp/sv2-tp /usr/local/bin/sv2-tp; \
    rm -rf /tmp/sv2-tp.tar.gz /tmp/sv2-tp; \
    sv2-tp --version 2>/dev/null | head -1 || true

EXPOSE 18447

# sv2-tp derives its datadir per-chain (-chain=regtest => <datadir>/regtest)
# but does NOT create the net-specific subdir itself — pre-create it or the
# process dies with "StartLogging failed". -conf=0 disables its config file
# so every knob is explicit on the command line below. The IPC socket of the
# shared bitcoind bind-mount is at /bitcoin/regtest/node.sock; sv2-tp keeps
# its own keys/blocks under /tpdata (separate bind).
ENTRYPOINT ["sh", "-c"]
CMD ["mkdir -p /tpdata/regtest && exec sv2-tp -chain=regtest -conf=0 -datadir=/tpdata \
     -ipcconnect=unix:/bitcoin/regtest/node.sock \
     -sv2bind=0.0.0.0 -sv2port=18447 \
     -templateinterval=5 -sv2feedelta=1000 \
     -debug=sv2 -loglevel=sv2:trace -printtoconsole"]
