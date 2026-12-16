# =============================================================================
# Bitcoin Core node image for the SRI interop harness (wave 12, 2026-10-14)
#
# WHY CORE 31.0 (not 31.1): the SRI stack talks to Bitcoin Core over
# Cap'n-Proto IPC, which lives in the multiprocess `bitcoin-node` binary.
# Official release tarballs 30.2 and 31.0 ship `libexec/bitcoin-node`;
# 31.1 does NOT (checked 2026-10-14: no libexec/ in the 31.1 tarball, and
# its bitcoind rejects `-ipcbind` as an unknown option). sv2-apps v0.8.0
# supports exactly the 30.x and 31.x IPC schemas and its own integration
# tests pin 30.2 / 31.0 for the same reason. sv2-tp v1.1.2 declares support
# for Core v31 and v32, so 31.0 is the intersection.
#
# The entrypoint runs the node in MULTIPROCESS mode via the official
# `bitcoin -m node` launcher (libexec/bitcoin-node) with `-ipcbind=unix`.
#
# PINS (load-bearing — see LANE-NOTE.md):
#   base: debian:bookworm-slim @ sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587
#   bitcoin core: 31.0 x86_64-linux-gnu (official bitcoincore.org release)
#   tarball sha256 (from the release's signed SHA256SUMS):
#     d3e4c58a35b1d0a97a457462c94f55501ad167c660c245cb1ffa565641c65074
#
# Scope: regtest-only lab node for localhost interop evidence.
# =============================================================================
FROM debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587

ARG BITCOIN_VERSION=31.0
ARG BITCOIN_TARBALL_SHA256=d3e4c58a35b1d0a97a457462c94f55501ad167c660c245cb1ffa565641c65074

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    curl -fsSL -o /tmp/bitcoin.tar.gz \
      "https://bitcoincore.org/bin/bitcoin-core-${BITCOIN_VERSION}/bitcoin-${BITCOIN_VERSION}-x86_64-linux-gnu.tar.gz"; \
    echo "${BITCOIN_TARBALL_SHA256}  /tmp/bitcoin.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/bitcoin.tar.gz -C /usr/local --strip-components=1 \
      "bitcoin-${BITCOIN_VERSION}/bin/bitcoin" \
      "bitcoin-${BITCOIN_VERSION}/bin/bitcoin-cli" \
      "bitcoin-${BITCOIN_VERSION}/libexec/bitcoin-node"; \
    rm /tmp/bitcoin.tar.gz; \
    bitcoin --version | head -1

EXPOSE 18443 18444

# -m node multiprocess mode: RPC (18443, incl. generatetoaddress for the
# harness driver) + IPC unix socket (consumed by sv2-tp AND pool_sv2).
ENTRYPOINT ["bitcoin"]
CMD ["-m", "node", "-regtest", "-datadir=/bitcoin", \
     "-rpcbind=0.0.0.0", "-rpcport=18443", \
     "-rpcallowip=172.31.201.0/24", "-rpcallowip=127.0.0.1", \
     "-rpcuser=dcent-sri-interop", "-rpcpassword=regtest-lab-localhost-only", \
     "-ipcbind=unix", \
     "-listen=1", "-dbcache=256", "-rpcthreads=4", \
     "-fallbackfee=0.0002", \
     "-maxtipage=3153600000", \
     "-printtoconsole"]
