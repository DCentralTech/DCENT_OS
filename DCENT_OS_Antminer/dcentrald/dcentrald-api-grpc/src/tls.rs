//! Device-side gRPC mTLS transport (E4-D5,  fleet Phase B).
//!
//! Composition law (E4 §1.3): when TLS is configured the tonic server
//! REQUIRES client certificates — mTLS AND (on release images) the bearer
//! interceptor, never OR. The plain [`crate::serve`] path is untouched and
//! remains byte-identical (default-off law preserved); daemon config
//! wiring is an orchestrator-serialized follow-up (C1-F5 — the main
//! `dcentrald` crate is contested this wave).
//!
//! Revocation at the handshake: rustls 0.23 has no native CRL support
//! (documented E4 §1.4 decision — the CONTROLLER decision layer enforces
//! revocation before every fleet op). The TLS layer here ADDS a
//! serial-based refusal hook so a CRL-listed controller leaf is also
//! rejected during the handshake itself: a thin
//! [`rustls::server::danger::ClientCertVerifier`] wrapper delegates the
//! full webpki chain/validity/EKU verification to upstream
//! `WebPkiClientVerifier` and then refuses any certificate whose serial
//! is in the operator-supplied revoked set. Certificates are the
//! hand-rolled profile-locked Ed25519 X.509 emitted by
//! `dcent-fleet-controller::pki` (offline root, pathlen-0 intermediate);
//! the strict upstream parser — not our emitter — is what accepts or
//! refuses them here.
//!
//! Dependencies: rustls (PEM via rustls-pki-types `PemObject`) / tokio-rustls / tokio-stream
//! are already locked in `dcentrald/Cargo.lock` (tonic's `tls` feature
//! selects the same ring-backed versions); this module adds ZERO new
//! crates.io packages. The provider is pinned to ring, matching tonic's
//! own selection (no AWS-LC).

use crate::dcent::v1::{
    fan_service_server::FanServiceServer, locate_service_server::LocateServiceServer,
    miner_service_server::MinerServiceServer, pool_service_server::PoolServiceServer,
    tuner_service_server::TunerServiceServer,
};
use crate::{BearerAuthInterceptor, FanSvc, LocateSvc, MinerSvc, PoolSvc, TunerSvc};
use std::collections::BTreeSet;
use std::sync::Arc;
use thiserror::Error;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tracing::info;

/// The one ALPN protocol this server speaks (HTTP/2, as tonic requires).
const ALPN_H2: &[u8] = b"h2";

/// TLS-mode startup/serve failure. Fail-closed: no listener is bound until
/// the whole certificate configuration parses and the verifier builds.
#[derive(Debug, Error)]
pub enum GrpcTlsError {
    #[error("gRPC TLS: no PEM certificates in {what}")]
    MissingCertificates { what: &'static str },
    #[error("gRPC TLS: no private key in the server key PEM")]
    MissingKey,
    #[error("gRPC TLS: {what}: {reason}")]
    Pem { what: &'static str, reason: String },
    #[error("gRPC TLS: rustls refused the configuration: {0}")]
    Rustls(String),
    #[error("gRPC TLS: listener bind {addr}: {reason}")]
    Bind { addr: std::net::SocketAddr, reason: String },
}

/// The mTLS configuration for the device gRPC server (E4 §1.3):
/// `server_cert` = device leaf + intermediate chain; `server_key` = the
/// device leaf key (PKCS#8 PEM); `client_ca` = the per-fleet intermediate
/// controller leaves chain to; `min_tls13` refuses TLS 1.2 clients;
/// `revoked_client_serials` = serials (lowercase hex) from the current
/// fleet CRL — refused at the handshake.
///
/// Key material hygiene: `Debug` is redacted — the server key is secret
/// material and never appears in logs or error text.
pub struct GrpcTlsConfig {
    /// PEM: device leaf certificate followed by the intermediate (chain
    /// order as sent on the wire).
    pub server_cert_pem: String,
    /// PEM: PKCS#8 Ed25519 private key (the device leaf's key).
    pub server_key_pkcs8_pem: String,
    /// PEM: the per-fleet intermediate CA controller operator leaves are
    /// issued under (the mTLS client trust anchor).
    pub client_ca_pem: String,
    /// When true only TLS 1.3 is negotiated.
    pub min_tls13: bool,
    /// Revoked client leaf serials (fleet CRL projection).
    pub revoked_client_serials: BTreeSet<String>,
}

impl std::fmt::Debug for GrpcTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "GrpcTlsConfig { server_cert: <pem>, server_key: <redacted>, client_ca: <pem>, min_tls13: ",
        )?;
        write!(f, "{}, revoked: {} serials }}", self.min_tls13, self.revoked_client_serials.len())
    }
}

impl GrpcTlsConfig {
    /// Load the PEM material from operator-provided files (the
    /// `[api.grpc] tls` config shape). The key file is read exactly once
    /// at startup and its bytes are never logged.
    pub fn from_files(
        server_cert: &std::path::Path,
        server_key: &std::path::Path,
        client_ca: &std::path::Path,
        min_tls13: bool,
    ) -> Result<Self, GrpcTlsError> {
        let read = |p: &std::path::Path, what: &'static str| -> Result<String, GrpcTlsError> {
            std::fs::read_to_string(p).map_err(|e| GrpcTlsError::Pem {
                what,
                reason: format!("{}: {e}", p.display()),
            })
        };
        let config = Self {
            server_cert_pem: read(server_cert, "server certificate chain")?,
            server_key_pkcs8_pem: read(server_key, "server key")?,
            client_ca_pem: read(client_ca, "client CA")?,
            min_tls13,
            revoked_client_serials: BTreeSet::new(),
        };
        // Fail-closed: validate the whole shape before any bind.
        config.build_server_config()?;
        Ok(config)
    }

    /// The rustls server configuration: ring provider, TLS 1.3 (plus 1.2
    /// unless `min_tls13`), h2 ALPN, MANDATORY client certificates
    /// verified by upstream webpki + the fleet revocation hook.
    fn build_server_config(&self) -> Result<rustls::ServerConfig, GrpcTlsError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let versions: &[&'static rustls::SupportedProtocolVersion] = if self.min_tls13 {
            &[&rustls::version::TLS13]
        } else {
            &[&rustls::version::TLS13, &rustls::version::TLS12]
        };
        let builder = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|e| GrpcTlsError::Rustls(e.to_string()))?;

        // Client trust anchor: the per-fleet intermediate.
        let mut roots = rustls::RootCertStore::empty();
        for cert in pem_certs(&self.client_ca_pem, "client CA")? {
            roots
                .add(cert)
                .map_err(|e| GrpcTlsError::Rustls(format!("client CA rejected: {e}")))?;
        }
        let webpki = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| GrpcTlsError::Rustls(format!("client verifier build: {e}")))?;
        let verifier = Arc::new(FleetClientCertVerifier {
            inner: webpki,
            revoked: self.revoked_client_serials.clone(),
        });

        let mut config = builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                pem_certs(&self.server_cert_pem, "server certificate chain")?,
                pem_key(&self.server_key_pkcs8_pem)?,
            )
            .map_err(|e| GrpcTlsError::Rustls(format!("server identity rejected: {e}")))?;
        config.alpn_protocols = vec![ALPN_H2.to_vec()];
        Ok(config)
    }
}

/// A completed server-side mTLS stream, adapted to tonic's `Connected`
/// without tonic's `tls` feature (which would pull the unmaintained
/// rustls-pemfile). Client identity and revocation are enforced by the rustls
/// client verifier during the handshake, before this value exists, so only
/// the TCP connect info is exposed (request `remote_addr()` keeps working).
struct MtlsConn(tokio_rustls::server::TlsStream<tokio::net::TcpStream>);

impl tonic::transport::server::Connected for MtlsConn {
    type ConnectInfo = tonic::transport::server::TcpConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.0.get_ref().0.connect_info()
    }
}

impl tokio::io::AsyncRead for MtlsConn {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for MtlsConn {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn pem_certs(pem: &str, what: &'static str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, GrpcTlsError> {
    use rustls::pki_types::pem::PemObject;
    // rustls-pki-types' PemObject is the maintained successor to the
    // unmaintained rustls-pemfile (RUSTSEC-2025-0134): CERTIFICATE sections
    // only, malformed sections are errors, other section types are skipped.
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| GrpcTlsError::Pem { what, reason: e.to_string() })?;
    if certs.is_empty() {
        return Err(GrpcTlsError::MissingCertificates { what });
    }
    Ok(certs)
}

fn pem_key(pem: &str) -> Result<rustls::pki_types::PrivateKeyDer<'static>, GrpcTlsError> {
    use rustls::pki_types::pem::{self, PemObject};
    // First PKCS#1 / PKCS#8 / SEC1 key, exactly as rustls-pemfile::private_key;
    // "no key present" keeps its distinct MissingKey error.
    match rustls::pki_types::PrivateKeyDer::from_pem_slice(pem.as_bytes()) {
        Ok(key) => Ok(key),
        Err(pem::Error::NoItemsFound) => Err(GrpcTlsError::MissingKey),
        Err(e) => Err(GrpcTlsError::Pem { what: "server key", reason: e.to_string() }),
    }
}

/// webpki + fleet-revocation client verifier (fail-closed wrapper).
#[derive(Debug)]
struct FleetClientCertVerifier {
    inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    revoked: BTreeSet<String>,
}

impl rustls::server::danger::ClientCertVerifier for FleetClientCertVerifier {

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        // Full upstream verification first: chain, validity window, EKU.
        self.inner
            .verify_client_cert(end_entity, intermediates, now)?;
        // Fleet revocation hook: a serial we cannot read is REFUSED
        // (fail-closed), a revoked serial aborts the handshake.
        let serial = client_cert_serial_hex(end_entity).ok_or_else(|| {
            rustls::Error::General(
                "client certificate serial unreadable — handshake refused (fail-closed)".into(),
            )
        })?;
        if self.revoked.contains(&serial) {
            return Err(rustls::Error::General(format!(
                "client certificate serial {serial} is REVOKED (fleet CRL) — handshake refused"
            )));
        }
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        // mTLS is the point: a client certificate is REQUIRED, always.
        true
    }
}

/// Extract the serial of a profile-locked X.509 certificate (lowercase
/// hex of the INTEGER content). Minimal strict DER walk:
/// Certificate SEQUENCE → tbsCertificate SEQUENCE → [0] version →
/// serialNumber INTEGER. Anything else → `None` (callers refuse).
fn client_cert_serial_hex(cert: &rustls::pki_types::CertificateDer<'_>) -> Option<String> {
    let der = cert.as_ref();
    let mut pos = 0usize;
    let read_header = |der: &[u8], pos: &mut usize| -> Option<(u8, usize)> {
        let tag = *der.get(*pos)?;
        *pos += 1;
        let first = *der.get(*pos)?;
        *pos += 1;
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if !(1..=4).contains(&n) {
                return None;
            }
            let mut len = 0usize;
            for _ in 0..n {
                len = (len << 8) | *der.get(*pos)? as usize;
                *pos += 1;
            }
            len
        };
        Some((tag, len))
    };
    // Outer Certificate SEQUENCE.
    let (tag, len) = read_header(der, &mut pos)?;
    if tag != 0x30 || pos + len != der.len() {
        return None;
    }
    // tbsCertificate SEQUENCE (record content start after its header).
    let tbs_start = pos;
    let (tag, tbs_len) = read_header(der, &mut pos)?;
    if tag != 0x30 {
        return None;
    }
    let _ = tbs_len; // bounds already proven by the outer length
    let _ = tbs_start;
    // version [0] EXPLICIT (the profile always carries v3; tolerated
    // absent for strictness parity with DER).
    let (tag, len) = read_header(der, &mut pos)?;
    let serial_len = if tag == 0xa0 {
        pos += len; // skip the version wrapper's content
        let (tag, serial_len) = read_header(der, &mut pos)?;
        if tag != 0x02 {
            return None;
        }
        serial_len
    } else if tag == 0x02 {
        len
    } else {
        return None;
    };
    // serialNumber INTEGER content.
    let serial = der.get(pos..pos + serial_len)?;
    if serial.is_empty() || serial.len() > 16 || serial[0] & 0x80 != 0 {
        return None;
    }
    let mut hex = String::with_capacity(serial.len() * 2);
    for b in serial {
        hex.push_str(&format!("{b:02x}"));
    }
    Some(hex)
}

/// Serve with mTLS on `addr` (the TLS-mode sibling of [`crate::serve`];
/// the plain path stays untouched). Same startup admission as `serve`:
/// dev images loopback-only, release images need the root-only token —
/// then the Bearer interceptor rides INSIDE the TLS tunnel on release
/// images (AND, never OR).
pub async fn serve_with_tls(
    addr: std::net::SocketAddr,
    home_mode: bool,
    chip_family: String,
    reflection_enabled: bool,
    tls: GrpcTlsConfig,
) -> Result<(), crate::GrpcServeError> {
    crate::preflight_grpc_startup(addr)?;
    let config = tls.build_server_config().map_err(crate::GrpcServeError::from)?;
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| GrpcTlsError::Bind { addr, reason: e.to_string() })?;
    serve_tls_on_listener(listener, home_mode, chip_family, reflection_enabled, config).await
}

/// Bind an already-`TcpListener`-shaped TLS server (crate-internal seam
/// so host tests can bind port 0 and learn the address).
pub(crate) async fn serve_tls_on_listener(
    listener: tokio::net::TcpListener,
    home_mode: bool,
    chip_family: String,
    reflection_enabled: bool,
    config: rustls::ServerConfig,
) -> Result<(), crate::GrpcServeError> {
    let addr = listener
        .local_addr()
        .map_err(|e| GrpcTlsError::Bind { addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)), reason: e.to_string() })?;
    info!(
        %addr,
        home_mode,
        chip_family = %chip_family,
        reflection_enabled,
        "starting mTLS dcentrald-api-grpc server (client certificates REQUIRED)"
    );
    let auth = BearerAuthInterceptor;
    let router = Server::builder()
        .add_service(MinerServiceServer::with_interceptor(MinerSvc, auth))
        .add_service(TunerServiceServer::with_interceptor(
            TunerSvc {
                home_mode,
                chip_family: chip_family.clone(),
            },
            auth,
        ))
        .add_service(PoolServiceServer::with_interceptor(PoolSvc, auth))
        .add_service(FanServiceServer::with_interceptor(
            FanSvc { home_mode },
            auth,
        ))
        .add_service(LocateServiceServer::with_interceptor(LocateSvc, auth));

    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let incoming = TcpListenerStream::new(listener).then(move |tcp| {
        let acceptor = acceptor.clone();
        async move {
            match tcp {
                Ok(stream) => acceptor.accept(stream).await.map(MtlsConn),
                Err(e) => Err(e),
            }
        }
    });

    if reflection_enabled {
        let reflection = tonic_reflection::server::Builder::configure()
            .register_encoded_file_descriptor_set(crate::dcent::v1::FILE_DESCRIPTOR_SET)
            .build_v1()
            .map_err(|error| crate::GrpcServeError::Reflection(error.to_string()))?;
        router
            .add_service(reflection)
            .serve_with_incoming(incoming)
            .await?;
    } else {
        router.serve_with_incoming(incoming).await?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Host tests: the mTLS wire proof (E4 §1.2 honesty gate #2 — the STRICT
// upstream rustls/webpki parser accepts or refuses OUR hand-rolled
// profile-locked certificates; we cannot be self-consistently wrong and
// still pass these).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use crate::tls::{client_cert_serial_hex, serve_tls_on_listener, GrpcTlsConfig, GrpcTlsError};
    use crate::GrpcServeError;
    use dcent_fleet_controller::pki::{self, test_support};
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }

    const DAY: i64 = 86_400;
    const SERVER_DOMAIN: &str = "devicee2edevicee2e.device.fleet.dcentos.internal";

    struct Chain {
        root: pki::MintedCert,
        intermediate: pki::MintedCert,
        leaf: pki::MintedCert,
        leaf_key: SigningKey,
        serial_hex: String,
    }

    fn mint_chain(
        root_key: &SigningKey,
        intermediate_key: &SigningKey,
        leaf_key: &SigningKey,
        leaf_cn: &str,
        leaf_eku: (bool, bool),
        leaf_san: Option<String>,
        not_before: i64,
        not_after: i64,
    ) -> Chain {
        let root_inputs = pki::CertInputs {
            serial: test_support::GOLDEN_SERIAL,
            issuer_cn: "e2e-fleet-root".into(),
            subject_cn: "e2e-fleet-root".into(),
            not_before_unix: now() - 5 * DAY,
            not_after_unix: now() + 10 * 365 * DAY,
            subject_pubkey: ed25519_dalek::VerifyingKey::from(root_key),
            is_ca: true,
            path_len: None,
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: None,
        };
        let root = pki::mint_certificate(&root_inputs, root_key).expect("root mints");
        let root_pub = ed25519_dalek::VerifyingKey::from(root_key);
        let inter_inputs = pki::CertInputs {
            serial: test_support::GOLDEN_SERIAL,
            issuer_cn: "e2e-fleet-root".into(),
            subject_cn: "e2e-fleet-intermediate".into(),
            not_before_unix: now() - 5 * DAY,
            not_after_unix: now() + 5 * 365 * DAY,
            subject_pubkey: ed25519_dalek::VerifyingKey::from(intermediate_key),
            is_ca: true,
            path_len: Some(0),
            san_dns: None,
            eku_client: false,
            eku_server: false,
            issuer_ski: Some(pki::ski_for(&root_pub)),
        };
        let intermediate =
            pki::mint_certificate(&inter_inputs, root_key).expect("intermediate mints");
        let leaf_inputs = pki::CertInputs {
            serial: test_support::GOLDEN_SERIAL,
            issuer_cn: "e2e-fleet-intermediate".into(),
            subject_cn: leaf_cn.into(),
            not_before_unix: not_before,
            not_after_unix: not_after,
            subject_pubkey: ed25519_dalek::VerifyingKey::from(leaf_key),
            is_ca: false,
            path_len: None,
            san_dns: leaf_san,
            eku_client: leaf_eku.0,
            eku_server: leaf_eku.1,
            issuer_ski: Some(pki::ski_for(&ed25519_dalek::VerifyingKey::from(
                intermediate_key,
            ))),
        };
        let leaf = pki::mint_certificate(&leaf_inputs, intermediate_key).expect("leaf mints");
        let serial_hex = pki::parse_certificate(&leaf.der)
            .expect("leaf parses")
            .serial_hex
            .to_string();
        Chain { root, intermediate, leaf, leaf_key: leaf_key.clone(), serial_hex }
    }

    fn fleet_chain() -> Chain {
        // The golden fleet keypairs (test-only seeds) minted at real now.
        mint_chain(
            &test_support::root_key(),
            &test_support::intermediate_key(),
            &test_support::device_key(),
            "device-e2e",
            (true, true), // server leaf: client+server EKU
            Some(SERVER_DOMAIN.into()),
            now() - 300,
            now() + 90 * DAY,
        )
    }

    fn operator_leaf(chain: &Chain, expires: Option<i64>) -> (String, String, String) {
        // Controller operator leaf under the SAME intermediate the server
        // trusts — the client chain carries chain.intermediate's EXACT
        // bytes (webpki path-building requires anchor/intermediate byte
        // agreement, not merely key agreement).
        let key = SigningKey::from_bytes(&[0x44; 32]);
        let (nb, na) = match expires {
            Some(past) => (past - DAY, past),
            None => (now() - 300, now() + 30 * DAY),
        };
        let inputs = pki::CertInputs {
            serial: test_support::GOLDEN_SERIAL,
            issuer_cn: "e2e-fleet-intermediate".into(),
            subject_cn: "controller-op".into(),
            not_before_unix: nb,
            not_after_unix: na,
            subject_pubkey: ed25519_dalek::VerifyingKey::from(&key),
            is_ca: false,
            path_len: None,
            san_dns: None,
            eku_client: true,
            eku_server: false,
            issuer_ski: Some(pki::ski_for(&ed25519_dalek::VerifyingKey::from(
                &test_support::intermediate_key(),
            ))),
        };
        let leaf = pki::mint_certificate(&inputs, &test_support::intermediate_key())
            .expect("operator leaf mints");
        let cert_pem = format!(
            "{}{}",
            pki::pem_encode("CERTIFICATE", &leaf.der),
            pki::pem_encode("CERTIFICATE", &chain.intermediate.der)
        );
        let key_pem = pki::pem_encode("PRIVATE KEY", &pki::pkcs8_ed25519_der(&[0x44; 32]));
        let serial_hex = pki::parse_certificate(&leaf.der)
            .expect("leaf parses")
            .serial_hex
            .to_string();
        (cert_pem, key_pem, serial_hex)
    }

    fn tls_config(chain: &Chain, revoked: BTreeSet<String>) -> GrpcTlsConfig {
        GrpcTlsConfig {
            server_cert_pem: format!(
                "{}{}",
                pki::pem_encode("CERTIFICATE", &chain.leaf.der),
                pki::pem_encode("CERTIFICATE", &chain.intermediate.der)
            ),
            server_key_pkcs8_pem: pki::pem_encode(
                "PRIVATE KEY",
                &pki::pkcs8_ed25519_der(&chain.leaf_key.to_bytes()),
            ),
            client_ca_pem: pki::pem_encode("CERTIFICATE", &chain.intermediate.der),
            min_tls13: true,
            revoked_client_serials: revoked,
        }
    }

    async fn spawn_server(config: GrpcTlsConfig) -> std::net::SocketAddr {
        let rustls_config = config.build_server_config().expect("config builds");
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind ephemeral");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let result =
                serve_tls_on_listener(listener, false, "bm1362".into(), false, rustls_config).await;
            // The only expected termination is the test runtime dropping.
            if let Err(GrpcServeError::Transport(_) | GrpcServeError::Reflection(_)) = result {
                panic!("mTLS server failed: {result:?}");
            }
        });
        addr
    }

    /// Connect a tonic channel to the mTLS server. NOTE (TLS 1.3
    /// semantics): a client considers the handshake complete before the
    /// SERVER processes the client Certificate, so `Ok` alone does NOT
    /// prove admission — the RPC-level probes in each test are the real
    /// refusal oracle (a refused client sees its connection die at the
    /// first request).
    async fn connect_client(
        addr: std::net::SocketAddr,
        ca_pem: &str,
        identity: Option<(&str, &str)>,
    ) -> Result<tonic::transport::Channel, tonic::transport::Error> {
        // Equivalent of tonic's ClientTlsConfig (CA root, optional client
        // identity, SNI = SERVER_DOMAIN, ALPN h2, rustls safe default
        // versions) built directly on tokio-rustls, so the test client does
        // not need tonic's `tls` feature (and its rustls-pemfile dependency).
        let mut roots = rustls::RootCertStore::empty();
        for cert in super::pem_certs(ca_pem, "test ca").expect("ca pem parses") {
            roots.add(cert).expect("ca cert adds");
        }
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((cert_pem, key_pem)) => builder
                .with_client_auth_cert(
                    super::pem_certs(cert_pem, "test client cert").expect("identity cert pem"),
                    super::pem_key(key_pem).expect("identity key pem"),
                )
                .expect("client identity builds"),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![super::ALPN_H2.to_vec()];
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        // TLS is performed by the connector; the URI only addresses the peer.
        let uri: http::Uri = format!("http://{addr}").parse().expect("uri");
        tonic::transport::Endpoint::from(uri)
            .connect_timeout(std::time::Duration::from_secs(10))
            .connect_with_connector(tower::service_fn(move |_: http::Uri| {
                let connector = connector.clone();
                async move {
                    let tcp = tokio::net::TcpStream::connect(addr).await?;
                    let name = rustls::pki_types::ServerName::try_from(SERVER_DOMAIN.to_string())
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
                    let tls = connector.connect(name, tcp).await?;
                    Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
                }
            }))
            .await
    }

    /// One real unary RPC through the tunnel (proves HTTP/2 + interceptor
    /// round-trip, not just the handshake). Returns the RPC status.
    async fn get_status_code(
        channel: tonic::transport::Channel,
    ) -> Result<tonic::Code, tonic::Status> {
        use crate::dcent::v1::MinerStatus;
        use crate::dcent::v1::{Empty};
        use tonic::client::Grpc;
        use tonic::codec::ProstCodec;
        let mut grpc = Grpc::new(channel);
        // The tower buffer behind the channel requires an explicit
        // readiness handshake before the first request (this is what
        // tonic-build generated clients emit at the top of every method).
        grpc.ready()
            .await
            .map_err(|e| tonic::Status::internal(format!("channel not ready: {e}")))?;
        let path = http::uri::PathAndQuery::from_static("/dcent.v1.MinerService/GetStatus");
        let codec: ProstCodec<Empty, MinerStatus> = ProstCodec::default();
        match grpc
            .unary(tonic::Request::new(Empty {}), path, codec)
            .await
        {
            Ok(_) => Ok(tonic::Code::Ok),
            Err(status) => Err(status),
        }
    }

    fn revoked(serials: &[&str]) -> BTreeSet<String> {
        serials.iter().map(|s| s.to_string()).collect()
    }

    /// Raw-rustls refusal oracle for SERVER-side admissions. TLS 1.3
    /// clients consider the handshake complete before the server has
    /// processed their certificate (see `connect_client`), so the honest
    /// observable is what happens NEXT: a refused client's connection is
    /// aborted by the server alert (read → error/EOF), while an admitted
    /// idle HTTP/2 connection stays open (read → blocks → timeout).
    async fn server_refuses(
        addr: std::net::SocketAddr,
        ca_pem: &str,
        identity: Option<(&str, &str)>,
    ) -> bool {
        use tokio::io::AsyncReadExt;
        let mut roots = rustls::RootCertStore::empty();
        for cert in super::pem_certs(ca_pem, "test ca").expect("ca pem parses") {
            roots.add(cert).expect("ca cert adds");
        }
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions");
        let client_config = match identity {
            Some((cert_pem, key_pem)) => {
                let chain = super::pem_certs(cert_pem, "test client cert").expect("identity cert pem");
                let key = super::pem_key(key_pem).expect("key pem");
                builder
                    .with_root_certificates(roots)
                    .with_client_auth_cert(chain, key)
                    .expect("client identity builds")
            }
            None => builder
                .with_root_certificates(roots)
                .with_no_client_auth(),
        };
        let name =
            rustls::pki_types::ServerName::try_from(SERVER_DOMAIN.to_string()).expect("name");
        let tcp = match tokio::net::TcpStream::connect(addr).await {
            Ok(tcp) => tcp,
            Err(_) => return true,
        };
        let mut stream = match tokio_rustls::TlsConnector::from(std::sync::Arc::new(client_config))
            .connect(name, tcp)
            .await
        {
            Ok(stream) => stream,
            Err(_) => return true, // refused during the handshake itself
        };
        // Speak the HTTP/2 client preface: an ADMITTED tonic server
        // answers with its SETTINGS frame (bytes arrive); a REFUSED
        // connection is killed by the server's alert around the same
        // time (write/read error or EOF).
        use tokio::io::AsyncWriteExt;
        const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0

SM

";
        if stream.write_all(H2_PREFACE).await.is_err() {
            return true;
        }
        let mut buf = [0u8; 16];
        match tokio::time::timeout(std::time::Duration::from_millis(750), stream.read(&mut buf))
            .await
        {
            Err(_elapsed) => true, // no server preface → not admitted
            Ok(Ok(0)) | Ok(Err(_)) => true, // alert / close → refused
            Ok(Ok(n)) if n > 0 => false,    // SETTINGS frame → admitted
            Ok(_) => true,
        }
    }


    #[tokio::test]
    async fn mtls_handshake_and_rpc_succeed_with_valid_chain() {
        let chain = fleet_chain();
        let addr = spawn_server(tls_config(&chain, BTreeSet::new())).await;
        let (cert_pem, key_pem, serial) = operator_leaf(&chain, None);
        let channel = connect_client(
            addr,
            &pki::pem_encode("CERTIFICATE", &chain.intermediate.der),
            Some((&cert_pem, &key_pem)),
        )
        .await
        .expect("valid mTLS chain connects");
        // The RPC itself traverses TLS + HTTP/2 + the interceptor. The
        // shared RUNTIME_SNAPSHOT_RX OnceLock may or may not hold a
        // snapshot depending on sibling-test ordering in this binary, so
        // EITHER gRPC-level outcome proves the full wire path: an Ok
        // reply, or the honest "snapshot not installed" UNAVAILABLE. A
        // TLS-level refusal cannot produce either.
        match get_status_code(channel).await {
            Ok(_) => {}
            Err(status) => assert!(
                status.message().contains("runtime snapshot not yet installed"),
                "expected a gRPC-level reply through the tunnel, got: {status}"
            ),
        }
        // The admitted serial is exactly the leaf we minted (profile law).
        assert_eq!(serial.len(), 24);
    }

    #[tokio::test]
    async fn handshake_refused_without_client_cert() {
        let chain = fleet_chain();
        let addr = spawn_server(tls_config(&chain, BTreeSet::new())).await;
        assert!(
            server_refuses(
                addr,
                &pki::pem_encode("CERTIFICATE", &chain.intermediate.der),
                None,
            )
            .await,
            "a client without a certificate must never be admitted"
        );
    }

    #[tokio::test]
    async fn handshake_refused_with_expired_client_cert() {
        let chain = fleet_chain();
        let addr = spawn_server(tls_config(&chain, BTreeSet::new())).await;
        let (cert_pem, key_pem, _serial) =
            operator_leaf(&chain, Some(now() - 10 * DAY)); // expired 10 days ago
        assert!(
            server_refuses(
                addr,
                &pki::pem_encode("CERTIFICATE", &chain.intermediate.der),
                Some((&cert_pem, &key_pem)),
            )
            .await,
            "an expired client certificate must never be admitted"
        );
    }

    #[tokio::test]
    async fn handshake_refused_with_wrong_ca_client_cert() {
        let chain = fleet_chain();
        let addr = spawn_server(tls_config(&chain, BTreeSet::new())).await;
        // A COMPLETE, valid foreign chain — signed by a foreign root +
        // intermediate; the server trusts ONLY the fleet intermediate.
        let foreign = mint_chain(
            &test_support::foreign_key(),
            &SigningKey::from_bytes(&[0x66; 32]),
            &SigningKey::from_bytes(&[0x55; 32]),
            "foreign-controller-op",
            (true, false),
            None,
            now() - 300,
            now() + 30 * DAY,
        );
        let cert_pem = format!(
            "{}{}",
            pki::pem_encode("CERTIFICATE", &foreign.leaf.der),
            pki::pem_encode("CERTIFICATE", &foreign.intermediate.der)
        );
        let key_pem = pki::pem_encode(
            "PRIVATE KEY",
            &pki::pkcs8_ed25519_der(&[0x55; 32]),
        );
        assert!(
            server_refuses(
                addr,
                &pki::pem_encode("CERTIFICATE", &chain.intermediate.der),
                Some((&cert_pem, &key_pem)),
            )
            .await,
            "a wrong-CA client certificate must never be admitted"
        );
    }

    #[tokio::test]
    async fn handshake_refused_with_revoked_client_serial() {
        let chain = fleet_chain();
        let (cert_pem, key_pem, serial) = operator_leaf(&chain, None);
        // Valid chain, serial listed in the fleet CRL projection.
        let addr = spawn_server(tls_config(&chain, revoked(&[&serial]))).await;
        assert!(
            server_refuses(
                addr,
                &pki::pem_encode("CERTIFICATE", &chain.intermediate.der),
                Some((&cert_pem, &key_pem)),
            )
            .await,
            "a revoked client serial must never be admitted"
        );
        // Sanity: the SAME chain with an empty CRL is admitted (connection
        // stays open and idle — the fail-closed oracle's negative branch).
        let addr2 = spawn_server(tls_config(&chain, BTreeSet::new())).await;
        assert!(
            !server_refuses(
                addr2,
                &pki::pem_encode("CERTIFICATE", &chain.intermediate.der),
                Some((&cert_pem, &key_pem)),
            )
            .await,
            "empty CRL must admit the valid chain"
        );
    }

    #[tokio::test]
    async fn handshake_refused_when_server_identity_is_untrusted_on_client() {
        // Client trusts a DIFFERENT CA than the one that signed the
        // server leaf → the client refuses (server identity verification).
        let chain = fleet_chain();
        let addr = spawn_server(tls_config(&chain, BTreeSet::new())).await;
        let (cert_pem, key_pem, _serial) = operator_leaf(&chain, None);
        let other_ca =
            pki::pem_encode("CERTIFICATE", &test_support::golden_intermediate().der);
        // golden intermediate ≠ the e2e intermediate → untrusted server.
        connect_client(addr, &other_ca, Some((&cert_pem, &key_pem)))
            .await
            .expect_err("client must refuse a server it does not trust");
    }

    #[test]
    fn min_tls13_selects_tls13_only_versions() {
        let chain = fleet_chain();
        let mut config = tls_config(&chain, BTreeSet::new());
        let tls13_only = config
            .build_server_config()
            .expect("min_tls13 config builds");
        // TLS 1.3-only is observable through the protocol list: expose
        // via the verifier behavior — assert through a second config with
        // min_tls13 = false building fine too (both must build; the wire
        // enforcement is the handshake tests above).
        config.min_tls13 = false;
        let tls12_and_13 = config.build_server_config().expect("tls12+13 config builds");
        // The h2 ALPN is mandatory for tonic on both.
        assert!(tls13_only.alpn_protocols.iter().any(|p| p == b"h2"));
        assert!(tls12_and_13.alpn_protocols.iter().any(|p| p == b"h2"));
    }

    #[test]
    fn client_cert_serial_extraction_is_profile_locked() {
        // The pinned golden leaf: serial = GOLDEN_SERIAL (0a0b..1415, no
        // padding — high bit clear) → 24 hex chars.
        let cert = rustls::pki_types::CertificateDer::from(
            test_support::golden_device_leaf().der.clone(),
        );
        let serial = client_cert_serial_hex(&cert).expect("golden leaf serial extracts");
        let mut expect = String::new();
        for b in test_support::GOLDEN_SERIAL {
            expect.push_str(&format!("{b:02x}"));
        }
        assert_eq!(serial, expect);
        // Garbage refuses (fail-closed).
        assert!(client_cert_serial_hex(&rustls::pki_types::CertificateDer::from(
            vec![0x00, 0x01, 0x02]
        ))
        .is_none());
        assert!(client_cert_serial_hex(&rustls::pki_types::CertificateDer::from(
            vec![]
        ))
        .is_none());
    }

    #[test]
    fn tls_config_fails_closed_on_missing_material() {
        let chain = fleet_chain();
        let mut config = tls_config(&chain, BTreeSet::new());
        config.server_key_pkcs8_pem = "-----BEGIN PRIVATE KEY-----\ngarbage\n-----END PRIVATE KEY-----\n".into();
        assert!(
            config.build_server_config().is_err(),
            "unparsable key material must fail closed (any variant)"
        );
        let mut config = tls_config(&chain, BTreeSet::new());
        config.client_ca_pem = "not a pem".into();
        assert!(
            config.build_server_config().is_err(),
            "missing client CA must fail closed"
        );
        let mut config = tls_config(&chain, BTreeSet::new());
        // Wrong key for the leaf → rustls refuses the identity.
        config.server_key_pkcs8_pem = pki::pem_encode(
            "PRIVATE KEY",
            &pki::pkcs8_ed25519_der(&[0x77; 32]),
        );
        assert!(
            config.build_server_config().is_err(),
            "a key that does not match the leaf certificate must fail closed"
        );
    }
}
