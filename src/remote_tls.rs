//! Authenticated post-quantum remote bootstrap for the offset protocol.
//!
//! Security profile:
//! - TLS 1.3 only.
//! - Mutual certificate authentication.
//! - ML-DSA-65 public keys and certificate signatures only.
//! - Exactly one pre-pinned ML-DSA-65 root certificate.
//! - Exact peer leaf-certificate SHA-256 pinning after chain validation.
//! - X25519MLKEM768 is the only permitted key-exchange group.
//! - TLS_AES_256_GCM_SHA384 is the only permitted TLS cipher suite.
//! - No TLS early data / 0-RTT.
//! - Directional protocol seeds are derived locally with the TLS exporter.
//!
//! The root certificate and peer certificate fingerprints must be provisioned
//! through an authenticated channel independent of the network being protected.

use std::{
    fs::File,
    io::{BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::Arc,
};

use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::prelude::parse_x509_certificate;
use zeroize::Zeroizing;

use crate::{ProtocolError, Receiver, Sender, MAX_MESSAGE_SIZE};

const ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";
const ALPN_PROTOCOL: &[u8] = b"stateful-offset/1";
const EXPORTER_CONTEXT: &[u8] = b"stateful-offset-protocol/remote-bootstrap/v1";
const EXPORTER_C2S: &[u8] = b"EXPORTER-stateful-offset-v1-client-to-server";
const EXPORTER_S2C: &[u8] = b"EXPORTER-stateful-offset-v1-server-to-client";

/// Errors produced while configuring or establishing a remote session.
#[derive(Debug, Error)]
pub enum RemoteSetupError {
    #[error("I/O operation failed")]
    Io(#[from] std::io::Error),

    #[error("TLS configuration or handshake failed")]
    Tls(#[from] rustls::Error),

    #[error("certificate could not be parsed as X.509 DER")]
    CertificateEncoding,

    #[error("certificate chain must use ML-DSA-65 public keys and signatures")]
    CertificateAlgorithm,

    #[error("the pinned trust anchor must be a self-issued CA certificate")]
    InvalidTrustAnchor,

    #[error("root certificate fingerprint does not match the independently provisioned pin")]
    RootPinMismatch,

    #[error("peer leaf certificate fingerprint does not match the independently provisioned pin")]
    PeerPinMismatch,

    #[error("peer did not provide a certificate")]
    PeerCertificateMissing,

    #[error("TLS handshake has not completed")]
    HandshakeIncomplete,

    #[error("negotiated protocol is not TLS 1.3")]
    WrongTlsVersion,

    #[error("negotiated key exchange is not X25519MLKEM768")]
    WrongKeyExchange,

    #[error("negotiated cipher suite is not TLS_AES_256_GCM_SHA384")]
    WrongCipherSuite,

    #[error("TLS session resumption is not permitted")]
    ResumedHandshake,

    #[error("required application protocol was not negotiated")]
    WrongAlpn,

    #[error("invalid DNS server name")]
    InvalidServerName,

    #[error("PEM file contains no certificate")]
    MissingCertificate,

    #[error("PEM file contains no private key")]
    MissingPrivateKey,

    #[error("SHA-256 fingerprint must contain exactly 64 hexadecimal characters")]
    InvalidFingerprint,

    #[error("client certificate verifier configuration failed")]
    ClientVerifier,

    #[error("TLS exporter failed")]
    Exporter,

    #[error("TLS application frame length is invalid")]
    InvalidFrame,

    #[error("protocol state initialization failed")]
    Protocol(#[from] ProtocolError),

    #[error("worker did not acknowledge locked-state initialization")]
    WorkerStartup,
}

/// Directional 256-bit secrets exported from a completed mutually authenticated
/// TLS session. Debug is intentionally not implemented to avoid accidental
/// disclosure through diagnostic formatting.
pub struct DirectionalSeeds {
    /// Seed for messages sent by this endpoint.
    pub outbound: Zeroizing<[u8; 32]>,
    /// Seed for messages received by this endpoint.
    pub inbound: Zeroizing<[u8; 32]>,
}

/// A local protocol session whose two direction states are memory-locked.
pub struct RemoteProtocolSession {
    pub sender: Sender,
    pub receiver: Receiver,
}

/// Parse a SHA-256 fingerprint written as 64 hexadecimal characters.
/// Colons and ASCII whitespace are accepted as visual separators.
pub fn parse_sha256_fingerprint(input: &str) -> Result<[u8; 32], RemoteSetupError> {
    let digits: String = input
        .chars()
        .filter(|c| *c != ':' && !c.is_ascii_whitespace())
        .collect();

    if !digits.is_ascii() || digits.len() != 64 {
        return Err(RemoteSetupError::InvalidFingerprint);
    }

    let mut output = [0u8; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        let start = index * 2;
        *byte = u8::from_str_radix(&digits[start..start + 2], 16)
            .map_err(|_| RemoteSetupError::InvalidFingerprint)?;
    }
    Ok(output)
}

/// Compute the SHA-256 fingerprint of the DER-encoded certificate.
pub fn certificate_sha256(certificate: &CertificateDer<'_>) -> [u8; 32] {
    Sha256::digest(certificate.as_ref()).into()
}

fn require_mldsa65_certificate(certificate: &CertificateDer<'_>) -> Result<(), RemoteSetupError> {
    let (remainder, parsed) = parse_x509_certificate(certificate.as_ref())
        .map_err(|_| RemoteSetupError::CertificateEncoding)?;
    if !remainder.is_empty() {
        return Err(RemoteSetupError::CertificateEncoding);
    }

    let subject_algorithm = &parsed.public_key().algorithm;
    let signature_algorithm = &parsed.signature_algorithm;
    let subject_key_oid = subject_algorithm.algorithm.to_id_string();
    let signature_oid = signature_algorithm.algorithm.to_id_string();

    // RFC 9881 requires the ML-DSA AlgorithmIdentifier parameters to be absent.
    if subject_key_oid != ML_DSA_65_OID
        || signature_oid != ML_DSA_65_OID
        || subject_algorithm.parameters.is_some()
        || signature_algorithm.parameters.is_some()
    {
        return Err(RemoteSetupError::CertificateAlgorithm);
    }

    Ok(())
}

/// Load exactly one ML-DSA-65 self-issued CA certificate and verify its DER
/// SHA-256 fingerprint against a value delivered out-of-band.
///
/// The returned root store contains no public web roots or other fallback CAs.
pub fn load_pinned_root_store(
    root_certificate_pem: impl AsRef<Path>,
    expected_root_fingerprint: &[u8; 32],
) -> Result<RootCertStore, RemoteSetupError> {
    let mut reader = BufReader::new(File::open(root_certificate_pem)?);
    let certificates: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<Result<_, _>>()?;

    if certificates.is_empty() {
        return Err(RemoteSetupError::MissingCertificate);
    }
    if certificates.len() != 1 {
        return Err(RemoteSetupError::InvalidTrustAnchor);
    }

    let root = &certificates[0];
    require_mldsa65_certificate(root)?;

    let (remainder, parsed) =
        parse_x509_certificate(root.as_ref()).map_err(|_| RemoteSetupError::CertificateEncoding)?;
    if !remainder.is_empty()
        || parsed.subject() != parsed.issuer()
        || !parsed
            .basic_constraints()
            .map_err(|_| RemoteSetupError::CertificateEncoding)?
            .map(|constraints| constraints.value.ca)
            .unwrap_or(false)
    {
        return Err(RemoteSetupError::InvalidTrustAnchor);
    }

    if certificate_sha256(root) != *expected_root_fingerprint {
        return Err(RemoteSetupError::RootPinMismatch);
    }

    let mut roots = RootCertStore::empty();
    roots.add(root.clone())?;
    Ok(roots)
}

fn load_identity(
    certificate_chain_pem: impl AsRef<Path>,
    private_key_pem: impl AsRef<Path>,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), RemoteSetupError> {
    let mut cert_reader = BufReader::new(File::open(certificate_chain_pem)?);
    let chain: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<_, _>>()?;

    if chain.is_empty() {
        return Err(RemoteSetupError::MissingCertificate);
    }

    // Require every transmitted certificate to use ML-DSA-65 both as its
    // subject public key and as its issuer-signature algorithm.
    for certificate in &chain {
        require_mldsa65_certificate(certificate)?;
    }

    let mut key_reader = BufReader::new(File::open(private_key_pem)?);
    let private_key =
        rustls_pemfile::private_key(&mut key_reader)?.ok_or(RemoteSetupError::MissingPrivateKey)?;

    Ok((chain, private_key))
}

fn hardened_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();

    // Do not merely prefer the hybrid group: remove every classical-only
    // fallback so an unsupported peer fails closed.
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];

    // Keep the outer transport cipher suite aligned with the inner protocol.
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];

    Arc::new(provider)
}

/// Build a TLS 1.3 client configuration with mutual authentication and a
/// single pinned private root. The client certificate must be ML-DSA-65.
pub fn build_client_config(
    root_certificate_pem: impl AsRef<Path>,
    expected_root_fingerprint: &[u8; 32],
    client_certificate_chain_pem: impl AsRef<Path>,
    client_private_key_pem: impl AsRef<Path>,
) -> Result<ClientConfig, RemoteSetupError> {
    let roots = load_pinned_root_store(root_certificate_pem, expected_root_fingerprint)?;
    let (chain, key) = load_identity(client_certificate_chain_pem, client_private_key_pem)?;

    let provider = hardened_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;

    let mut config = builder
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)?;
    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// Build a TLS 1.3 server configuration that requires a client certificate
/// chaining to the one pinned ML-DSA-65 root.
pub fn build_server_config(
    root_certificate_pem: impl AsRef<Path>,
    expected_root_fingerprint: &[u8; 32],
    server_certificate_chain_pem: impl AsRef<Path>,
    server_private_key_pem: impl AsRef<Path>,
) -> Result<ServerConfig, RemoteSetupError> {
    let roots = load_pinned_root_store(root_certificate_pem, expected_root_fingerprint)?;
    let (chain, key) = load_identity(server_certificate_chain_pem, server_private_key_pem)?;

    let provider = hardened_provider();
    let client_verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .map_err(|_| RemoteSetupError::ClientVerifier)?;

    let builder = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?;

    let mut config = builder
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(chain, key)?;

    config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(config)
}

/// Verify the completed client-side TLS connection's protocol, negotiated
/// hybrid key exchange, ALPN, and exact server leaf-certificate fingerprint.
pub fn verify_client_peer(
    connection: &ClientConnection,
    expected_peer_fingerprint: &[u8; 32],
) -> Result<(), RemoteSetupError> {
    if connection.is_handshaking() {
        return Err(RemoteSetupError::HandshakeIncomplete);
    }
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(RemoteSetupError::WrongTlsVersion);
    }
    if matches!(
        connection.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    ) {
        return Err(RemoteSetupError::ResumedHandshake);
    }
    if connection
        .negotiated_cipher_suite()
        .map(|suite| suite.suite())
        != Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
    {
        return Err(RemoteSetupError::WrongCipherSuite);
    }
    if connection
        .negotiated_key_exchange_group()
        .map(|group| group.name())
        != Some(rustls::NamedGroup::X25519MLKEM768)
    {
        return Err(RemoteSetupError::WrongKeyExchange);
    }
    if connection.alpn_protocol() != Some(ALPN_PROTOCOL) {
        return Err(RemoteSetupError::WrongAlpn);
    }
    verify_peer_pin(connection.peer_certificates(), expected_peer_fingerprint)
}

/// Verify the completed server-side TLS connection's protocol, negotiated
/// hybrid key exchange, ALPN, and exact client leaf-certificate fingerprint.
pub fn verify_server_peer(
    connection: &ServerConnection,
    expected_peer_fingerprint: &[u8; 32],
) -> Result<(), RemoteSetupError> {
    if connection.is_handshaking() {
        return Err(RemoteSetupError::HandshakeIncomplete);
    }
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(RemoteSetupError::WrongTlsVersion);
    }
    if matches!(
        connection.handshake_kind(),
        Some(rustls::HandshakeKind::Resumed)
    ) {
        return Err(RemoteSetupError::ResumedHandshake);
    }
    if connection
        .negotiated_cipher_suite()
        .map(|suite| suite.suite())
        != Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384)
    {
        return Err(RemoteSetupError::WrongCipherSuite);
    }
    if connection
        .negotiated_key_exchange_group()
        .map(|group| group.name())
        != Some(rustls::NamedGroup::X25519MLKEM768)
    {
        return Err(RemoteSetupError::WrongKeyExchange);
    }
    if connection.alpn_protocol() != Some(ALPN_PROTOCOL) {
        return Err(RemoteSetupError::WrongAlpn);
    }
    verify_peer_pin(connection.peer_certificates(), expected_peer_fingerprint)
}

fn verify_peer_pin(
    peer_certificates: Option<&[CertificateDer<'_>]>,
    expected_fingerprint: &[u8; 32],
) -> Result<(), RemoteSetupError> {
    let certificates = peer_certificates.ok_or(RemoteSetupError::PeerCertificateMissing)?;
    let leaf = certificates
        .first()
        .ok_or(RemoteSetupError::PeerCertificateMissing)?;

    // Reject classical public keys or signatures anywhere in the peer's
    // presented chain, not only on the leaf certificate.
    for certificate in certificates {
        require_mldsa65_certificate(certificate)?;
    }

    if certificate_sha256(leaf) != *expected_fingerprint {
        return Err(RemoteSetupError::PeerPinMismatch);
    }

    Ok(())
}

fn export_seed(
    output: Zeroizing<[u8; 32]>,
    connection: impl TlsExporter,
    label: &[u8],
) -> Result<Zeroizing<[u8; 32]>, RemoteSetupError> {
    connection.export(output, label, EXPORTER_CONTEXT)
}

trait TlsExporter {
    fn export(
        self,
        output: Zeroizing<[u8; 32]>,
        label: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RemoteSetupError>;
}

impl TlsExporter for &ClientConnection {
    fn export(
        self,
        output: Zeroizing<[u8; 32]>,
        label: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RemoteSetupError> {
        self.export_keying_material(output, label, Some(context))
            .map_err(|_| RemoteSetupError::Exporter)
    }
}

impl TlsExporter for &ServerConnection {
    fn export(
        self,
        output: Zeroizing<[u8; 32]>,
        label: &[u8],
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RemoteSetupError> {
        self.export_keying_material(output, label, Some(context))
            .map_err(|_| RemoteSetupError::Exporter)
    }
}

/// Derive the client endpoint's outbound client-to-server and inbound
/// server-to-client protocol seeds from an established TLS connection.
pub fn client_directional_seeds(
    connection: &ClientConnection,
    expected_server_fingerprint: &[u8; 32],
) -> Result<DirectionalSeeds, RemoteSetupError> {
    verify_client_peer(connection, expected_server_fingerprint)?;
    let outbound = export_seed(Zeroizing::new([0u8; 32]), connection, EXPORTER_C2S)?;
    let inbound = export_seed(Zeroizing::new([0u8; 32]), connection, EXPORTER_S2C)?;
    Ok(DirectionalSeeds { outbound, inbound })
}

/// Derive the server endpoint's outbound server-to-client and inbound
/// client-to-server protocol seeds from an established TLS connection.
pub fn server_directional_seeds(
    connection: &ServerConnection,
    expected_client_fingerprint: &[u8; 32],
) -> Result<DirectionalSeeds, RemoteSetupError> {
    verify_server_peer(connection, expected_client_fingerprint)?;
    let inbound = export_seed(Zeroizing::new([0u8; 32]), connection, EXPORTER_C2S)?;
    let outbound = export_seed(Zeroizing::new([0u8; 32]), connection, EXPORTER_S2C)?;
    Ok(DirectionalSeeds { outbound, inbound })
}

/// Provision one derived direction seed to an already-started offset_worker
/// process through its inherited stdin pipe, then require its RDY1 response.
/// Pass DirectionalSeeds::outbound to a sender worker and inbound to a
/// receiver worker. The seed is zeroized when this function returns.
pub fn provision_worker<R: Read, W: Write>(
    seed: Zeroizing<[u8; 32]>,
    worker_stdin: &mut W,
    worker_stdout: &mut R,
) -> Result<(), RemoteSetupError> {
    worker_stdin.write_all(&seed[..])?;
    worker_stdin.flush()?;

    let mut acknowledgement = [0u8; 4];
    worker_stdout.read_exact(&mut acknowledgement)?;
    if &acknowledgement != b"RDY1" {
        return Err(RemoteSetupError::WorkerStartup);
    }

    Ok(())
}

/// Initialize locked sender and receiver states from the TLS exporter.
pub fn initialize_locked_protocol(
    seeds: DirectionalSeeds,
) -> Result<RemoteProtocolSession, RemoteSetupError> {
    Ok(RemoteProtocolSession {
        sender: Sender::new_locked(seeds.outbound)?,
        receiver: Receiver::new_locked(seeds.inbound)?,
    })
}

/// Complete a client-side TCP/TLS connection, validate the server certificate
/// pin, and derive directional seeds. The returned stream carries TLS records.
pub fn connect_client(
    address: SocketAddr,
    server_name: &str,
    config: Arc<ClientConfig>,
    expected_server_fingerprint: &[u8; 32],
) -> Result<(StreamOwned<ClientConnection, TcpStream>, DirectionalSeeds), RemoteSetupError> {
    let mut socket = TcpStream::connect(address)?;
    socket.set_nodelay(true)?;

    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| RemoteSetupError::InvalidServerName)?;
    let mut connection = ClientConnection::new(config, name)?;

    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }

    let seeds = client_directional_seeds(&connection, expected_server_fingerprint)?;

    Ok((StreamOwned::new(connection, socket), seeds))
}

/// Complete a server-side TLS connection over an accepted TCP socket,
/// validate the client certificate pin, and derive directional seeds.
pub fn accept_server(
    mut socket: TcpStream,
    config: Arc<ServerConfig>,
    expected_client_fingerprint: &[u8; 32],
) -> Result<(StreamOwned<ServerConnection, TcpStream>, DirectionalSeeds), RemoteSetupError> {
    socket.set_nodelay(true)?;
    let mut connection = ServerConnection::new(config)?;

    while connection.is_handshaking() {
        connection.complete_io(&mut socket)?;
    }

    let seeds = server_directional_seeds(&connection, expected_client_fingerprint)?;

    Ok((StreamOwned::new(connection, socket), seeds))
}

/// Write one authenticated offset-protocol packet inside the TLS stream.
/// The caller retains `packet` and must retransmit these exact bytes if the
/// write result is uncertain; do not reseal the plaintext.
pub fn write_packet<W: Write>(writer: &mut W, packet: &[u8]) -> Result<(), RemoteSetupError> {
    const MIN_PACKET: usize = 40;
    const MAX_PACKET: usize = 40 + MAX_MESSAGE_SIZE;

    if packet.len() < MIN_PACKET || packet.len() > MAX_PACKET {
        return Err(RemoteSetupError::InvalidFrame);
    }

    let length = u32::try_from(packet.len()).map_err(|_| RemoteSetupError::InvalidFrame)?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(packet)?;
    writer.flush()?;
    Ok(())
}

/// Read one length-prefixed offset-protocol packet from a TLS stream.
pub fn read_packet<R: Read>(reader: &mut R) -> Result<Vec<u8>, RemoteSetupError> {
    const MIN_PACKET: usize = 40;
    const MAX_PACKET: usize = 40 + MAX_MESSAGE_SIZE;

    let mut length_bytes = [0u8; 4];
    reader.read_exact(&mut length_bytes)?;
    let length = u32::from_be_bytes(length_bytes) as usize;

    if !(MIN_PACKET..=MAX_PACKET).contains(&length) {
        return Err(RemoteSetupError::InvalidFrame);
    }

    let mut packet = vec![0u8; length];
    reader.read_exact(&mut packet)?;
    Ok(packet)
}

/// Read and authenticate the next message from a TLS stream. Returned
/// plaintext is zeroized when dropped.
pub fn receive_message<R: Read>(
    receiver: &mut Receiver,
    reader: &mut R,
) -> Result<Zeroizing<Vec<u8>>, RemoteSetupError> {
    let packet = read_packet(reader)?;
    Ok(receiver.open(&packet)?)
}

/// Bind a listener for a single peer. This convenience wrapper deliberately
/// leaves address selection and firewall configuration to the caller.
pub fn bind_listener(address: SocketAddr) -> Result<TcpListener, RemoteSetupError> {
    Ok(TcpListener::bind(address)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_parser_accepts_colons_and_whitespace() {
        let value = "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f";
        let parsed = parse_sha256_fingerprint(value).expect("valid fingerprint");
        assert_eq!(parsed[0], 0);
        assert_eq!(parsed[31], 31);
    }

    #[test]
    fn fingerprint_parser_rejects_wrong_length_and_non_hex() {
        assert!(matches!(
            parse_sha256_fingerprint("1234"),
            Err(RemoteSetupError::InvalidFingerprint)
        ));
        assert!(matches!(
            parse_sha256_fingerprint(&"zz".repeat(32)),
            Err(RemoteSetupError::InvalidFingerprint)
        ));
        let non_ascii = format!("{}Ã©0", "0".repeat(61));
        assert!(matches!(
            parse_sha256_fingerprint(&non_ascii),
            Err(RemoteSetupError::InvalidFingerprint)
        ));
    }

    #[test]
    fn provider_is_fail_closed_to_the_hybrid_group_and_aes_256() {
        let provider = hardened_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(provider.cipher_suites.len(), 1);
        assert_eq!(
            provider.cipher_suites[0].suite(),
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        );
    }
    #[test]
    fn packet_framing_round_trips_and_rejects_invalid_lengths() {
        let packet = vec![0x5Au8; 40];
        let mut wire = Vec::new();
        write_packet(&mut wire, &packet).expect("write packet");

        let decoded = read_packet(&mut wire.as_slice()).expect("read packet");
        assert_eq!(decoded, packet);

        assert!(matches!(
            read_packet(&mut &[0, 0, 0, 39][..]),
            Err(RemoteSetupError::InvalidFrame)
        ));

        let too_large = ((MAX_MESSAGE_SIZE + 41) as u32).to_be_bytes();
        assert!(matches!(
            read_packet(&mut too_large.as_slice()),
            Err(RemoteSetupError::InvalidFrame)
        ));
        assert!(matches!(
            write_packet(&mut Vec::new(), &[0u8; 39]),
            Err(RemoteSetupError::InvalidFrame)
        ));
    }
    #[test]
    fn worker_seed_provisioning_requires_ready_acknowledgement() {
        let seed = Zeroizing::new([0x42u8; 32]);
        let mut worker_input = Vec::new();
        let mut ready_output = std::io::Cursor::new(b"RDY1".to_vec());

        provision_worker(seed, &mut worker_input, &mut ready_output)
            .expect("worker initialization");
        assert_eq!(worker_input, vec![0x42u8; 32]);

        let seed = Zeroizing::new([0x24u8; 32]);
        let mut worker_input = Vec::new();
        let mut bad_output = std::io::Cursor::new(b"NOPE".to_vec());
        assert!(matches!(
            provision_worker(seed, &mut worker_input, &mut bad_output),
            Err(RemoteSetupError::WorkerStartup)
        ));
    }
    #[test]
    fn classical_rsa_certificate_is_rejected() {
        let certificate =
            CertificateDer::from(include_bytes!("../tests/fixtures/rsa-root.der").to_vec());
        assert!(matches!(
            require_mldsa65_certificate(&certificate),
            Err(RemoteSetupError::CertificateAlgorithm)
        ));
    }

    #[test]
    fn certificate_der_with_trailing_bytes_is_rejected() {
        let mut der = include_bytes!("../tests/fixtures/rsa-root.der").to_vec();
        der.push(0);
        let certificate = CertificateDer::from(der);
        assert!(matches!(
            require_mldsa65_certificate(&certificate),
            Err(RemoteSetupError::CertificateEncoding)
        ));
    }
}
