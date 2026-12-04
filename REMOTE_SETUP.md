# Remote Setup: Authenticated Post-Quantum Bootstrap

This module establishes a fresh protocol secret over an untrusted network. It does not transmit the 256-bit protocol seed.

## Security profile

The remote bootstrap is deliberately fail-closed:

- TLS 1.3 only; TLS 1.2 is not enabled in this build.
- Mutual TLS: both endpoints present and authenticate certificates.
- ML-DSA-65 is required for every certificate public key and certificate signature.
- Exactly one private root CA certificate is trusted. Its DER SHA-256 fingerprint is checked against a value provisioned independently of the network.
- The peer's exact leaf-certificate DER SHA-256 fingerprint is checked after TLS chain validation.
- X25519MLKEM768 is the only permitted key-exchange group. There is no classical-only fallback.
- TLS_AES_256_GCM_SHA384 is the only permitted TLS cipher suite.
- TLS 0-RTT and TLS session resumption are disabled.
- Two independent 256-bit directional seeds are derived from the completed TLS handshake with distinct TLS exporter labels.
- The directional seeds initialize the existing locked Sender and Receiver states.

ML-KEM-768 is standardized in FIPS 203 and ML-DSA-65 in FIPS 204. The ML-DSA-65 certificate OID is 2.16.840.1.101.3.4.3.18, as specified by RFC 9881. The TLS library version is pinned to 0.23.47, after the October 2026 hybrid-key-exchange downgrade fix.

## Trust model

The network is untrusted. An attacker may capture, retain, replay, delay, drop, or modify any network packet, including TLS handshake packets.

The trust anchor is not obtained from that network. Each endpoint must receive the root certificate and its SHA-256 fingerprint through a separate authenticated channel before the first connection. Each endpoint must also receive the other endpoint's leaf-certificate fingerprint through that independent channel.

The trust chain is:

1. Offline ML-DSA-65 root private key.
2. Root certificate and root fingerprint provisioned out-of-band.
3. Endpoint generates its own ML-DSA-65 private key and CSR locally.
4. Offline root signs the CSR, producing a certified endpoint public key.
5. Endpoint private key stays on the endpoint.
6. The peer validates the certificate chain to the pinned root and then checks the exact leaf-certificate fingerprint.

A certificate cannot make its own trust anchor trustworthy. If the first root certificate or fingerprint is fetched over the attacker-controlled network, an active attacker can substitute both. The out-of-band trust step is essential.

## 1. Create the offline root

Use OpenSSL 3.5 or later. Run this on an offline signing machine:

~~~powershell
pwsh -File .\scripts\create-root.ps1 -OutputDirectory C:\offline-ca
~~~

The script creates:

- root-ca.key.pem  -  the private ML-DSA-65 root key. Keep it offline and never install it on either endpoint.
- root-ca.crt.pem  -  the public root certificate.
- root-ca.der  -  DER copy used to calculate the fingerprint.

Record only the 64 hexadecimal digits from the printed SHA-256 fingerprint; omit the SHA2-256 filename prefix. Transfer the root certificate and that fingerprint to the endpoints through a separate authenticated channel.

## 2. Generate endpoint keys and CSRs locally

Run separately on each endpoint. The private key is created on that endpoint; only the CSR leaves it.

On the sender/client machine:

~~~powershell
pwsh -File .\scripts\new-endpoint-csr.ps1 -IdentityName sender -OutputDirectory C:\sop-identity
~~~

On the receiver/server machine:

~~~powershell
pwsh -File .\scripts\new-endpoint-csr.ps1 -IdentityName receiver -OutputDirectory C:\sop-identity
~~~

Each endpoint keeps its own .key.pem private key. Send only the corresponding .csr.pem file to the offline signing machine. A CSR contains public information, not the private key. The endpoint script also prints the CSR DER SHA-256 fingerprint. Send that fingerprint to the CA operator through an independent authenticated channel; do not rely on the network transfer of the CSR alone.

## 3. Sign the CSRs offline

On the offline signing machine, sign the sender CSR:

~~~powershell
pwsh -File .\scripts\sign-endpoint-csr.ps1 -IdentityName sender -Role client -CsrPath C:\incoming\sender.csr.pem -ExpectedCsrSha256 PASTE_SENDER_CSR_SHA256_FROM_OUT_OF_BAND_CHANNEL -RootCertificatePath C:\offline-ca\root-ca.crt.pem -RootPrivateKeyPath C:\offline-ca\root-ca.key.pem -OutputDirectory C:\issued
~~~

Sign the receiver CSR:

~~~powershell
pwsh -File .\scripts\sign-endpoint-csr.ps1 -IdentityName receiver -Role server -CsrPath C:\incoming\receiver.csr.pem -ExpectedCsrSha256 PASTE_RECEIVER_CSR_SHA256_FROM_OUT_OF_BAND_CHANNEL -RootCertificatePath C:\offline-ca\root-ca.crt.pem -RootPrivateKeyPath C:\offline-ca\root-ca.key.pem -OutputDirectory C:\issued -ServerDnsName receiver.example
~~~

The signing script verifies the CSR self-signature, checks that its subject CN matches the approved IdentityName, requires an ML-DSA-65 subject public key, and compares the CSR fingerprint against the value authenticated independently by the endpoint. This prevents an attacker from replacing the CSR in transit and having the CA certify the attacker's public key. It then verifies that the issued certificate uses ML-DSA-65 for both its public key and its certificate signature.

Return each signed certificate to the endpoint that generated its CSR. Do not transfer endpoint private keys to the CA.

## 4. Exchange fingerprints independently

Calculate each endpoint certificate fingerprint from its DER encoding:

~~~powershell
openssl x509 -in sender.crt.pem -outform DER -out sender.crt.der
openssl dgst -sha256 sender.crt.der

openssl x509 -in receiver.crt.pem -outform DER -out receiver.crt.der
openssl dgst -sha256 receiver.crt.der
~~~

The receiver/server needs the sender/client certificate fingerprint. The sender/client needs the receiver/server certificate fingerprint. Exchange those fingerprints through the same independent authenticated channel used for the root fingerprint.

The root and peer fingerprints are public values, but their authenticity is security-critical. Copy only the 64 hexadecimal digits from each OpenSSL output. Do not accept a fingerprint supplied only over the network being protected. The ExpectedCsrSha256 parameter also takes only the 64 hexadecimal digits.

## 5. Use the remote bootstrap

The library exposes the remote_tls module. A client setup looks like this:

~~~rust
use std::{net::SocketAddr, sync::Arc};

use stateful_offset_protocol::remote_tls::{
    build_client_config,
    connect_client,
    initialize_locked_protocol,
    parse_sha256_fingerprint,
    write_packet,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root_pin = parse_sha256_fingerprint("PASTE_ROOT_DER_SHA256_HERE")?;
    let server_pin = parse_sha256_fingerprint("PASTE_RECEIVER_CERT_DER_SHA256_HERE")?;

    let config = Arc::new(build_client_config(
        "pki/root-ca.crt.pem",
        &root_pin,
        "pki/sender.crt.pem",
        "pki/sender.key.pem",
    )?);

    let (mut tls, seeds) = connect_client(
        "receiver.example:7443".parse::<SocketAddr>()?,
        "receiver.example",
        config,
        &server_pin,
    )?;

    let mut protocol = initialize_locked_protocol(seeds)?;
    let packet = protocol.sender.seal(b"message contents")?;

    // Keep packet so the exact same bytes can be retransmitted if the
    // write outcome is uncertain. Do not reseal the plaintext on retry.
    write_packet(&mut tls, &packet)?;

    Ok(())
}
~~~

The server side looks like this:

~~~rust
use std::sync::Arc;

use stateful_offset_protocol::remote_tls::{
    accept_server,
    bind_listener,
    build_server_config,
    initialize_locked_protocol,
    parse_sha256_fingerprint,
    receive_message,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root_pin = parse_sha256_fingerprint("PASTE_ROOT_DER_SHA256_HERE")?;
    let client_pin = parse_sha256_fingerprint("PASTE_SENDER_CERT_DER_SHA256_HERE")?;

    let config = Arc::new(build_server_config(
        "pki/root-ca.crt.pem",
        &root_pin,
        "pki/receiver.crt.pem",
        "pki/receiver.key.pem",
    )?);

    let listener = bind_listener("0.0.0.0:7443".parse()?)?;
    let (socket, _peer_address) = listener.accept()?;
    let (mut tls, seeds) = accept_server(socket, config, &client_pin)?;

    let mut protocol = initialize_locked_protocol(seeds)?;
    let plaintext = receive_message(&mut protocol.receiver, &mut tls)?;

    // Consume plaintext here. Its buffer is zeroized when dropped.
    println!("Received {} authenticated bytes", plaintext.len());

    Ok(())
}
~~~

connect_client and accept_server do not return until the TLS handshake is complete and all of the following have passed: root-chain validation, ML-DSA-65 checks, exact peer-certificate pin check, TLS 1.3 check, X25519MLKEM768 group check, and ALPN check.

## 6. What the network attacker can and cannot do

| Attacker action | Result |
|---|---|
| Capture every packet | Sees TLS ciphertext and public handshake metadata |
| Modify a TLS handshake packet | Handshake authentication or transcript checks fail |
| Substitute a different endpoint certificate | Root validation and exact leaf pin reject it |
| Present an RSA or classical-signature certificate | ML-DSA-65 certificate checks reject it |
| Force a classical-only key exchange | No classical-only group is configured; handshake fails |
| Replay or alter TLS records | TLS record authentication rejects them |
| Replay or alter inner protocol packets | Existing sequence/replay/authentication checks reject them |
| Drop, delay, or block traffic | Can cause denial of service |
| Read plaintext before encryption or after decryption | Confidentiality is already lost |
| Read endpoint process memory or steal endpoint private keys | Not prevented by network cryptography |

## Important operational rules

- Do not copy the root private key to either endpoint.
- Keep endpoint private keys local to their respective machines.
- Do not fetch trust roots or fingerprint pins from the untrusted network.
- Keep the root and endpoint private keys out of logs, crash dumps, backups without protection, and command-line arguments.
- On certificate rotation, distribute the new leaf fingerprint independently before using the new certificate.
- If a leaf key is compromised, replace it and update the peer pin. If the root key is compromised, replace the root and re-provision both endpoints.
- This prototype does not implement an online revocation service. Exact leaf pins provide explicit peer-key selection; certificate expiry is still checked during TLS validation.
- A new TLS connection produces new exporter seeds. Initialize fresh Sender/Receiver state for each new TLS session; do not reuse the prior session's ratchet state with the new exporter output.
- The current hash-chain ratchet still does not provide post-compromise recovery if an attacker extracts the current protocol state. A fresh authenticated handshake after endpoint cleanup creates new session secrets, but it cannot protect an endpoint while it remains compromised.
- Memory locking and process separation do not stop privileged malware, a kernel compromise, a debugger, or endpoint spyware from reading plaintext or keys.

## Build

The remote module requires Rust 1.88 or later:

~~~powershell
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
~~~

The OpenSSL scripts require OpenSSL 3.5 or later for ML-DSA-65 X.509 key and certificate operations.



## Process-isolated worker mode

For the stronger process-isolation path already present in the project, do not call initialize_locked_protocol in the network parent. Instead, use the TLS exporter seeds to initialize the existing one-direction worker processes.

After connect_client or accept_server returns its DirectionalSeeds, start one worker with argument sender and one with argument receiver. Give each child dedicated inherited stdin/stdout pipes. Then call provision_worker with:

- seeds.outbound for the sender worker
- seeds.inbound for the receiver worker

provision_worker writes exactly 32 seed bytes to the worker's stdin, waits for the RDY1 acknowledgement, and drops its zeroizing seed buffer. The worker locks its state page before sending RDY1. Keep the child pipe handles private to the parent process and never log their contents.

The initialize_locked_protocol helper is a simpler same-process option. Use the worker processes when preserving the original process-isolation boundary matters. The TLS parent still sees application plaintext when it passes data to or receives data from the workers; process separation protects the long-lived protocol state, not plaintext handled by the parent.




