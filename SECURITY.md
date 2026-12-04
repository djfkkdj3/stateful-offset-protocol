# Security Considerations

## Status

This repository is a protocol prototype. It has not undergone independent cryptographic review, formal verification, side-channel analysis, or production hardening. Do not treat a passing test suite as proof of cryptographic security.

## Security goals

The implementation aims to provide:

- Message confidentiality and integrity through AES-256-GCM
- Per-message key material derived from a mutable 256-bit state
- A one-way hash-chain ratchet that prevents direct recovery of prior states from a later state
- Replay rejection through strict sequence validation
- Best-effort zeroization of secret buffers owned by this crate
- Optional memory locking for the long-lived state buffer
- A dedicated worker process with OS-specific mitigations

## State model

For message index i:

- Derive the AEAD key and offset stream from state S_i using HKDF-SHA256 and distinct domain labels.
- Encrypt the offset-XORed message using AES-256-GCM.
- Advance to S_(i+1) = SHA256(S_i).
- Explicitly wipe the prior mutable state before copying in the successor.

The receiver follows the same derivation and advances only after authentication and message recovery succeed.

The hash chain is one-way only in the reverse direction. Knowledge of S_i permits computation of all later states. It does not provide recovery after compromise of the current state.

## Hardened worker

The offset_worker binary runs one sender or receiver instance per process.

- The worker allocates and locks its state page before reading the initial seed as 32 raw bytes directly from standard input; the seed is not passed in command-line arguments or environment variables.
- Sender::new_locked and Receiver::new_locked require the 32-byte state page to be locked in physical memory. Initialization fails if the OS refuses.
- Windows startup enables dynamic-code prohibition, disables extension points, and blocks remote and low-integrity image loads.
- Linux startup sets PR_SET_DUMPABLE to zero to disable ordinary core dumps and restrict ptrace inspection under Linux dumpability rules.
- The worker uses framed binary standard input/output. Do not send secrets through logs or expose the pipes to untrusted processes.

These measures reduce some common exposure paths; they do not create an enclave or protect against a hostile kernel, administrator, hypervisor, DMA access, or every endpoint memory scraper. Run the worker under a dedicated restricted account or sandbox and apply OS access controls to the process, pipes, executable, and parent process.

## Important limitations

### Custom protocol construction

The composition of an HKDF-derived XOR offset and an AEAD layer is custom protocol logic. AES-GCM already provides confidentiality and integrity. The XOR layer is retained to implement the requested offset construction, not because it is needed to make AES-GCM secure. Independent review is required before production use.

### Synchronization

The sender advances when it creates a packet. The receiver advances when it successfully opens that packet. The receiver requires exact sequence order. A dropped packet, duplicate state restoration, or inconsistent crash recovery can desynchronize the endpoints.

Retain the exact packet for retransmission. Do not regenerate a packet by calling seal again. The library intentionally does not implement state persistence or a recovery protocol.

### Memory erasure

The implementation wraps long-lived state, derived keys, offset streams, and returned plaintext in zeroizing buffers. The old state is explicitly wiped before the next state is installed.

The hardened worker locks the state buffer's memory page while it is active. The page is wiped before it is unlocked. Memory locking does not prevent a privileged debugger or kernel component from reading memory.

This is best-effort application-level erasure, not a guarantee that every copy disappears from physical memory. CPU registers, stack copies, allocator behavior, compiler transformations, crypto-library internals, swap/page files, crash dumps, hibernation images, and hardware caches are outside this crate's control.

### Endpoint isolation

The worker enables selected Windows or Linux process mitigations and requires state-page locking. It is not a hardware enclave and does not create a restricted OS account, AppContainer, job object, container, or mandatory access-control policy. Configure those separately for the target deployment.

### Nonce management

A fresh 96-bit nonce is obtained from the operating-system random generator for each message. Never replace this with a fixed nonce. If a future implementation reuses the same AEAD key for more than one message, nonce uniqueness becomes especially important; the present ratchet is intended to derive a new message key for each sequence state.

### Seed provisioning

For local library use, the initial seed must be random and shared only by the intended sender and receiver. Use an authenticated, confidential provisioning channel. Never put a production seed in source code, command-line arguments, environment variables, logs, or an ordinary configuration file.

For remote use, the remote_tls module derives independent 256-bit traffic-direction seeds from a mutually authenticated TLS 1.3 exporter. It requires ML-DSA-65 certificate public keys and signatures, one independently pinned offline root certificate, exact peer leaf-certificate fingerprints, X25519MLKEM768 as the only key-exchange group, and TLS_AES_256_GCM_SHA384 as the only TLS cipher suite. TLS 1.2, 0-RTT, and session resumption are disabled. The module checks all these conditions before returning exporter seeds.

The root certificate and its fingerprint, plus the peer leaf-certificate fingerprint, must be provisioned through an authenticated channel independent of the network. If an attacker can substitute the initial root certificate and fingerprint, first-contact authentication is impossible. The offline root private key must never be installed on an endpoint. Endpoint private keys are generated locally and never leave their endpoint.

The current implementation uses exact leaf-certificate pins and does not implement online certificate revocation. Certificate renewal therefore requires independent delivery of the new peer fingerprint. A new TLS connection creates new exporter seeds; initialize new Sender/Receiver state for each TLS session. Do not reuse a previous session's ratchet state with new exporter output.

Use independent seeds for the two traffic directions. Do not use one Sender or Receiver instance concurrently from multiple tasks.

## Deployment checklist

- [ ] Obtain independent cryptographic design and implementation review.
- [ ] Provision a fresh random 256-bit seed separately for each direction.
- [ ] Protect provisioning with authenticated key establishment or an equivalent secure process.
- [ ] Run each worker under a dedicated restricted OS account or sandbox.
- [ ] Restrict access to worker pipes, process handles, executable, and parent process.
- [ ] Disable core dumps and sensitive crash reporting where appropriate.
- [ ] Verify OS memory locking succeeds on every target host.
- [ ] Consider a hardware-backed secret store or enclave after platform-specific review.
- [ ] Use an ordered reliable transport and retain exact packets for retransmission.
- [ ] Define crash recovery and rollback protection before adding state persistence.
- [ ] Ensure no logs contain seeds, state, derived keys, or plaintext.
- [ ] Test tampering, replay, truncation, oversized packets, packet loss, and restart behavior.
- [ ] Review dependency updates and run the full test suite on supported targets.


## Remote network attacker model

The remote bootstrap assumes the attacker controls the network path and can observe, retain, inject, replay, modify, delay, or drop all packets, including TLS traffic. Under that model, the pinned trust anchor, ML-DSA-65 certificate chain, exact peer leaf pin, TLS transcript authentication, and X25519MLKEM768 key exchange prevent network-only substitution and passive recovery of session seeds, assuming the endpoints and their private keys remain uncompromised.

The attacker can still deny service by dropping or delaying traffic. If the attacker can read plaintext before encryption or after decryption, confidentiality is already lost. Privileged remote malware, kernel compromise, a debugger, or endpoint memory access can extract secrets; physical spyware is not the only endpoint-compromise route.

The TLS exporter produces fresh directional seeds only after certificate-chain validation, peer pin validation, TLS 1.3 validation, the required ALPN check, and confirmation that X25519MLKEM768 was negotiated. The TLS stream is an additional protected transport; it does not make a compromised endpoint trustworthy.


The certificate issuance workflow verifies each CSR self-signature, subject identity, ML-DSA-65 key algorithm, and a DER SHA-256 CSR fingerprint that the endpoint authenticates independently to the CA operator. This prevents an attacker from replacing a CSR in transit and causing the CA to certify a substituted public key. The resulting peer leaf-certificate fingerprint is also provisioned independently to the opposite endpoint.

