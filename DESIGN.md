# Protocol Design

## Parameters

- Initial state: 32 random bytes
- State ratchet: SHA-256
- Key derivation: HKDF-SHA256
- AEAD: AES-256-GCM
- Nonce: 12 random bytes per packet
- Authentication tag: 16 bytes
- Maximum plaintext: 1,048,576 bytes
- Sequence counter: unsigned 64-bit integer, big-endian on the wire

## Key derivation

For current state S and sequence number n, HKDF-SHA256 is initialized with:

- Input keying material: S
- Salt: the fixed protocol salt string in the implementation

Distinct info labels are used:

- stateful-offset-v1/aead-key || n || block_index
- stateful-offset-v1/xor-offset || n || block_index

The output stream is generated in 32-byte blocks. Each block index is encoded as an 8-byte big-endian integer. The key label yields 32 bytes. The offset label yields as many bytes as the plaintext length.

## Sender state machine

1. Current state is S_n and next sequence is n.
2. Derive the AEAD key and offset stream.
3. Compute X = M XOR offset.
4. Generate nonce N.
5. Build header H = SOF1 || uint64_be(n) || N.
6. Compute C = AES-256-GCM-Encrypt(key, N, X, AAD=H).
7. Form packet P = H || C.
8. Wipe temporary secret buffers.
9. Set S_(n+1) = SHA256(S_n), wiping S_n before installing the successor.
10. Increment sequence to n+1 and return P.

## Receiver state machine

1. Current state is S_n and expected sequence is n.
2. Validate packet bounds and magic.
3. Require the packet sequence to equal n.
4. Parse nonce N and header H.
5. Derive the AEAD key from S_n.
6. Authenticate and decrypt C using H as associated data.
7. If authentication fails, return an error without advancing state.
8. Compute M = X XOR offset, using a mutable zeroizing buffer.
9. Wipe temporary secret buffers.
10. Set S_(n+1) = SHA256(S_n), wiping S_n before installing the successor.
11. Increment sequence and return M in a zeroizing buffer.

## Wire layout

    +----------------+----------------+----------------+----------------------+
    | Magic: 4 bytes | Seq: 8 bytes   | Nonce: 12 bytes| Ciphertext + tag     |
    +----------------+----------------+----------------+----------------------+

The entire fixed 24-byte header is authenticated as AEAD associated data.

## Hardened worker framing

The offset_worker binary is a dedicated process for one traffic direction. It requires Windows or Linux process hardening and successful memory locking before returning RDY1.

The initial state is sent as 32 raw bytes to standard input. Following the RDY1 startup acknowledgement, command frames are:

    0x01 || uint32_be(length) || plaintext   (sender)
    0x02 || uint32_be(length) || packet      (receiver)
    0xFF                                     (shutdown)

Responses are:

    0x80 || uint32_be(length) || payload     (success)
    0x81 || uint32_be(0)                      (failure)

The worker's standard output is a binary channel. Its standard error is for generic diagnostics only. The parent process must protect the inherited pipes and must not log seed or plaintext data.


## Authenticated remote bootstrap

Remote endpoints use a separate TLS 1.3 connection to authenticate identities and establish fresh directional protocol seeds.

- Trust anchor: one offline ML-DSA-65 root certificate, checked against its DER SHA-256 fingerprint.
- Endpoint identity: ML-DSA-65 leaf certificates signed by that root.
- Peer selection: exact DER SHA-256 leaf-certificate pin checked after chain validation.
- Key exchange: X25519MLKEM768 only; no classical-only fallback.
- TLS cipher suite: TLS_AES_256_GCM_SHA384 only.
- Protocol negotiation: ALPN stateful-offset/1.
- TLS 1.2, 0-RTT, and session resumption are disabled.
- Two independent 32-byte traffic-direction seeds are exported using distinct TLS exporter labels and context.
- The client maps client-to-server to outbound and server-to-client to inbound. The server maps those directions inversely.
- The exporter values are never sent as application data. Each endpoint derives them locally from the authenticated TLS session.
- The exporter seeds initialize fresh locked Sender and Receiver states for that TLS session.

The TLS stream carries length-prefixed inner protocol packets. The inner AES-256-GCM and state ratchet remain unchanged. If a packet write result is uncertain, retain and retransmit the exact sealed packet rather than sealing the plaintext again.

The endpoint CSR fingerprint is authenticated to the offline CA operator over a separate channel before signing. The CA verifies the CSR signature, subject CN, and ML-DSA-65 key type; the peer later pins the exact issued leaf-certificate fingerprint.

