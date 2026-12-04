# Stateful Offset Protocol

A Rust prototype implementing a stateful forward-secure offset protocol with:

- A pre-provisioned random 256-bit state for each communication direction
- HKDF-SHA256 derivation with separate labels for the XOR offset and AEAD key
- XOR of each message with the derived offset stream
- AES-256-GCM authenticated encryption for transit
- SHA-256 hash-chain state advancement after each successful message operation
- Mutable secret buffers managed with the zeroize crate
- Optional OS memory locking for the long-lived state buffer
- A dedicated worker process with Windows or Linux process hardening
- Strict sequence checking and replay rejection
- A 1 MiB message-size limit

This is a protocol prototype for review and testing. It is not a formally analyzed or certified protocol and should not be deployed for high-value production traffic without independent cryptographic review.

## Project layout

- src/lib.rs  -  protocol implementation and zeroizing state handling
- src/bin/offset_worker.rs  -  dedicated sender/receiver worker process
- tests/protocol.rs  -  integration tests for state progression, authentication, replay, malformed packets, and limits
- tests/worker.rs  -  subprocess round-trip test for the hardened worker
- examples/round_trip.rs  -  local in-process demonstration
- SECURITY.md  -  threat model, limitations, and deployment checklist
- DESIGN.md  -  packet format, state machine, and worker framing

## Requirements

- Rust 1.88 or newer
- Cargo
- Windows or Linux for the hardened worker executable

The dependency lockfile pins versions compatible with the project's declared Rust minimum.

## Build and test

From this directory:

    cargo fmt --check
    cargo test --locked
    cargo run --locked --example round_trip
    cargo build --locked --release --bin offset_worker

The example creates a random seed in memory, copies it to a receiver for demonstration, sends one message, authenticates and recovers it, and prints the resulting sequence counters. It does not write the seed to disk.

## Library usage

The caller must provision the same initial 32-byte seed to the sender and receiver over an authenticated, confidential channel. Each direction must use a different independently generated seed.

    use stateful_offset_protocol::{generate_seed, Receiver, Sender};

    let sender_seed = generate_seed()?;
    let mut receiver_seed = zeroize::Zeroizing::new([0u8; 32]);
    receiver_seed.copy_from_slice(&sender_seed[..]);

    let mut sender = Sender::new(sender_seed);
    let mut receiver = Receiver::new(receiver_seed);

    let packet = sender.seal(b"message")?;
    let plaintext = receiver.open(&packet)?;

    assert_eq!(&plaintext[..], b"message");

The example above copies a seed only to demonstrate local round-trip behavior. In a real system, provision it to the remote endpoint using an established secure provisioning mechanism.

For direct library callers, use Sender::new_locked or Receiver::new_locked. The worker uses new_locked_from_reader, which allocates and locks the state page before reading the 32 seed bytes directly into that page. These constructors fail closed if the operating system refuses to lock memory.

## Hardened worker process

The worker keeps one direction's state inside a dedicated process. It reads the initial seed as exactly 32 raw bytes from standard input, never from command-line arguments or environment variables. The process acknowledges successful initialization with the four bytes RDY1.

Build it with:

    cargo build --release --bin offset_worker

Launch one process for the sending direction and another for the receiving direction. The parent process must provision each worker with the matching direction seed through a protected inherited pipe. Do not pass the seed in a command line, environment variable, log, or ordinary file.

On Windows, the worker enables process mitigation policies for dynamic-code prohibition, extension-point disabling, and blocking remote or low-integrity image loads. On Linux, it sets PR_SET_DUMPABLE to zero. Both platforms require the state buffer to be successfully memory-locked before the worker reports ready. The worker exits if hardening or state locking fails.

### Worker input framing

After the initial 32-byte seed and RDY1 response, send commands over the worker's standard-input pipe:

| Command | Layout | Meaning |
|---|---|---|
| Seal | 0x01 || length_u32_be || plaintext | Sender only |
| Open | 0x02 || length_u32_be || packet | Receiver only |
| Shutdown | 0xFF | Stop the worker |

The worker responds on standard output with:

| Response | Layout | Meaning |
|---|---|---|
| Success | 0x80 || length_u32_be || payload | Packet for seal; plaintext for open |
| Error | 0x81 || 0x00000000 | Generic failure; state is not advanced on failed open |

Standard output is a binary protocol channel. Do not redirect it to a text log. Standard error contains generic startup or process errors and must not be configured to include secrets.

The worker is a hardened process baseline, not a hardware enclave. Run it under a restricted OS account or sandbox, limit who can access its pipes and process handles, and apply platform-specific access-control and job/container policies appropriate to the threat model.

## Sender behavior

1. Reject a message larger than 1 MiB or an exhausted sequence counter.
2. Derive the AES-256-GCM key and XOR offset from the current state using distinct HKDF info labels.
3. XOR the input into a mutable intermediate buffer.
4. Encrypt the intermediate buffer with AES-256-GCM.
5. Include the packet header as AEAD associated data.
6. Zeroize caller-owned intermediate secret buffers.
7. Replace the old state with SHA-256(old_state), explicitly wiping the old state first.
8. Return the packet.

## Receiver behavior

1. Check packet bounds, magic, and expected sequence.
2. Derive the AEAD key from the current state.
3. Authenticate and decrypt the packet.
4. Move the decrypted allocation into a zeroizing mutable buffer.
5. Derive the matching XOR offset and recover the message in place.
6. Zeroize the offset buffer.
7. Advance the state only after successful authentication and recovery.
8. Return plaintext in a zeroizing buffer. It is wiped when that buffer is dropped.

## Packet format

All integer fields are big-endian.

| Field | Size | Description |
|---|---:|---|
| Magic | 4 bytes | ASCII SOF1 |
| Sequence | 8 bytes | Message sequence number |
| Nonce | 12 bytes | Fresh AES-GCM nonce |
| Ciphertext | Variable | AEAD ciphertext followed by the 16-byte tag |

The complete 24-byte header is authenticated as AES-GCM associated data. The nonce is also supplied to AES-GCM as its nonce parameter.

## Reliability and synchronization

The protocol uses strict in-order delivery. A receiver accepts only the exact next sequence number. A rejected packet does not advance receiver state.

The sender advances immediately after successfully producing a packet. If transport delivery is uncertain, retain and retransmit the exact packet bytes. Do not call seal again to recreate a retransmission: doing so advances the sender again and produces a different packet.

This library does not implement acknowledgements, retransmission storage, crash recovery, or state persistence. Use an ordered reliable transport or add a carefully designed stop-and-wait transport layer. A lost packet can otherwise desynchronize the peers.

## Security notes

- A later hash-chain state does not directly reveal earlier states, assuming SHA-256 preimage resistance.
- Compromise of the current state exposes future states because the chain can be advanced forward. This design does not provide post-compromise recovery.
- Initial-state compromise exposes the entire future chain.
- The XOR offset is derived independently from the AEAD key using HKDF labels. It is part of the requested construction; the AEAD layer already provides confidentiality and integrity, so the additional XOR layer should not be assumed to increase security.
- A fresh random 96-bit nonce is generated for every message. The message key also changes with the state.
- Strict sequence checking rejects replays but does not tolerate out-of-order delivery.
- zeroize wipes buffers owned by this crate, but cannot promise erasure of all copies in CPU registers, compiler-generated temporaries, cryptographic-library internals, operating-system paging, or hardware caches.
- The caller's borrowed plaintext input to seal is not wiped by this library. If the caller owns a mutable plaintext buffer, it must wipe that buffer after use.
- The worker locks the 32-byte long-lived state page and applies OS process mitigations, but does not prevent an administrator, kernel debugger, DMA-capable device, or sufficiently privileged memory scraper from reading process memory.
- The worker's standard-input and standard-output pipes are part of the endpoint trust boundary.
- The project does not implement a hardware enclave, secure boot, or secure state persistence.

Read SECURITY.md before adapting the prototype for deployment.


## Remote setup

The remote_tls module adds mutual TLS 1.3 with ML-DSA-65 certificates, a separately pinned offline root, exact peer-certificate pins, X25519MLKEM768-only key exchange, TLS_AES_256_GCM_SHA384-only transport encryption, and directional seeds derived from the TLS exporter. The bootstrap fails closed if any certificate, pin, protocol, ALPN, or key-exchange check fails.

Start with REMOTE_SETUP.md for the certificate ceremony and client/server examples. The offline root private key must never be installed on either endpoint. The root certificate and peer leaf fingerprints must be provisioned independently of the network.

The remote module raises the minimum Rust version to 1.88. The local environment used for verification was Rust 1.88.



Project additions: src/remote_tls.rs provides the authenticated TLS bootstrap; scripts/ contains the offline root and endpoint CSR/certificate workflow; tests/fixtures/rsa-root.der is a public negative-test certificate fixture. See REMOTE_SETUP.md for deployment steps.

