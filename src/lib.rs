//! Stateful forward-secure offset protocol prototype.
//!
//! Each direction must use its own independently provisioned 256-bit seed.
//! The library keeps the active state in a zeroizing mutable buffer and
//! advances it after each successfully sealed or opened message.
//!
//! This is a protocol prototype, not a reviewed or certified cryptographic
//! construction. See README.md and SECURITY.md before deployment.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 4] = b"SOF1";
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + 8 + NONCE_LEN;
const TAG_LEN: usize = 16;

/// Maximum message size accepted by the protocol implementation (1 MiB).
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

const HKDF_SALT: &[u8] = b"stateful-offset-protocol-v1";
const DOMAIN: &[u8] = b"stateful-offset-v1/";

/// Errors returned by the protocol implementation.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("packet is malformed")]
    InvalidPacket,

    #[error("packet sequence does not match receiver state")]
    Sequence,

    #[error("sequence counter exhausted")]
    SequenceExhausted,

    #[error("message exceeds the configured maximum")]
    MessageTooLarge,

    #[error("key derivation failed")]
    Kdf,

    #[error("packet authentication failed")]
    Authentication,

    #[error("operating-system random generator failed")]
    Entropy,

    #[error("operating-system memory locking failed")]
    MemoryLockFailed,

    #[error("initial state provisioning failed")]
    Provisioning,
}

/// Generate a fresh 256-bit state seed.
///
/// Provision the returned seed to the sender and receiver over an
/// authenticated, confidential channel. Do not log it or store it in source
/// control. The caller is responsible for secure provisioning.
pub fn generate_seed() -> Result<Zeroizing<[u8; 32]>, ProtocolError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut seed[..]).map_err(|_| ProtocolError::Entropy)?;
    Ok(seed)
}

/// Platform memory-locking primitives used by hardened worker mode.
#[cfg(windows)]
mod memory_lock {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn VirtualLock(address: *const c_void, size: usize) -> i32;
        fn VirtualUnlock(address: *const c_void, size: usize) -> i32;
    }

    pub fn lock(address: *const u8, size: usize) -> bool {
        unsafe { VirtualLock(address.cast(), size) != 0 }
    }

    pub fn unlock(address: *const u8, size: usize) -> bool {
        unsafe { VirtualUnlock(address.cast(), size) != 0 }
    }
}

#[cfg(unix)]
mod memory_lock {
    use std::ffi::c_void;

    extern "C" {
        fn mlock(address: *const c_void, size: usize) -> i32;
        fn munlock(address: *const c_void, size: usize) -> i32;
    }

    pub fn lock(address: *const u8, size: usize) -> bool {
        unsafe { mlock(address.cast(), size) == 0 }
    }

    pub fn unlock(address: *const u8, size: usize) -> bool {
        unsafe { munlock(address.cast(), size) == 0 }
    }
}

#[cfg(not(any(windows, unix)))]
mod memory_lock {
    pub fn lock(_address: *const u8, _size: usize) -> bool {
        false
    }

    pub fn unlock(_address: *const u8, _size: usize) -> bool {
        false
    }
}

/// Secret state allocated at a stable heap address so its bytes can be
/// locked in physical memory for the lifetime of a hardened worker.
struct SecretState {
    bytes: Zeroizing<[u8; 32]>,
    locked: bool,
}

impl SecretState {
    fn new(seed: Zeroizing<[u8; 32]>) -> Self {
        Self {
            bytes: seed,
            locked: false,
        }
    }

    fn empty_locked() -> Result<Box<Self>, ProtocolError> {
        let mut secret = Box::new(Self {
            bytes: Zeroizing::new([0u8; 32]),
            locked: false,
        });
        if !memory_lock::lock(secret.bytes.as_ptr(), 32) {
            return Err(ProtocolError::MemoryLockFailed);
        }
        secret.locked = true;
        Ok(secret)
    }

    fn new_locked(seed: Zeroizing<[u8; 32]>) -> Result<Box<Self>, ProtocolError> {
        let mut secret = Self::empty_locked()?;
        secret.bytes.copy_from_slice(&seed[..]);
        Ok(secret)
    }

    fn read_locked<R: std::io::Read>(reader: &mut R) -> Result<Box<Self>, ProtocolError> {
        let mut secret = Self::empty_locked()?;
        reader
            .read_exact(&mut secret.bytes[..])
            .map_err(|_| ProtocolError::Provisioning)?;
        Ok(secret)
    }

    fn bytes_ref(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl Drop for SecretState {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            let _ = memory_lock::unlock(self.bytes.as_ptr(), 32);
            self.locked = false;
        }
    }
}

/// Derive bytes from one message state using HKDF-SHA256.
///
/// Each 32-byte output block has a distinct block index in its HKDF info.
/// The label separates AEAD-key material from the XOR offset stream.
fn derive_bytes(
    state: &[u8; 32],
    sequence: u64,
    label: &[u8],
    output: &mut [u8],
) -> Result<(), ProtocolError> {
    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), state);

    for (block_index, chunk) in output.chunks_mut(32).enumerate() {
        let block_index = u64::try_from(block_index).map_err(|_| ProtocolError::Kdf)?;

        let mut info = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + label.len() + 16));
        info.extend_from_slice(DOMAIN);
        info.extend_from_slice(label);
        info.extend_from_slice(&sequence.to_be_bytes());
        info.extend_from_slice(&block_index.to_be_bytes());

        let mut block = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut block[..])
            .map_err(|_| ProtocolError::Kdf)?;

        chunk.copy_from_slice(&block[..chunk.len()]);
    }

    Ok(())
}

/// Replace the current state with SHA-256(current_state), wiping the old
/// state before installing the new value.
fn advance_state(state: &mut Zeroizing<[u8; 32]>, sequence: &mut u64) {
    let mut digest = Sha256::digest(&state[..]);
    let mut next = Zeroizing::new([0u8; 32]);
    next.copy_from_slice(&digest);

    // Explicitly erase the previous state before installing its successor.
    state.zeroize();
    state.copy_from_slice(&next[..]);

    next.zeroize();
    digest.zeroize();

    // Callers reject u64::MAX before reaching this function.
    *sequence += 1;
}

/// Stateful message sender.
///
/// Do not clone or share a sender between concurrent tasks. Serialize access
/// to each direction's state chain.
pub struct Sender {
    state: Box<SecretState>,
    sequence: u64,
}

impl Sender {
    /// Construct a sender from a pre-provisioned 256-bit state.
    pub fn new(seed: Zeroizing<[u8; 32]>) -> Self {
        Self {
            state: Box::new(SecretState::new(seed)),
            sequence: 0,
        }
    }

    /// Construct a sender and require its state page to be memory-locked.
    pub fn new_locked(seed: Zeroizing<[u8; 32]>) -> Result<Self, ProtocolError> {
        Ok(Self {
            state: SecretState::new_locked(seed)?,
            sequence: 0,
        })
    }

    /// Construct a sender by reading exactly 32 raw seed bytes directly into
    /// its locked state buffer.
    pub fn new_locked_from_reader<R: std::io::Read>(reader: &mut R) -> Result<Self, ProtocolError> {
        Ok(Self {
            state: SecretState::read_locked(reader)?,
            sequence: 0,
        })
    }

    /// Whether the sender's state page is currently memory-locked.
    pub fn is_memory_locked(&self) -> bool {
        self.state.locked
    }

    /// Return the next sequence number (not secret).
    pub fn next_sequence(&self) -> u64 {
        self.sequence
    }

    /// XOR the message with an HKDF-derived offset and encrypt the result
    /// with AES-256-GCM.
    ///
    /// Packet format:
    /// magic[4] || sequence_be[8] || nonce[12] || ciphertext_and_tag.
    ///
    /// On success, the sender advances its state exactly once. Retain and
    /// retransmit the exact returned packet if transport delivery is uncertain;
    /// do not call seal again to recreate a retransmission.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, ProtocolError> {
        if self.sequence == u64::MAX {
            return Err(ProtocolError::SequenceExhausted);
        }
        if plaintext.len() > MAX_MESSAGE_SIZE {
            return Err(ProtocolError::MessageTooLarge);
        }

        let packet_capacity = HEADER_LEN
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(TAG_LEN))
            .ok_or(ProtocolError::MessageTooLarge)?;

        let mut aead_key = Zeroizing::new([0u8; 32]);
        derive_bytes(
            self.state.bytes_ref(),
            self.sequence,
            b"aead-key",
            &mut aead_key[..],
        )?;

        let mut offset = Zeroizing::new(vec![0u8; plaintext.len()]);
        derive_bytes(
            self.state.bytes_ref(),
            self.sequence,
            b"xor-offset",
            &mut offset[..],
        )?;

        // The intermediate message buffer is mutable and zeroized on drop.
        let mut inner = Zeroizing::new(plaintext.to_vec());
        for (byte, mask) in inner.iter_mut().zip(offset.iter()) {
            *byte ^= *mask;
        }

        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| ProtocolError::Entropy)?;

        let cipher = Aes256Gcm::new_from_slice(&aead_key[..]).map_err(|_| ProtocolError::Kdf)?;

        let mut packet = Vec::with_capacity(packet_capacity);
        packet.extend_from_slice(MAGIC);
        packet.extend_from_slice(&self.sequence.to_be_bytes());
        packet.extend_from_slice(&nonce);

        let encrypted = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &inner[..],
                    aad: &packet[..HEADER_LEN],
                },
            )
            .map_err(|_| ProtocolError::Authentication)?;

        drop(cipher);
        packet.extend_from_slice(&encrypted);

        // Release and wipe intermediate secret buffers before ratcheting.
        drop(inner);
        drop(offset);
        drop(aead_key);

        advance_state(&mut self.state.bytes, &mut self.sequence);
        Ok(packet)
    }
}

/// Stateful message receiver.
///
/// A receiver accepts only the exact next sequence number. This provides
/// replay rejection but requires ordered delivery within each direction.
pub struct Receiver {
    state: Box<SecretState>,
    sequence: u64,
}

impl Receiver {
    /// Construct a receiver from the matching pre-provisioned 256-bit state.
    pub fn new(seed: Zeroizing<[u8; 32]>) -> Self {
        Self {
            state: Box::new(SecretState::new(seed)),
            sequence: 0,
        }
    }

    /// Construct a receiver and require its state page to be memory-locked.
    pub fn new_locked(seed: Zeroizing<[u8; 32]>) -> Result<Self, ProtocolError> {
        Ok(Self {
            state: SecretState::new_locked(seed)?,
            sequence: 0,
        })
    }

    /// Construct a receiver by reading exactly 32 raw seed bytes directly
    /// into its locked state buffer.
    pub fn new_locked_from_reader<R: std::io::Read>(reader: &mut R) -> Result<Self, ProtocolError> {
        Ok(Self {
            state: SecretState::read_locked(reader)?,
            sequence: 0,
        })
    }

    /// Whether the receiver's state page is currently memory-locked.
    pub fn is_memory_locked(&self) -> bool {
        self.state.locked
    }

    /// Return the next expected sequence number (not secret).
    pub fn next_sequence(&self) -> u64 {
        self.sequence
    }

    /// Authenticate/decrypt a packet, reverse the XOR offset, and ratchet
    /// state after successful authentication and recovery.
    ///
    /// The returned plaintext is held in a zeroizing mutable buffer. It is
    /// erased when the returned value is dropped.
    pub fn open(&mut self, packet: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        if self.sequence == u64::MAX {
            return Err(ProtocolError::SequenceExhausted);
        }

        let max_packet_len = HEADER_LEN + MAX_MESSAGE_SIZE + TAG_LEN;
        if packet.len() < HEADER_LEN + TAG_LEN || packet.len() > max_packet_len {
            return Err(ProtocolError::InvalidPacket);
        }

        if &packet[..4] != MAGIC {
            return Err(ProtocolError::InvalidPacket);
        }

        let sequence_bytes: [u8; 8] = packet[4..12]
            .try_into()
            .map_err(|_| ProtocolError::InvalidPacket)?;
        let packet_sequence = u64::from_be_bytes(sequence_bytes);

        if packet_sequence != self.sequence {
            return Err(ProtocolError::Sequence);
        }

        let nonce = &packet[12..HEADER_LEN];
        let header = &packet[..HEADER_LEN];

        let mut aead_key = Zeroizing::new([0u8; 32]);
        derive_bytes(
            self.state.bytes_ref(),
            self.sequence,
            b"aead-key",
            &mut aead_key[..],
        )?;

        let cipher = Aes256Gcm::new_from_slice(&aead_key[..]).map_err(|_| ProtocolError::Kdf)?;

        let decrypted = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: &packet[HEADER_LEN..],
                    aad: header,
                },
            )
            .map_err(|_| ProtocolError::Authentication)?;

        drop(cipher);
        drop(aead_key);

        // Move the decrypted allocation directly into its zeroizing owner.
        let mut plaintext = Zeroizing::new(decrypted);

        let mut offset = Zeroizing::new(vec![0u8; plaintext.len()]);
        derive_bytes(
            self.state.bytes_ref(),
            self.sequence,
            b"xor-offset",
            &mut offset[..],
        )?;

        for (byte, mask) in plaintext.iter_mut().zip(offset.iter()) {
            *byte ^= *mask;
        }

        drop(offset);
        advance_state(&mut self.state.bytes, &mut self.sequence);

        Ok(plaintext)
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn state_advancement_is_one_way_in_the_expected_direction() {
        let seed = Zeroizing::new([0xA5u8; 32]);
        let mut state = Zeroizing::new([0u8; 32]);
        state.copy_from_slice(&seed[..]);

        let expected = Sha256::digest(&seed[..]);
        let mut sequence = 0;

        advance_state(&mut state, &mut sequence);

        assert_eq!(&state[..], expected.as_slice());
        assert_eq!(sequence, 1);
    }

    #[test]
    fn empty_message_is_supported() {
        let seed = Zeroizing::new([0x31u8; 32]);
        let mut seed2 = Zeroizing::new([0u8; 32]);
        seed2.copy_from_slice(&seed[..]);

        let mut sender = Sender::new(seed);
        let mut receiver = Receiver::new(seed2);

        let packet = sender.seal(b"").expect("seal empty message");
        let plaintext = receiver.open(&packet).expect("open empty message");

        assert!(plaintext.is_empty());
        assert_eq!(sender.next_sequence(), 1);
        assert_eq!(receiver.next_sequence(), 1);
    }
}

/// Authenticated post-quantum remote TLS bootstrap.
pub mod remote_tls;
