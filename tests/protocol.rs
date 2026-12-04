use stateful_offset_protocol::{generate_seed, ProtocolError, Receiver, Sender, MAX_MESSAGE_SIZE};
use zeroize::Zeroizing;

fn paired_endpoints(seed_byte: u8) -> (Sender, Receiver) {
    let sender_seed = Zeroizing::new([seed_byte; 32]);
    let mut receiver_seed = Zeroizing::new([0u8; 32]);
    receiver_seed.copy_from_slice(&sender_seed[..]);

    (Sender::new(sender_seed), Receiver::new(receiver_seed))
}

#[test]
fn multiple_messages_round_trip_and_ratchet() {
    let (mut sender, mut receiver) = paired_endpoints(0x42);

    for (index, message) in [
        b"first message".as_slice(),
        b"second message".as_slice(),
        b"third message".as_slice(),
    ]
    .iter()
    .enumerate()
    {
        let packet = sender.seal(message).expect("seal");
        let plaintext = receiver.open(&packet).expect("open");

        assert_eq!(&plaintext[..], *message);
        assert_eq!(sender.next_sequence(), (index + 1) as u64);
        assert_eq!(receiver.next_sequence(), (index + 1) as u64);
    }
}

#[test]
fn altered_ciphertext_is_rejected_without_advancing_receiver() {
    let (mut sender, mut receiver) = paired_endpoints(0x22);
    let packet = sender.seal(b"authenticated payload").expect("seal");

    let mut altered = packet.clone();
    let last = altered.len() - 1;
    altered[last] ^= 0x80;

    assert_eq!(
        receiver.open(&altered).unwrap_err(),
        ProtocolError::Authentication
    );
    assert_eq!(receiver.next_sequence(), 0);

    let plaintext = receiver
        .open(&packet)
        .expect("original packet remains valid");
    assert_eq!(&plaintext[..], b"authenticated payload");
    assert_eq!(receiver.next_sequence(), 1);
}

#[test]
fn replay_is_rejected() {
    let (mut sender, mut receiver) = paired_endpoints(0x77);
    let packet = sender.seal(b"once").expect("seal");

    let plaintext = receiver.open(&packet).expect("first open");
    assert_eq!(&plaintext[..], b"once");
    drop(plaintext);

    assert_eq!(receiver.open(&packet).unwrap_err(), ProtocolError::Sequence);
}

#[test]
fn wrong_seed_fails_authentication() {
    let mut sender = Sender::new(Zeroizing::new([0x10; 32]));
    let mut receiver = Receiver::new(Zeroizing::new([0x11; 32]));

    let packet = sender.seal(b"wrong key test").expect("seal");
    assert_eq!(
        receiver.open(&packet).unwrap_err(),
        ProtocolError::Authentication
    );
    assert_eq!(receiver.next_sequence(), 0);
}

#[test]
fn malformed_packets_are_rejected() {
    let mut receiver = Receiver::new(Zeroizing::new([0x33; 32]));

    assert_eq!(
        receiver.open(b"too short").unwrap_err(),
        ProtocolError::InvalidPacket
    );

    let mut bad_magic = vec![0u8; 4 + 8 + 12 + 16];
    bad_magic[0..4].copy_from_slice(b"NOPE");

    assert_eq!(
        receiver.open(&bad_magic).unwrap_err(),
        ProtocolError::InvalidPacket
    );
}

#[test]
fn oversize_messages_are_rejected() {
    let mut sender = Sender::new(Zeroizing::new([0x55; 32]));
    let message = vec![0u8; MAX_MESSAGE_SIZE + 1];

    assert_eq!(
        sender.seal(&message).unwrap_err(),
        ProtocolError::MessageTooLarge
    );
    assert_eq!(sender.next_sequence(), 0);
}

#[test]
fn generated_seed_is_256_bits_and_nonconstant() {
    let first = generate_seed().expect("system entropy");
    let second = generate_seed().expect("system entropy");

    assert_eq!(first.len(), 32);
    assert_eq!(second.len(), 32);
    assert_ne!(&first[..], &second[..]);
}
