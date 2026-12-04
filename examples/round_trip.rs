use stateful_offset_protocol::{generate_seed, Receiver, Sender};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Demonstration only: in a real deployment, provision the same random
    // seed to both peers through an authenticated, confidential channel.
    let sender_seed = generate_seed()?;
    let mut receiver_seed = zeroize::Zeroizing::new([0u8; 32]);
    receiver_seed.copy_from_slice(&sender_seed[..]);

    let mut sender = Sender::new(sender_seed);
    let mut receiver = Receiver::new(receiver_seed);

    let message = b"stateful forward-secure offset protocol demo";
    let packet = sender.seal(message)?;
    let recovered = receiver.open(&packet)?;

    assert_eq!(&recovered[..], message);

    println!("Round trip succeeded.");
    println!("Packet bytes: {}", packet.len());
    println!("Sender next sequence: {}", sender.next_sequence());
    println!("Receiver next sequence: {}", receiver.next_sequence());
    println!("Recovered message: {}", String::from_utf8_lossy(&recovered));

    Ok(())
}
