#![cfg(any(windows, target_os = "linux"))]

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use stateful_offset_protocol::generate_seed;
use zeroize::Zeroizing;

const OK: u8 = 0x80;
const SEAL: u8 = 0x01;
const OPEN: u8 = 0x02;
const SHUTDOWN: u8 = 0xFF;

struct Worker {
    child: Child,
    input: ChildStdin,
    output: ChildStdout,
}

impl Worker {
    fn start(role: &str, seed: &[u8; 32]) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_offset_worker"))
            .arg(role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start hardened worker");

        let mut input = child.stdin.take().expect("worker stdin");
        let mut output = child.stdout.take().expect("worker stdout");

        input.write_all(seed).expect("provision seed over pipe");
        input.flush().expect("flush seed");

        let mut ready = [0u8; 4];
        output.read_exact(&mut ready).expect("worker ready frame");
        assert_eq!(&ready, b"RDY1");

        Self {
            child,
            input,
            output,
        }
    }

    fn request(&mut self, opcode: u8, payload: &[u8]) -> Zeroizing<Vec<u8>> {
        let length = u32::try_from(payload.len()).expect("test payload length");
        self.input.write_all(&[opcode]).expect("write opcode");
        self.input
            .write_all(&length.to_be_bytes())
            .expect("write length");
        self.input.write_all(payload).expect("write payload");
        self.input.flush().expect("flush request");

        let mut status = [0u8; 1];
        self.output
            .read_exact(&mut status)
            .expect("read response status");
        assert_eq!(status[0], OK);

        let mut length_bytes = [0u8; 4];
        self.output
            .read_exact(&mut length_bytes)
            .expect("read response length");
        let length = u32::from_be_bytes(length_bytes) as usize;

        let mut response = Zeroizing::new(vec![0u8; length]);
        self.output
            .read_exact(&mut response)
            .expect("read response body");
        response
    }

    fn stop(mut self) {
        self.input.write_all(&[SHUTDOWN]).expect("send shutdown");
        self.input.flush().expect("flush shutdown");
        drop(self.input);
        let status = self.child.wait().expect("wait for worker");
        assert!(status.success());
    }
}

#[test]
fn isolated_sender_and_receiver_workers_round_trip() {
    let seed = generate_seed().expect("fresh seed");
    let message = b"worker process round trip";

    let mut sender = Worker::start("sender", &seed);
    let mut receiver = Worker::start("receiver", &seed);

    let packet = sender.request(SEAL, message);
    let plaintext = receiver.request(OPEN, &packet);

    assert_eq!(&plaintext[..], message);

    sender.stop();
    receiver.stop();
}
