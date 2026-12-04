use std::io::{self, Read, Write};
use std::process;

use stateful_offset_protocol::{Receiver, Sender, MAX_MESSAGE_SIZE};
use zeroize::{Zeroize, Zeroizing};

const READY: &[u8; 4] = b"RDY1";
const STATUS_OK: u8 = 0x80;
const STATUS_ERROR: u8 = 0x81;
const OP_SEAL: u8 = 0x01;
const OP_OPEN: u8 = 0x02;
const OP_SHUTDOWN: u8 = 0xFF;
const HEADER_AND_TAG: usize = 4 + 8 + 12 + 16;

fn main() {
    if let Err(error) = run() {
        eprintln!("offset-worker: {error}");
        process::exit(1);
    }
}

fn run() -> io::Result<()> {
    apply_process_hardening()?;

    let role = std::env::args().nth(1).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "expected sender or receiver")
    })?;

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();

    // The seed is read as exactly 32 raw bytes, never as a command-line
    // argument, environment variable, or immutable text string.
    let mut seed = Zeroizing::new([0u8; 32]);
    input.read_exact(&mut seed[..])?;

    match role.as_str() {
        "sender" => {
            let mut sender = Sender::new_locked(seed).map_err(|_| {
                io::Error::new(io::ErrorKind::PermissionDenied, "state memory lock failed")
            })?;
            output.write_all(READY)?;
            output.flush()?;

            while let Some((op, mut payload)) = read_frame(&mut input, MAX_MESSAGE_SIZE)? {
                if op != OP_SEAL {
                    write_response(&mut output, STATUS_ERROR, &[])?;
                    continue;
                }

                match sender.seal(&payload) {
                    Ok(packet) => write_response(&mut output, STATUS_OK, &packet)?,
                    Err(_) => write_response(&mut output, STATUS_ERROR, &[])?,
                }

                payload.zeroize();
            }
        }
        "receiver" => {
            let mut receiver = Receiver::new_locked(seed).map_err(|_| {
                io::Error::new(io::ErrorKind::PermissionDenied, "state memory lock failed")
            })?;
            output.write_all(READY)?;
            output.flush()?;

            while let Some((op, payload)) =
                read_frame(&mut input, MAX_MESSAGE_SIZE + HEADER_AND_TAG)?
            {
                if op != OP_OPEN {
                    write_response(&mut output, STATUS_ERROR, &[])?;
                    continue;
                }

                match receiver.open(&payload) {
                    Ok(plaintext) => {
                        write_response(&mut output, STATUS_OK, &plaintext)?;
                        drop(plaintext);
                    }
                    Err(_) => write_response(&mut output, STATUS_ERROR, &[])?,
                }
            }
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "role must be sender or receiver",
            ));
        }
    }

    Ok(())
}

/// Read one command frame: opcode[1] || payload_length_be[4] || payload.
/// Shutdown is the single byte 0xFF and has no length field.
fn read_frame<R: Read>(
    input: &mut R,
    maximum: usize,
) -> io::Result<Option<(u8, Zeroizing<Vec<u8>>)>> {
    let mut opcode = [0u8; 1];
    if input.read(&mut opcode)? == 0 {
        return Ok(None);
    }
    if opcode[0] == OP_SHUTDOWN {
        return Ok(None);
    }

    let mut length_bytes = [0u8; 4];
    input.read_exact(&mut length_bytes)?;
    let length = u32::from_be_bytes(length_bytes) as usize;

    if length > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "worker frame exceeds maximum size",
        ));
    }

    let mut payload = Zeroizing::new(vec![0u8; length]);
    input.read_exact(&mut payload)?;
    Ok(Some((opcode[0], payload)))
}

/// Write status[1] || payload_length_be[4] || payload.
fn write_response<W: Write>(output: &mut W, status: u8, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response too large"))?;

    output.write_all(&[status])?;
    output.write_all(&length.to_be_bytes())?;
    output.write_all(payload)?;
    output.flush()
}

#[cfg(windows)]
fn apply_process_hardening() -> io::Result<()> {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn SetProcessMitigationPolicy(policy: i32, buffer: *const c_void, length: usize) -> i32;
    }

    fn set_policy(policy: i32, flags: u32) -> io::Result<()> {
        let result = unsafe {
            SetProcessMitigationPolicy(
                policy,
                (&flags as *const u32).cast(),
                std::mem::size_of::<u32>(),
            )
        };
        if result == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // PROCESS_MITIGATION_DYNAMIC_CODE_POLICY:
    // ProhibitDynamicCode = 1.
    set_policy(2, 0x0000_0001)?;

    // PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY:
    // DisableExtensionPoints = 1.
    set_policy(6, 0x0000_0001)?;

    // PROCESS_MITIGATION_IMAGE_LOAD_POLICY:
    // NoRemoteImages = 1; NoLowMandatoryLabelImages = 2.
    set_policy(10, 0x0000_0003)?;

    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_process_hardening() -> io::Result<()> {
    extern "C" {
        fn prctl(option: i32, ...) -> i32;
    }

    // PR_SET_DUMPABLE = 4; setting it to zero disables ordinary core dumps
    // and restricts ptrace-based inspection under Linux's dumpability rules.
    let result = unsafe { prctl(4, 0, 0, 0, 0) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn apply_process_hardening() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "worker hardening is implemented only for Windows and Linux",
    ))
}
