use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

pub const MAX_TEXT: usize = 1024 * 1024;
pub const VERSION: &str = concat!("msh-remote/", env!("CARGO_PKG_VERSION"), "/2");
pub const MISSING: i32 = 90;
pub const INCOMPATIBLE: i32 = 91;
pub const UNPAIRED: i32 = 92;
const MAGIC: [u8; 4] = *b"MSH2";
type HmacSha256 = Hmac<Sha256>;
type Challenge = [u8; 16];

pub fn hex(data: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(data.len() * 2);
    for &byte in data {
        encoded.push(DIGITS[usize::from(byte >> 4)] as char);
        encoded.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
    encoded
}

pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut random = [0; N];
    getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
    Ok(random)
}

pub fn valid_id(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn identity(value: &[u8]) -> String {
    hex(&Sha256::digest(value)[..16])
}

pub fn socket_path(client: &str, session: &str) -> String {
    format!("/tmp/msh-{client}-{session}.sock")
}

fn mac(
    secret: &[u8; 32],
    session: &str,
    role: u8,
    requester: &Challenge,
    bridge: &Challenge,
) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(secret).expect("fixed-length HMAC key");
    mac.update(b"msh clipboard session 2:");
    mac.update(&[role]);
    mac.update(requester);
    mac.update(bridge);
    mac.update(session.as_bytes());
    mac
}

pub fn challenge_bridge(
    stream: &mut (impl Read + Write),
    secret: &[u8; 32],
    session: &str,
) -> io::Result<[u8; 32]> {
    let requester = random()?;
    stream.write_all(&requester)?;
    let mut bridge = [0; 16];
    let mut proof = [0; 32];
    stream.read_exact(&mut bridge)?;
    stream.read_exact(&mut proof)?;
    mac(secret, session, b'B', &requester, &bridge)
        .verify_slice(&proof)
        .map_err(|_| io::Error::other("clipboard bridge authentication failed"))?;
    Ok(mac(secret, session, b'R', &requester, &bridge)
        .finalize()
        .into_bytes()
        .into())
}

pub fn authenticate_request(
    stream: &mut (impl Read + Write),
    secret: &[u8; 32],
    session: &str,
) -> io::Result<bool> {
    let mut requester = [0; 16];
    stream.read_exact(&mut requester)?;
    let bridge = random()?;
    stream.write_all(&bridge)?;
    stream.write_all(
        &mac(secret, session, b'B', &requester, &bridge)
            .finalize()
            .into_bytes(),
    )?;
    let (proof, paste) = read_header(stream)?;
    mac(secret, session, b'R', &requester, &bridge)
        .verify_slice(&proof)
        .map_err(|_| io::Error::other("clipboard request belongs to a different session"))?;
    Ok(paste)
}

pub fn write_request(
    mut stream: impl Write,
    proof: &[u8; 32],
    paste: bool,
    bytes: &[u8],
) -> io::Result<()> {
    if bytes.len() > MAX_TEXT || paste && !bytes.is_empty() {
        return Err(io::Error::other("invalid clipboard payload length"));
    }
    stream.write_all(&MAGIC)?;
    stream.write_all(proof)?;
    stream.write_all(&[u8::from(paste)])?;
    write_body(stream, bytes)
}

fn read_header(mut stream: impl Read) -> io::Result<([u8; 32], bool)> {
    let mut header = [0; 37];
    stream.read_exact(&mut header)?;
    if header[..4] != MAGIC || header[36] > 1 {
        return Err(io::Error::other("invalid clipboard header"));
    }
    let proof = header[4..36].try_into().expect("fixed-length header");
    Ok((proof, header[36] != 0))
}

pub fn write_body(mut stream: impl Write, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() > MAX_TEXT {
        return Err(io::Error::other("clipboard text exceeds 1 MiB"));
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)
}

pub fn read_body(mut stream: impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_TEXT {
        return Err(io::Error::other("clipboard text exceeds 1 MiB"));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(bytes)
}
