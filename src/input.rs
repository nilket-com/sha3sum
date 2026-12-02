use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};

use sha3sum::{Algorithm, Hasher, hex_lower};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
	#[default]
	Text,
	Binary,
	Universal,
	Bits,
}

impl Mode {
	pub fn marker(self) -> u8 {
		match self {
			Self::Text => b' ',
			Self::Binary => b'*',
			Self::Universal => b'U',
			Self::Bits => b'^',
		}
	}

	pub fn from_marker(marker: u8) -> Option<Self> {
		match marker {
			b' ' => Some(Self::Text),
			b'*' => Some(Self::Binary),
			b'U' => Some(Self::Universal),
			b'^' => Some(Self::Bits),
			_ => None,
		}
	}
}

pub const BUFFER_SIZE: usize = 256 * 1024;

pub fn hash_path(
	path: &OsStr,
	algorithm: Algorithm,
	mode: Mode,
	buf: &mut [u8],
) -> io::Result<String> {
	if path == "-" {
		digest(&mut io::stdin().lock(), Hasher::new(algorithm), mode, buf)
	} else {
		digest(&mut File::open(path)?, Hasher::new(algorithm), mode, buf)
	}
}

pub fn digest(
	input: &mut dyn Read,
	mut hash: Hasher,
	mode: Mode,
	buf: &mut [u8],
) -> io::Result<String> {
	let mut previous_cr = false;
	loop {
		let len = match input.read(buf) {
			Ok(0) => break,
			Ok(n) => n,
			Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
			Err(e) => return Err(e),
		};
		match mode {
			Mode::Binary | Mode::Text => hash.update(&buf[..len]),
			Mode::Bits => hash.update_bits_ascii(&buf[..len]),
			Mode::Universal => {
				// Normalize in place, carrying a CR across read boundaries.
				let mut out = 0;
				for i in 0..len {
					let byte = buf[i];
					if byte != b'\n' || !previous_cr {
						buf[out] = if byte == b'\r' { b'\n' } else { byte };
						out += 1;
					}
					previous_cr = byte == b'\r';
				}
				hash.update(&buf[..out]);
			}
		}
	}
	Ok(hex_lower(&hash.finalize()))
}
