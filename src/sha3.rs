//! The FIPS 202 sponge: SHA3-224/256/384/512 and SHAKE128/256.

use crate::keccak;

/// The largest rate in bytes (SHAKE128).
const MAX_RATE: usize = 168;

/// A SHA-3 family function, with `sha3sum.perl`'s defaults for SHAKE output.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
	Sha3_224,
	Sha3_256,
	Sha3_384,
	Sha3_512,
	Shake128,
	Shake256,
}

impl Algorithm {
	pub const ALL: [Algorithm; 6] = [
		Algorithm::Sha3_224,
		Algorithm::Sha3_256,
		Algorithm::Sha3_384,
		Algorithm::Sha3_512,
		Algorithm::Shake128,
		Algorithm::Shake256,
	];

	/// `sha3sum -a N`: 224, 256, 384, 512, 128000 (SHAKE128), 256000 (SHAKE256).
	pub fn from_perl_bits(n: u32) -> Option<Self> {
		Some(match n {
			224 => Self::Sha3_224,
			256 => Self::Sha3_256,
			384 => Self::Sha3_384,
			512 => Self::Sha3_512,
			128000 => Self::Shake128,
			256000 => Self::Shake256,
			_ => return None,
		})
	}

	/// The inverse of [`Algorithm::from_perl_bits`].
	pub fn perl_bits(self) -> u32 {
		match self {
			Self::Sha3_224 => 224,
			Self::Sha3_256 => 256,
			Self::Sha3_384 => 384,
			Self::Sha3_512 => 512,
			Self::Shake128 => 128000,
			Self::Shake256 => 256000,
		}
	}

	/// The algorithm whose default output is `n` hex digits, as check mode
	/// infers it: 56, 64, 96, 128, 336 (SHAKE128) or 272 (SHAKE256).
	pub fn from_hex_len(n: usize) -> Option<Self> {
		Self::ALL.into_iter().find(|a| 2 * a.output_len() == n)
	}

	/// Parses a BSD-style tag such as `SHA3-256` or `SHAKE128`.
	pub fn from_tag(s: &str) -> Option<Self> {
		Self::ALL.into_iter().find(|a| a.tag() == s)
	}

	/// The BSD-style (`--tag`) name.
	pub fn tag(self) -> &'static str {
		match self {
			Self::Sha3_224 => "SHA3-224",
			Self::Sha3_256 => "SHA3-256",
			Self::Sha3_384 => "SHA3-384",
			Self::Sha3_512 => "SHA3-512",
			Self::Shake128 => "SHAKE128",
			Self::Shake256 => "SHAKE256",
		}
	}

	/// Default output length in bytes. For SHAKE this is one full rate block
	/// (168 and 136 bytes), as `sha3sum.perl` prints.
	pub fn output_len(self) -> usize {
		match self {
			Self::Sha3_224 => 28,
			Self::Sha3_256 => 32,
			Self::Sha3_384 => 48,
			Self::Sha3_512 => 64,
			Self::Shake128 => 168,
			Self::Shake256 => 136,
		}
	}

	/// Sponge rate in bytes.
	pub fn rate(self) -> usize {
		match self {
			Self::Sha3_224 => 144,
			Self::Sha3_256 => 136,
			Self::Sha3_384 => 104,
			Self::Sha3_512 => 72,
			Self::Shake128 => 168,
			Self::Shake256 => 136,
		}
	}

	/// Whether the output length is free (SHAKE).
	pub fn is_xof(self) -> bool {
		matches!(self, Self::Shake128 | Self::Shake256)
	}

	/// Domain separation bits appended to the message, first bit lowest:
	/// `01` for SHA-3, `1111` for SHAKE (FIPS 202 section 6).
	fn suffix(self) -> (u16, u32) {
		if self.is_xof() {
			(0b1111, 4)
		} else {
			(0b10, 2)
		}
	}
}

/// A streaming SHA-3 / SHAKE computation.
#[derive(Clone)]
pub struct Hasher {
	state: [u64; 25],
	buf: [u8; MAX_RATE],
	buf_len: usize,
	rate: usize,
	alg: Algorithm,
	/// Bits mode: up to 7 bits not yet forming a byte, first bit highest.
	bit_acc: u8,
	bit_count: u8,
}

impl Hasher {
	pub fn new(alg: Algorithm) -> Self {
		Self {
			state: [0; 25],
			buf: [0; MAX_RATE],
			buf_len: 0,
			rate: alg.rate(),
			alg,
			bit_acc: 0,
			bit_count: 0,
		}
	}

	/// A hasher that has absorbed whole blocks into `state` and nothing else.
	pub(crate) fn from_state(alg: Algorithm, state: [u64; 25]) -> Self {
		Self {
			state,
			..Self::new(alg)
		}
	}

	pub fn algorithm(&self) -> Algorithm {
		self.alg
	}

	/// Absorbs `data`. Whole blocks are absorbed straight from `data`;
	/// only a partial block is copied.
	///
	/// Panics if [`Hasher::update_bits_ascii`] has left bits that do not
	/// fill a byte: byte input cannot follow them.
	pub fn update(&mut self, mut data: &[u8]) {
		assert_eq!(
			self.bit_count, 0,
			"Hasher::update after update_bits_ascii left a partial byte"
		);
		let rate = self.rate;
		if self.buf_len > 0 {
			let take = (rate - self.buf_len).min(data.len());
			self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
			self.buf_len += take;
			data = &data[take..];
			if self.buf_len < rate {
				return;
			}
			keccak::absorb(&mut self.state, rate, &self.buf[..rate]);
			self.buf_len = 0;
		}
		let used = keccak::absorb(&mut self.state, rate, data);
		let rest = &data[used..];
		self.buf[..rest.len()].copy_from_slice(rest);
		self.buf_len = rest.len();
	}

	/// `sha3sum -0`: every b'0' or b'1' in `text` is one message bit, and all
	/// other bytes are ignored. Bits are packed into bytes most significant
	/// bit first, as `Digest::SHA3::add_bits` does; a final partial byte is
	/// the integer its bits spell, first bit highest, in the low bits of the
	/// last Keccak byte (pinned against Digest::SHA3 1.05). Safe to call
	/// repeatedly on consecutive chunks; see [`Hasher::update`] on mixing.
	pub fn update_bits_ascii(&mut self, text: &[u8]) {
		let mut out = [0u8; 256];
		let mut n = 0;
		let (mut acc, mut count) = (self.bit_acc, self.bit_count);
		for &c in text {
			let bit = match c {
				b'0' => 0,
				b'1' => 1,
				_ => continue,
			};
			acc = (acc << 1) | bit;
			count += 1;
			if count == 8 {
				out[n] = acc;
				n += 1;
				acc = 0;
				count = 0;
				if n == out.len() {
					self.bit_count = 0;
					self.update(&out);
					n = 0;
				}
			}
		}
		self.bit_count = 0;
		self.update(&out[..n]);
		self.bit_acc = acc;
		self.bit_count = count;
	}

	/// The bits-mode remainder as Keccak message bits: (value, count).
	fn tail_bits(&self) -> (u16, u32) {
		(u16::from(self.bit_acc), u32::from(self.bit_count))
	}

	/// Appends the trailing message bits, the domain suffix and pad10*1, then
	/// absorbs the final block(s).
	fn pad(&mut self) {
		let rate = self.rate;
		let (tail, tail_n) = self.tail_bits();
		let (suffix, suffix_n) = self.alg.suffix();
		// message tail || domain suffix || first padding bit
		let bits = tail | (suffix << tail_n) | (1 << (tail_n + suffix_n));
		let count = tail_n + suffix_n + 1;

		self.buf[self.buf_len..].fill(0);
		let mut pos = self.buf_len * 8;
		for i in 0..count {
			if (bits >> i) & 1 == 1 {
				self.buf[pos / 8] |= 1 << (pos % 8);
			}
			pos += 1;
			if pos == rate * 8 {
				keccak::absorb(&mut self.state, rate, &self.buf[..rate]);
				self.buf.fill(0);
				pos = 0;
			}
		}
		// last padding bit
		self.buf[rate - 1] |= 0x80;
		keccak::absorb(&mut self.state, rate, &self.buf[..rate]);
		self.buf_len = 0;
		self.bit_acc = 0;
		self.bit_count = 0;
	}

	/// Writes the digest into `out`. For SHAKE any length works; for SHA-3,
	/// `out.len()` must equal [`Algorithm::output_len`].
	pub fn finalize_into(mut self, out: &mut [u8]) {
		assert!(
			self.alg.is_xof() || out.len() == self.alg.output_len(),
			"{} produces exactly {} bytes",
			self.alg.tag(),
			self.alg.output_len()
		);
		self.pad();
		for (i, chunk) in out.chunks_mut(self.rate).enumerate() {
			if i > 0 {
				keccak::permute(&mut self.state);
			}
			for (lane, bytes) in self.state.iter().zip(chunk.chunks_mut(8)) {
				bytes.copy_from_slice(&lane.to_le_bytes()[..bytes.len()]);
			}
		}
	}

	/// The digest at its default length ([`Algorithm::output_len`]).
	pub fn finalize(self) -> Vec<u8> {
		let mut out = vec![0; self.alg.output_len()];
		self.finalize_into(&mut out);
		out
	}
}

/// Lowercase hexadecimal.
pub fn hex_lower(bytes: &[u8]) -> String {
	let mut s = String::with_capacity(2 * bytes.len());
	push_hex_lower(bytes, &mut s);
	s
}

/// Appends lowercase hexadecimal to `out`.
pub fn push_hex_lower(bytes: &[u8], out: &mut String) {
	const DIGITS: &[u8; 16] = b"0123456789abcdef";
	out.reserve(2 * bytes.len());
	for &b in bytes {
		out.push(DIGITS[usize::from(b >> 4)] as char);
		out.push(DIGITS[usize::from(b & 15)] as char);
	}
}

/// One-shot digest at the default length.
pub fn digest(alg: Algorithm, data: &[u8]) -> Vec<u8> {
	let mut h = Hasher::new(alg);
	h.update(data);
	h.finalize()
}
