//! Four independent SHA-3 sponges advanced in lockstep, one per 64-bit slot
//! of AVX2 vectors. A single message cannot use this (a sponge is
//! sequential), but four files can: it does roughly twice the work per core
//! of the scalar code.
//!
//! The engine absorbs whole blocks only. A driver feeds each lane its own
//! input, hands a finished lane to the scalar [`Hasher`] (for the tail,
//! padding and squeezing) with [`Hasher4::take_lane`], and starts the next
//! input in that lane with [`Hasher4::reset_lane`].

use crate::{Algorithm, Hasher};

/// Four interleaved Keccak states: `lanes[i][k]` is lane `i` of sponge `k`.
#[derive(Clone)]
pub struct Hasher4 {
	lanes: [[u64; 4]; 25],
	alg: Algorithm,
}

impl Hasher4 {
	/// A four-way hasher, or `None` where it would not be faster than the
	/// scalar path (not x86_64, or no AVX2).
	pub fn new(alg: Algorithm) -> Option<Self> {
		simd::available().then_some(Self {
			lanes: [[0; 4]; 25],
			alg,
		})
	}

	pub fn algorithm(&self) -> Algorithm {
		self.alg
	}

	/// Bytes per block; [`Hasher4::absorb_blocks`] takes whole blocks.
	pub fn rate(&self) -> usize {
		self.alg.rate()
	}

	/// Absorbs `n` whole blocks into every lane in lockstep. Each slice must
	/// be exactly `n * rate()` bytes. An idle lane may be given any bytes of
	/// that length (for example another lane's slice); reset it before use.
	pub fn absorb_blocks(&mut self, lanes: [&[u8]; 4]) {
		let rate = self.rate();
		let len = lanes[0].len();
		assert!(
			len.is_multiple_of(rate) && lanes.iter().all(|l| l.len() == len),
			"Hasher4::absorb_blocks needs four slices of equal length, a multiple of {rate}"
		);
		if len == 0 {
			return;
		}
		match rate {
			72 => simd::absorb::<9>(&mut self.lanes, lanes),
			104 => simd::absorb::<13>(&mut self.lanes, lanes),
			136 => simd::absorb::<17>(&mut self.lanes, lanes),
			144 => simd::absorb::<18>(&mut self.lanes, lanes),
			168 => simd::absorb::<21>(&mut self.lanes, lanes),
			_ => unreachable!(),
		}
	}

	/// Sponge `i` as a scalar [`Hasher`] that has absorbed exactly the blocks
	/// given to this lane since it was created or reset. Feed it the input's
	/// remaining bytes with `update` and finalize as usual.
	pub fn take_lane(&self, i: usize) -> Hasher {
		Hasher::from_state(self.alg, std::array::from_fn(|j| self.lanes[j][i]))
	}

	/// Restarts sponge `i` from the empty message.
	pub fn reset_lane(&mut self, i: usize) {
		for lane in &mut self.lanes {
			lane[i] = 0;
		}
	}
}

#[cfg(target_arch = "x86_64")]
mod simd {
	use crate::keccak::RC;
	use std::arch::x86_64::*;

	pub(super) fn available() -> bool {
		std::is_x86_feature_detected!("avx2")
	}

	/// Rotate each 64-bit slot left by a constant. AVX2 has no vector
	/// rotate: 8 and 56 are byte shuffles, 1 uses an add (a different port
	/// from the shifts), the rest are two shifts and an OR.
	macro_rules! rol {
		($x:expr, 1) => {{
			let x = $x;
			_mm256_or_si256(_mm256_add_epi64(x, x), _mm256_srli_epi64::<63>(x))
		}};
		($x:expr, 8) => {
			_mm256_shuffle_epi8(
				$x,
				_mm256_setr_epi8(
					7, 0, 1, 2, 3, 4, 5, 6, 15, 8, 9, 10, 11, 12, 13, 14, 7, 0, 1, 2, 3, 4, 5, 6,
					15, 8, 9, 10, 11, 12, 13, 14,
				),
			)
		};
		($x:expr, 56) => {
			_mm256_shuffle_epi8(
				$x,
				_mm256_setr_epi8(
					1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5, 6, 7, 0,
					9, 10, 11, 12, 13, 14, 15, 8,
				),
			)
		};
		($x:expr, $n:literal) => {{
			let x = $x;
			_mm256_or_si256(
				_mm256_slli_epi64::<$n>(x),
				_mm256_srli_epi64::<{ 64 - $n }>(x),
			)
		}};
	}

	macro_rules! xor {
		($a:expr, $b:expr) => {
			_mm256_xor_si256($a, $b)
		};
	}

	#[target_feature(enable = "avx2")]
	#[inline]
	fn chi(b: [__m256i; 5]) -> [__m256i; 5] {
		// _mm256_andnot_si256(x, y) is !x & y.
		[
			xor!(b[0], _mm256_andnot_si256(b[1], b[2])),
			xor!(b[1], _mm256_andnot_si256(b[2], b[3])),
			xor!(b[2], _mm256_andnot_si256(b[3], b[4])),
			xor!(b[3], _mm256_andnot_si256(b[4], b[0])),
			xor!(b[4], _mm256_andnot_si256(b[0], b[1])),
		]
	}

	/// The scalar `round_planes` (see keccak.rs), four sponges wide.
	#[target_feature(enable = "avx2")]
	#[inline]
	fn round(a: &[__m256i; 25], e: &mut [__m256i; 25], c: [__m256i; 5], rc: u64) -> [__m256i; 5] {
		let d0 = xor!(c[4], rol!(c[1], 1));
		let d1 = xor!(c[0], rol!(c[2], 1));
		let d2 = xor!(c[1], rol!(c[3], 1));
		let d3 = xor!(c[2], rol!(c[4], 1));
		let d4 = xor!(c[3], rol!(c[0], 1));

		let mut p = chi([
			xor!(a[0], d0),
			rol!(xor!(a[6], d1), 44),
			rol!(xor!(a[12], d2), 43),
			rol!(xor!(a[18], d3), 21),
			rol!(xor!(a[24], d4), 14),
		]);
		p[0] = xor!(p[0], _mm256_set1_epi64x(rc as i64));
		e[0..5].copy_from_slice(&p);
		let mut n = p;

		let p = chi([
			rol!(xor!(a[3], d3), 28),
			rol!(xor!(a[9], d4), 20),
			rol!(xor!(a[10], d0), 3),
			rol!(xor!(a[16], d1), 45),
			rol!(xor!(a[22], d2), 61),
		]);
		e[5..10].copy_from_slice(&p);
		for i in 0..5 {
			n[i] = xor!(n[i], p[i]);
		}

		let p = chi([
			rol!(xor!(a[1], d1), 1),
			rol!(xor!(a[7], d2), 6),
			rol!(xor!(a[13], d3), 25),
			rol!(xor!(a[19], d4), 8),
			rol!(xor!(a[20], d0), 18),
		]);
		e[10..15].copy_from_slice(&p);
		for i in 0..5 {
			n[i] = xor!(n[i], p[i]);
		}

		let p = chi([
			rol!(xor!(a[4], d4), 27),
			rol!(xor!(a[5], d0), 36),
			rol!(xor!(a[11], d1), 10),
			rol!(xor!(a[17], d2), 15),
			rol!(xor!(a[23], d3), 56),
		]);
		e[15..20].copy_from_slice(&p);
		for i in 0..5 {
			n[i] = xor!(n[i], p[i]);
		}

		let p = chi([
			rol!(xor!(a[2], d2), 62),
			rol!(xor!(a[8], d3), 55),
			rol!(xor!(a[14], d4), 39),
			rol!(xor!(a[15], d0), 41),
			rol!(xor!(a[21], d1), 2),
		]);
		e[20..25].copy_from_slice(&p);
		for i in 0..5 {
			n[i] = xor!(n[i], p[i]);
		}
		n
	}

	#[target_feature(enable = "avx2")]
	#[inline]
	fn rounds(a: &mut [__m256i; 25]) {
		let mut c = [_mm256_setzero_si256(); 5];
		for x in 0..5 {
			c[x] = xor!(
				xor!(xor!(a[x], a[x + 5]), xor!(a[x + 10], a[x + 15])),
				a[x + 20]
			);
		}
		let mut e = [_mm256_setzero_si256(); 25];
		// LLVM unrolls all 24 rounds here (~26 KB). Keeping a 12-trip loop
		// instead measured about 15% slower, so let it.
		for &[rc0, rc1] in RC.as_chunks::<2>().0 {
			c = round(a, &mut e, c, rc0);
			c = round(&e, a, c, rc1);
		}
	}

	#[target_feature(enable = "avx2")]
	fn absorb_avx2<const L: usize>(st: &mut [[u64; 4]; 25], lanes: [&[u8]; 4]) {
		let mut a = [_mm256_setzero_si256(); 25];
		for (v, s) in a.iter_mut().zip(st.iter()) {
			*v = _mm256_set_epi64x(s[3] as i64, s[2] as i64, s[1] as i64, s[0] as i64);
		}
		let [l0, l1, l2, l3] = lanes.map(|l| l.as_chunks::<8>().0.as_chunks::<L>().0);
		for (((b0, b1), b2), b3) in l0.iter().zip(l1).zip(l2).zip(l3) {
			for i in 0..L {
				let w = _mm256_set_epi64x(
					i64::from_le_bytes(b3[i]),
					i64::from_le_bytes(b2[i]),
					i64::from_le_bytes(b1[i]),
					i64::from_le_bytes(b0[i]),
				);
				a[i] = xor!(a[i], w);
			}
			rounds(&mut a);
		}
		for (v, s) in a.iter().zip(st.iter_mut()) {
			*s = [
				_mm256_extract_epi64::<0>(*v) as u64,
				_mm256_extract_epi64::<1>(*v) as u64,
				_mm256_extract_epi64::<2>(*v) as u64,
				_mm256_extract_epi64::<3>(*v) as u64,
			];
		}
	}

	pub(super) fn absorb<const L: usize>(st: &mut [[u64; 4]; 25], lanes: [&[u8]; 4]) {
		// SAFETY: a `Hasher4` exists only after `available()` saw AVX2.
		unsafe { absorb_avx2::<L>(st, lanes) }
	}
}

#[cfg(not(target_arch = "x86_64"))]
mod simd {
	pub(super) fn available() -> bool {
		false
	}

	pub(super) fn absorb<const L: usize>(_: &mut [[u64; 4]; 25], _: [&[u8]; 4]) {
		unreachable!("Hasher4 is never constructed on this target")
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::digest;

	fn bytes(n: usize, seed: usize) -> Vec<u8> {
		(0..n)
			.map(|i| ((i * 131 + seed * 977) % 251) as u8)
			.collect()
	}

	/// What a driver does: whole blocks through the four-way engine, the
	/// tail and padding through the scalar hasher.
	#[test]
	fn lanes_match_scalar_for_every_algorithm() {
		for alg in Algorithm::ALL {
			let Some(mut h4) = Hasher4::new(alg) else {
				eprintln!("no AVX2 here; Hasher4 not tested");
				return;
			};
			let rate = alg.rate();
			for blocks in [0, 1, 2, 5] {
				let msgs: Vec<Vec<u8>> = (0..4).map(|k| bytes(blocks * rate + 17 * k, k)).collect();
				let whole = blocks * rate;
				h4.absorb_blocks(std::array::from_fn(|k| &msgs[k][..whole]));
				for (k, msg) in msgs.iter().enumerate() {
					let mut h = h4.take_lane(k);
					h.update(&msg[whole..]);
					assert_eq!(
						h.finalize(),
						digest(alg, msg),
						"{alg:?} blocks={blocks} lane={k}"
					);
					h4.reset_lane(k);
				}
			}
		}
	}

	#[test]
	fn refilled_lane_starts_fresh_while_others_continue() {
		let alg = Algorithm::Sha3_256;
		let Some(mut h4) = Hasher4::new(alg) else {
			return;
		};
		let rate = alg.rate();
		let long: Vec<Vec<u8>> = (0..4).map(|k| bytes(6 * rate, k + 10)).collect();
		let fresh = bytes(3 * rate + 5, 99);
		h4.absorb_blocks(std::array::from_fn(|k| &long[k][..3 * rate]));
		// Lane 2's input ended: finish it, then start `fresh` there.
		h4.reset_lane(2);
		let second: [&[u8]; 4] = std::array::from_fn(|k| {
			if k == 2 {
				&fresh[..3 * rate]
			} else {
				&long[k][3 * rate..]
			}
		});
		h4.absorb_blocks(second);
		for (k, msg) in long.iter().enumerate() {
			if k != 2 {
				assert_eq!(h4.take_lane(k).finalize(), digest(alg, msg), "lane {k}");
			}
		}
		let mut h = h4.take_lane(2);
		h.update(&fresh[3 * rate..]);
		assert_eq!(h.finalize(), digest(alg, &fresh));
	}

	/// The pattern a file driver uses: a queue of inputs flows through four
	/// lanes; each step absorbs the whole blocks all busy lanes have in
	/// common, a lane whose input has no whole block left is finished on the
	/// scalar path and refilled, and idle lanes absorb a dummy slice.
	#[test]
	fn queue_through_lanes_with_refill_matches_scalar() {
		let mut seed = 0x51A3_u64;
		let mut rand = |m: u64| {
			seed ^= seed << 13;
			seed ^= seed >> 7;
			seed ^= seed << 17;
			(seed % m) as usize
		};
		for alg in Algorithm::ALL {
			let Some(mut h4) = Hasher4::new(alg) else {
				return;
			};
			let rate = alg.rate();
			let inputs: Vec<Vec<u8>> = (0..40).map(|k| bytes(rand(9 * rate as u64), k)).collect();
			let mut digests = vec![Vec::new(); inputs.len()];
			let mut next = 0;
			// (input index, bytes absorbed) per lane
			let mut lanes: [Option<(usize, usize)>; 4] = [None; 4];
			loop {
				for (k, lane) in lanes.iter_mut().enumerate() {
					// Refill empty lanes; finish (and refill) any lane with
					// less than one whole block left.
					loop {
						if lane.is_none() {
							if next == inputs.len() {
								break;
							}
							*lane = Some((next, 0));
							next += 1;
							h4.reset_lane(k);
						}
						let (i, done) = lane.unwrap();
						if inputs[i].len() - done >= rate {
							break;
						}
						let mut h = h4.take_lane(k);
						h.update(&inputs[i][done..]);
						digests[i] = h.finalize();
						*lane = None;
					}
				}
				let busy: Vec<_> = lanes.iter().flatten().copied().collect();
				let Some(blocks) = busy
					.iter()
					.map(|&(i, d)| (inputs[i].len() - d) / rate)
					.min()
				else {
					break;
				};
				// Partial lockstep steps, as a driver with bounded buffers does.
				let blocks = 1 + rand(blocks as u64);
				let dummy = vec![0u8; blocks * rate];
				let slices: [&[u8]; 4] = std::array::from_fn(|k| match lanes[k] {
					Some((i, d)) => &inputs[i][d..d + blocks * rate],
					None => &dummy[..],
				});
				h4.absorb_blocks(slices);
				for (_, done) in lanes.iter_mut().flatten() {
					*done += blocks * rate;
				}
			}
			for (i, input) in inputs.iter().enumerate() {
				assert_eq!(digests[i], digest(alg, input), "{alg:?} input {i}");
			}
		}
	}

	#[test]
	#[should_panic(expected = "four slices of equal length")]
	fn unequal_lanes_are_refused() {
		let Some(mut h4) = Hasher4::new(Algorithm::Sha3_512) else {
			panic!("four slices of equal length (no AVX2; vacuous)");
		};
		let a = [0u8; 144];
		h4.absorb_blocks([&a, &a, &a, &a[..72]]);
	}
}
