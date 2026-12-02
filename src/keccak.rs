//! Keccak-f[1600] (FIPS 202 section 3) and a block absorber specialised per rate.
//!
//! Lanes are indexed `x + 5*y`. A round is computed one output plane at a
//! time (theta's D applied, rho, pi, then chi on just those five lanes) from
//! state `A` into state `E` and back, so only about one plane of lanes is live
//! at once and x86_64's 16 registers spill little. That ordering alone made
//! the permutation about 3x faster than computing all of rho/pi before chi.
//!
//! On x86_64 the same code is compiled a second time with BMI1/BMI2 enabled
//! (`andn` for chi, non-destructive `rorx` for rho) and chosen at run time;
//! every other target uses the portable copy.

/// Iota round constants.
pub(crate) const RC: [u64; 24] = [
	0x0000_0000_0000_0001,
	0x0000_0000_0000_8082,
	0x8000_0000_0000_808A,
	0x8000_0000_8000_8000,
	0x0000_0000_0000_808B,
	0x0000_0000_8000_0001,
	0x8000_0000_8000_8081,
	0x8000_0000_0000_8009,
	0x0000_0000_0000_008A,
	0x0000_0000_0000_0088,
	0x0000_0000_8000_8009,
	0x0000_0000_8000_000A,
	0x0000_0000_8000_808B,
	0x8000_0000_0000_008B,
	0x8000_0000_0000_8089,
	0x8000_0000_0000_8003,
	0x8000_0000_0000_8002,
	0x8000_0000_0000_0080,
	0x0000_0000_0000_800A,
	0x8000_0000_8000_000A,
	0x8000_0000_8000_8081,
	0x8000_0000_0000_8080,
	0x0000_0000_8000_0001,
	0x8000_0000_8000_8008,
];

/// One Keccak-f[1600] round, in place (the reference for [`round_planes`]).
///
/// Rows of the output are named after their y coordinate (b, g, k, m, s for
/// y = 0..4, as in the Keccak team's reference code); within a row the lane
/// at x comes from `A[x', y']` with `x = y'` and `y = 2x' + 3y'` (pi), rotated
/// by the rho offset of `(x', y')`.
#[cfg(test)]
fn round(a: &mut [u64; 25], rc: u64) {
	// theta
	let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
	let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
	let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
	let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
	let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
	let d0 = c4 ^ c1.rotate_left(1);
	let d1 = c0 ^ c2.rotate_left(1);
	let d2 = c1 ^ c3.rotate_left(1);
	let d3 = c2 ^ c4.rotate_left(1);
	let d4 = c3 ^ c0.rotate_left(1);

	// rho and pi
	let b0 = a[0] ^ d0;
	let b1 = (a[6] ^ d1).rotate_left(44);
	let b2 = (a[12] ^ d2).rotate_left(43);
	let b3 = (a[18] ^ d3).rotate_left(21);
	let b4 = (a[24] ^ d4).rotate_left(14);

	let g0 = (a[3] ^ d3).rotate_left(28);
	let g1 = (a[9] ^ d4).rotate_left(20);
	let g2 = (a[10] ^ d0).rotate_left(3);
	let g3 = (a[16] ^ d1).rotate_left(45);
	let g4 = (a[22] ^ d2).rotate_left(61);

	let k0 = (a[1] ^ d1).rotate_left(1);
	let k1 = (a[7] ^ d2).rotate_left(6);
	let k2 = (a[13] ^ d3).rotate_left(25);
	let k3 = (a[19] ^ d4).rotate_left(8);
	let k4 = (a[20] ^ d0).rotate_left(18);

	let m0 = (a[4] ^ d4).rotate_left(27);
	let m1 = (a[5] ^ d0).rotate_left(36);
	let m2 = (a[11] ^ d1).rotate_left(10);
	let m3 = (a[17] ^ d2).rotate_left(15);
	let m4 = (a[23] ^ d3).rotate_left(56);

	let s0 = (a[2] ^ d2).rotate_left(62);
	let s1 = (a[8] ^ d3).rotate_left(55);
	let s2 = (a[14] ^ d4).rotate_left(39);
	let s3 = (a[15] ^ d0).rotate_left(41);
	let s4 = (a[21] ^ d1).rotate_left(2);

	// chi and iota
	a[0] = b0 ^ (!b1 & b2) ^ rc;
	a[1] = b1 ^ (!b2 & b3);
	a[2] = b2 ^ (!b3 & b4);
	a[3] = b3 ^ (!b4 & b0);
	a[4] = b4 ^ (!b0 & b1);

	a[5] = g0 ^ (!g1 & g2);
	a[6] = g1 ^ (!g2 & g3);
	a[7] = g2 ^ (!g3 & g4);
	a[8] = g3 ^ (!g4 & g0);
	a[9] = g4 ^ (!g0 & g1);

	a[10] = k0 ^ (!k1 & k2);
	a[11] = k1 ^ (!k2 & k3);
	a[12] = k2 ^ (!k3 & k4);
	a[13] = k3 ^ (!k4 & k0);
	a[14] = k4 ^ (!k0 & k1);

	a[15] = m0 ^ (!m1 & m2);
	a[16] = m1 ^ (!m2 & m3);
	a[17] = m2 ^ (!m3 & m4);
	a[18] = m3 ^ (!m4 & m0);
	a[19] = m4 ^ (!m0 & m1);

	a[20] = s0 ^ (!s1 & s2);
	a[21] = s1 ^ (!s2 & s3);
	a[22] = s2 ^ (!s3 & s4);
	a[23] = s3 ^ (!s4 & s0);
	a[24] = s4 ^ (!s0 & s1);
}

/// Chi on one plane.
#[inline(always)]
fn chi(b: [u64; 5]) -> [u64; 5] {
	[
		b[0] ^ (!b[1] & b[2]),
		b[1] ^ (!b[2] & b[3]),
		b[2] ^ (!b[3] & b[4]),
		b[3] ^ (!b[4] & b[0]),
		b[4] ^ (!b[0] & b[1]),
	]
}

/// Lanes kept complemented in the lane-complementing representation (the
/// Keccak team's "bebigokimisa": be, bi, go, ki, mi, sa). With these lanes
/// inverted, theta, rho and pi need no change and chi needs one NOT per plane
/// instead of five, which matters where there is no and-not instruction.
const LC_LANES: [usize; 6] = [1, 2, 8, 12, 17, 20];

#[inline(always)]
fn complement(a: &mut [u64; 25]) {
	for i in LC_LANES {
		a[i] = !a[i];
	}
}

/// Chi for output plane `Y` in the lane-complemented representation. Each
/// identity follows from which inputs arrive inverted (their lane's mark
/// XOR their column's D, whose parity is inverted for x = 0 and 3) and which
/// outputs must leave inverted (`LC_LANES`).
#[inline(always)]
fn chi_lc<const Y: usize>(b: [u64; 5]) -> [u64; 5] {
	match Y {
		0 => [
			b[0] ^ (b[1] | b[2]),
			b[1] ^ (!b[2] | b[3]),
			b[2] ^ (b[3] & b[4]),
			b[3] ^ (b[4] | b[0]),
			b[4] ^ (b[0] & b[1]),
		],
		1 => [
			b[0] ^ (b[1] | b[2]),
			b[1] ^ (b[2] & b[3]),
			b[2] ^ (b[3] | !b[4]),
			b[3] ^ (b[4] | b[0]),
			b[4] ^ (b[0] & b[1]),
		],
		2 => {
			let n3 = !b[3];
			[
				b[0] ^ (b[1] | b[2]),
				b[1] ^ (b[2] & b[3]),
				b[2] ^ (n3 & b[4]),
				n3 ^ (b[4] | b[0]),
				b[4] ^ (b[0] & b[1]),
			]
		}
		3 => {
			let n3 = !b[3];
			[
				b[0] ^ (b[1] & b[2]),
				b[1] ^ (b[2] | b[3]),
				b[2] ^ (n3 | b[4]),
				n3 ^ (b[4] & b[0]),
				b[4] ^ (b[0] | b[1]),
			]
		}
		_ => {
			let n1 = !b[1];
			[
				b[0] ^ (n1 & b[2]),
				n1 ^ (b[2] | b[3]),
				b[2] ^ (b[3] & b[4]),
				b[3] ^ (b[4] | b[0]),
				b[4] ^ (b[0] & b[1]),
			]
		}
	}
}

#[inline(always)]
fn chi_plane<const LC: bool, const Y: usize>(b: [u64; 5]) -> [u64; 5] {
	if LC { chi_lc::<Y>(b) } else { chi(b) }
}

/// One round from `a` into `e`, one output plane at a time, so that only a
/// plane's worth of lanes is live at once. `c` holds the column parities of
/// `a` on entry; the parities of `e` are returned, accumulated as each plane
/// is produced instead of re-reading all 25 lanes.
#[inline(always)]
fn round_planes<const LC: bool>(
	a: &[u64; 25],
	e: &mut [u64; 25],
	c: [u64; 5],
	rc: u64,
) -> [u64; 5] {
	let d0 = c[4] ^ c[1].rotate_left(1);
	let d1 = c[0] ^ c[2].rotate_left(1);
	let d2 = c[1] ^ c[3].rotate_left(1);
	let d3 = c[2] ^ c[4].rotate_left(1);
	let d4 = c[3] ^ c[0].rotate_left(1);

	let mut p = chi_plane::<LC, 0>([
		a[0] ^ d0,
		(a[6] ^ d1).rotate_left(44),
		(a[12] ^ d2).rotate_left(43),
		(a[18] ^ d3).rotate_left(21),
		(a[24] ^ d4).rotate_left(14),
	]);
	p[0] ^= rc;
	e[0..5].copy_from_slice(&p);
	let mut n = p;

	let p = chi_plane::<LC, 1>([
		(a[3] ^ d3).rotate_left(28),
		(a[9] ^ d4).rotate_left(20),
		(a[10] ^ d0).rotate_left(3),
		(a[16] ^ d1).rotate_left(45),
		(a[22] ^ d2).rotate_left(61),
	]);
	e[5..10].copy_from_slice(&p);
	for i in 0..5 {
		n[i] ^= p[i];
	}

	let p = chi_plane::<LC, 2>([
		(a[1] ^ d1).rotate_left(1),
		(a[7] ^ d2).rotate_left(6),
		(a[13] ^ d3).rotate_left(25),
		(a[19] ^ d4).rotate_left(8),
		(a[20] ^ d0).rotate_left(18),
	]);
	e[10..15].copy_from_slice(&p);
	for i in 0..5 {
		n[i] ^= p[i];
	}

	let p = chi_plane::<LC, 3>([
		(a[4] ^ d4).rotate_left(27),
		(a[5] ^ d0).rotate_left(36),
		(a[11] ^ d1).rotate_left(10),
		(a[17] ^ d2).rotate_left(15),
		(a[23] ^ d3).rotate_left(56),
	]);
	e[15..20].copy_from_slice(&p);
	for i in 0..5 {
		n[i] ^= p[i];
	}

	let p = chi_plane::<LC, 4>([
		(a[2] ^ d2).rotate_left(62),
		(a[8] ^ d3).rotate_left(55),
		(a[14] ^ d4).rotate_left(39),
		(a[15] ^ d0).rotate_left(41),
		(a[21] ^ d1).rotate_left(2),
	]);
	e[20..25].copy_from_slice(&p);
	for i in 0..5 {
		n[i] ^= p[i];
	}
	n
}

/// The 24 rounds, on the plain state or (with `LC`) the complemented one.
#[inline(always)]
fn rounds<const LC: bool>(a: &mut [u64; 25]) {
	let mut c = [0u64; 5];
	for (x, cx) in c.iter_mut().enumerate() {
		*cx = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
	}
	let mut e = [0u64; 25];
	for &[rc0, rc1] in RC.as_chunks::<2>().0 {
		c = round_planes::<LC>(a, &mut e, c, rc0);
		c = round_planes::<LC>(&e, a, c, rc1);
	}
}

#[inline(always)]
fn permute_body<const LC: bool>(a: &mut [u64; 25]) {
	if LC {
		complement(a);
	}
	rounds::<LC>(a);
	if LC {
		complement(a);
	}
}

/// The straightforward round-at-a-time permutation, kept as a test oracle.
#[cfg(test)]
fn permute_reference(a: &mut [u64; 25]) {
	for &rc in &RC {
		round(a, rc);
	}
}

/// XORs each `L`-lane block of `blocks` into the state and permutes.
/// `blocks.len()` must be a multiple of `8 * L`; a remainder is ignored.
/// XOR commutes with complementing, so with `LC` the state is converted
/// once per call rather than once per block.
#[inline(always)]
fn absorb_body<const L: usize, const LC: bool>(st: &mut [u64; 25], blocks: &[u8]) {
	let (words, _) = blocks.as_chunks::<8>();
	let mut a = *st;
	if LC {
		complement(&mut a);
	}
	for block in words.as_chunks::<L>().0 {
		for (lane, word) in a.iter_mut().zip(block) {
			*lane ^= u64::from_le_bytes(*word);
		}
		rounds::<LC>(&mut a);
	}
	if LC {
		complement(&mut a);
	}
	*st = a;
}

/// Whether the portable code complements lanes: only worth it where the ISA
/// has no and-not instruction (x86_64 without BMI1, base RISC-V).
const PORTABLE_LC: bool = !cfg!(any(
	target_arch = "aarch64",
	target_arch = "arm",
	target_arch = "powerpc64",
	target_feature = "bmi1",
	target_feature = "zbb",
));

#[cfg(target_arch = "x86_64")]
mod bmi {
	#[target_feature(enable = "bmi1,bmi2")]
	pub(super) fn permute(a: &mut [u64; 25]) {
		super::permute_body::<false>(a);
	}

	#[target_feature(enable = "bmi1,bmi2")]
	pub(super) fn absorb<const L: usize>(st: &mut [u64; 25], blocks: &[u8]) {
		super::absorb_body::<L, false>(st, blocks);
	}

	#[inline]
	pub(super) fn available() -> bool {
		std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2")
	}
}

/// Keccak-f[1600] on `a`.
pub(crate) fn permute(a: &mut [u64; 25]) {
	#[cfg(target_arch = "x86_64")]
	if bmi::available() {
		// SAFETY: the CPU supports BMI1 and BMI2, checked just above.
		return unsafe { bmi::permute(a) };
	}
	permute_body::<PORTABLE_LC>(a);
}

#[inline]
fn absorb_lanes<const L: usize>(st: &mut [u64; 25], blocks: &[u8]) {
	#[cfg(target_arch = "x86_64")]
	if bmi::available() {
		// SAFETY: the CPU supports BMI1 and BMI2, checked just above.
		return unsafe { bmi::absorb::<L>(st, blocks) };
	}
	absorb_body::<L, PORTABLE_LC>(st, blocks);
}

/// Absorbs every whole `rate`-byte block of `blocks` and returns how many
/// bytes that consumed. `rate` must be one of the FIPS 202 rates.
pub(crate) fn absorb(st: &mut [u64; 25], rate: usize, blocks: &[u8]) -> usize {
	let used = blocks.len() - blocks.len() % rate;
	let blocks = &blocks[..used];
	match rate {
		72 => absorb_lanes::<9>(st, blocks),
		104 => absorb_lanes::<13>(st, blocks),
		136 => absorb_lanes::<17>(st, blocks),
		144 => absorb_lanes::<18>(st, blocks),
		168 => absorb_lanes::<21>(st, blocks),
		_ => panic!("unsupported Keccak rate {rate}"),
	}
	used
}

#[cfg(test)]
mod tests {
	use super::*;

	/// Keccak-f[1600] applied to the all-zero state, from the Keccak team's
	/// KeccakF-1600-IntermediateValues.txt.
	#[test]
	fn zero_state_known_answer() {
		let mut a = [0u64; 25];
		permute(&mut a);
		assert_eq!(a[0], 0xF1258F7940E1DDE7);
		assert_eq!(a[1], 0x84D5CCF933C0478A);
		assert_eq!(a[24], 0xEAF1FF7B5CECA249);
		permute(&mut a);
		assert_eq!(a[0], 0x2D5C954DF96ECB3C);
		assert_eq!(a[24], 0x20D06CD26A8FBF5C);
	}

	fn random_state(seed: u64) -> [u64; 25] {
		let mut x = seed;
		let mut a = [0u64; 25];
		for lane in &mut a {
			x ^= x << 13;
			x ^= x >> 7;
			x ^= x << 17;
			*lane = x;
		}
		a
	}

	#[test]
	fn every_variant_matches_reference() {
		for seed in 1..50 {
			let mut r = random_state(seed);
			let (mut dispatched, mut plain, mut lc) = (r, r, r);
			for _ in 0..4 {
				permute_reference(&mut r);
				permute(&mut dispatched);
				permute_body::<false>(&mut plain);
				permute_body::<true>(&mut lc);
				assert_eq!(dispatched, r);
				assert_eq!(plain, r);
				assert_eq!(lc, r);
			}
		}
	}

	#[test]
	fn absorb_variants_agree() {
		let data: Vec<u8> = (0..136 * 7).map(|i| (i * 13 + 5) as u8).collect();
		let start = random_state(99);
		let (mut plain, mut lc, mut dispatched) = (start, start, start);
		absorb_body::<17, false>(&mut plain, &data);
		absorb_body::<17, true>(&mut lc, &data);
		assert_eq!(absorb(&mut dispatched, 136, &data[..136 * 7 - 1]), 136 * 6);
		absorb(&mut dispatched, 136, &data[136 * 6..]);
		assert_eq!(plain, lc);
		assert_eq!(plain, dispatched);
	}

	/// Timing of the portable variants: `cargo test --release -- --ignored --nocapture`.
	#[test]
	#[ignore]
	fn time_portable_variants() {
		use std::hint::black_box;
		use std::time::Instant;
		let n = 1_000_000;
		let mut best = [f64::MAX; 2];
		for _ in 0..5 {
			let mut a = random_state(7);
			let t = Instant::now();
			for _ in 0..n {
				permute_body::<false>(black_box(&mut a));
			}
			best[0] = best[0].min(t.elapsed().as_nanos() as f64 / n as f64);
			let t = Instant::now();
			for _ in 0..n {
				permute_body::<true>(black_box(&mut a));
			}
			best[1] = best[1].min(t.elapsed().as_nanos() as f64 / n as f64);
		}
		println!(
			"portable plain {:.1} ns, lane-complemented {:.1} ns",
			best[0], best[1]
		);
	}
}
