//! Known-answer and streaming tests for the SHA-3 core.

use crate::{Algorithm, Hasher, digest, hex_lower};

/// (algorithm, "", "abc", one million 'a', chained digest over pattern lengths 0..=600)
/// generated with Python's hashlib.
const KATS: [(Algorithm, &str, &str, &str, &str); 6] = [
	(
		Algorithm::Sha3_224,
		"6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
		"e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
		"d69335b93325192e516a912e6d19a15cb51c6ed5c15243e7a7fd653c",
		"2ffe85fc85e263e63025031b414ce26a081bf0fafe519fcbb98c0aa3ef2c6b62",
	),
	(
		Algorithm::Sha3_256,
		"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
		"3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
		"5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
		"029973719d9537080c0a4ce20e4597e4e38d9300fc90e36dd04ad3fa13734eec",
	),
	(
		Algorithm::Sha3_384,
		"0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
		"ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
		"eee9e24d78c1855337983451df97c8ad9eedf256c6334f8e948d252d5e0e76847aa0774ddb90a842190d2c558b4b8340",
		"6aa2e70c4c912fb31d31485252215f1a9d10085fd6accafd4d8df7b0a704b834",
	),
	(
		Algorithm::Sha3_512,
		"a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
		"b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
		"3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87",
		"93eccd3a0508ea50d575c06359d581d621fdc5bf600acd99331d78a292bdff70",
	),
	(
		Algorithm::Shake128,
		"7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef263cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2badfd6dfaac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea17cda7cfad765f5623474d368ccca8af0007cd9f5e4c849f167a580b14aabdefaee7eef47cb0fca9",
		"5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc844c50af32acd3f2cdd066568706f509bc1bdde58295dae3f891a9a0fca5783789a41f8611214ce612394df286a62d1a2252aa94db9c538956c717dc2bed4f232a0294c857c730aa16067ac1062f1201fb0d377cfb9cde4c63599b27f3462bba4a0ed296c801f9ff7f57302bb3076ee145f97a32ae68e76ab66c48d51675bd49acc29082f5647584e",
		"9d222c79c4ff9d092cf6ca86143aa411e369973808ef97093255826c5572ef58424c4b5c28475ffdcf981663867fec6321c1262e387bccf8ca676884c4a9d0c13bfa6869763d5ae4bbc9b3ccd09d1ca5ea7446538d69b3fb98c72b59a2b4817db5eadd9011f90fa71091931f8134f4f00b562e2fe105937270361c1909862ad45046e3932f5dd311ec72fec5f8fb8f60b45a3bee3f85bbf7fcedc6a555677648e0654b381941a86b",
		"cc85ac764b090bcffa9a3476cb3b6ef790b994c86de75b7f5fe2275e0fc3c77a",
	),
	(
		Algorithm::Shake256,
		"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853349ec75546f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16cf86f3d122109e3b1fdd",
		"483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e41385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78dbcddbd912993f0913f164fb2ce95131a2d09a3e6d51cbfc622720d7a75c6334e8a2d7ec71a7cc29",
		"3578a7a4ca9137569cdf76ed617d31bb994fca9c1bbf8b184013de8234dfd13a3fd124d4df76c0a539ee7dd2f6e1ec346124c815d9410e145eb561bcd97b18ab6ce8d5553e0eab3d1f7dfb8f9deefe16847e2192f6f61fb82fb90dde60b19063c56a4c55cdd7b672b75bf515adbfe204903c8c0036de54a2999a920de90f66d7ff6ec8e4c93d24ae",
		"8433d240b8ee85a54cb6fb269b56b8ad276d4889f68fe7225a33223128373427",
	),
];

fn pattern(n: usize) -> Vec<u8> {
	(0..n).map(|i| ((i * 7 + 3) % 251) as u8).collect()
}

fn xorshift(x: &mut u64) -> u64 {
	*x ^= *x << 13;
	*x ^= *x >> 7;
	*x ^= *x << 17;
	*x
}

#[test]
fn known_answers() {
	for (alg, empty, abc, million_a, _) in KATS {
		assert_eq!(hex_lower(&digest(alg, b"")), empty, "{alg:?} empty");
		assert_eq!(hex_lower(&digest(alg, b"abc")), abc, "{alg:?} abc");
		assert_eq!(
			hex_lower(&digest(alg, &vec![b'a'; 1_000_000])),
			million_a,
			"{alg:?} 1M a"
		);
	}
}

#[test]
fn every_length_across_rate_boundaries() {
	let pat = pattern(600);
	for (alg, _, _, _, chained) in KATS {
		let mut acc = Hasher::new(Algorithm::Sha3_256);
		for n in 0..=600 {
			acc.update(&digest(alg, &pat[..n]));
		}
		assert_eq!(hex_lower(&acc.finalize()), chained, "{alg:?}");
	}
}

#[test]
fn streaming_split_points_match_one_shot() {
	let data = pattern(2000);
	let mut seed = 0x9E37_79B9_7F4A_7C15;
	for alg in Algorithm::ALL {
		let want = digest(alg, &data);
		for _ in 0..200 {
			let mut h = Hasher::new(alg);
			let mut rest = &data[..];
			while !rest.is_empty() {
				let n = (xorshift(&mut seed) % 400) as usize;
				let n = n.min(rest.len());
				h.update(&rest[..n]);
				rest = &rest[n..];
			}
			assert_eq!(h.finalize(), want, "{alg:?}");
		}
	}
}

#[test]
fn shake_output_is_a_prefix_stream() {
	// SHA3-256 of 1000 bytes of SHAKE output of "abc", from hashlib.
	for (alg, want) in [
		(
			Algorithm::Shake128,
			"222b03fb9bee8d3ab642f1dafd392af23c93e55093698d92cb46ef4472f84313",
		),
		(
			Algorithm::Shake256,
			"c6ca244f2b23d7380518aea9a84a5000f35fb56777807d084c138e170cff7a75",
		),
	] {
		let mut h = Hasher::new(alg);
		h.update(b"abc");
		let mut long = vec![0; 1000];
		h.clone().finalize_into(&mut long);
		assert_eq!(
			hex_lower(&digest(Algorithm::Sha3_256, &long)),
			want,
			"{alg:?}"
		);
		for n in [0, 1, 31, 32, 135, 136, 137, 167, 168, 169, 999] {
			let mut short = vec![0; n];
			h.clone().finalize_into(&mut short);
			assert_eq!(short, long[..n], "{alg:?} {n}");
		}
	}
}

#[test]
#[should_panic(expected = "SHA3-256 produces exactly 32 bytes")]
fn fixed_output_length_is_enforced() {
	Hasher::new(Algorithm::Sha3_256).finalize_into(&mut [0; 31]);
}

#[test]
fn algorithm_lookups_round_trip() {
	for alg in Algorithm::ALL {
		assert_eq!(Algorithm::from_perl_bits(alg.perl_bits()), Some(alg));
		assert_eq!(Algorithm::from_tag(alg.tag()), Some(alg));
		assert_eq!(Algorithm::from_hex_len(2 * alg.output_len()), Some(alg));
		assert!(alg.output_len() <= alg.rate() || !alg.is_xof());
	}
	assert_eq!(Algorithm::from_perl_bits(999), None);
	assert_eq!(Algorithm::from_hex_len(40), None);
	assert_eq!(Algorithm::from_tag("sha3-256"), None);
}

#[test]
fn bits_mode_whole_bytes_are_msb_first() {
	// sha3sum.perl -0 on "01100001" equals SHA3-256("a").
	let mut h = Hasher::new(Algorithm::Sha3_256);
	h.update_bits_ascii(b"0110 x 0001\n");
	assert_eq!(h.finalize(), digest(Algorithm::Sha3_256, b"a"));
}

#[test]
fn bits_mode_matches_digest_sha3() {
	// Chained SHA3-256 over Digest::SHA3 1.05 `add_bits` digests, for bit
	// lengths 0..=40 and 8*rate-16..=8*rate+16 (padding that spills into a
	// second block). Generated with the Perl module sha3sum.perl uses.
	const WANT: [(Algorithm, &str); 6] = [
		(
			Algorithm::Sha3_224,
			"2007b9685bb50fd6fc28911ebc95ff6d2d56385cdfc6dc5952b82e5d3275407b",
		),
		(
			Algorithm::Sha3_256,
			"af664a1615e9c67d0490845f916e7bca0fb2c252e0f5da81747d140c67e8b775",
		),
		(
			Algorithm::Sha3_384,
			"57a91780a84c4691fdc3b0ad4cadd6441574daf72f091f97fb64cd4c164d4b4f",
		),
		(
			Algorithm::Sha3_512,
			"ed538ec19fe42d62a9f9dfda5dc44b1fcadd6002d00240537e4aece37663052b",
		),
		(
			Algorithm::Shake128,
			"dda2cd6922d096ccc6d34f6b6842fe04e172a8d06314bc88480340828c8f79fe",
		),
		(
			Algorithm::Shake256,
			"135c4f73169d9ef48c66b3ef6c8dacd747a98a5ec373d36809c923d58a9dbc68",
		),
	];
	let bits: Vec<u8> = (0..=1400usize)
		.map(|i| {
			if (((i * i + 3 * i) >> 2) ^ (i >> 3)) & 1 == 1 {
				b'1'
			} else {
				b'0'
			}
		})
		.collect();
	let mut seed = 0x2545_F491_4F6C_DD1D;
	for (alg, want) in WANT {
		let rate = alg.rate();
		let mut acc = Hasher::new(Algorithm::Sha3_256);
		for len in (0..=40).chain(8 * rate - 16..=8 * rate + 16) {
			let mut h = Hasher::new(alg);
			// Feed in random chunks, with noise that must be ignored.
			let mut rest = &bits[..len];
			while !rest.is_empty() {
				let n = ((xorshift(&mut seed) % 13) as usize).min(rest.len());
				h.update_bits_ascii(&rest[..n]);
				h.update_bits_ascii(b" \nx2");
				rest = &rest[n..];
			}
			acc.update(&h.finalize());
		}
		assert_eq!(hex_lower(&acc.finalize()), want, "{alg:?}");
	}
}

#[test]
#[should_panic(expected = "partial byte")]
fn bytes_after_partial_bits_are_refused() {
	let mut h = Hasher::new(Algorithm::Sha3_256);
	h.update_bits_ascii(b"101");
	h.update(b"abc");
}

#[test]
fn bytes_after_whole_bits_are_fine() {
	let mut h = Hasher::new(Algorithm::Sha3_256);
	h.update_bits_ascii(b"01100001");
	h.update(b"bc");
	assert_eq!(h.finalize(), digest(Algorithm::Sha3_256, b"abc"));
}
