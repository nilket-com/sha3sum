//! Differential fuzzing against the two independent oracles in fuzz.py.

use sha3sum::{Algorithm, Hasher, Hasher4, hex_lower};
use std::fs::File;
use std::io::{BufRead, BufReader};

struct Case {
	line: usize,
	seed: u64,
	data: Vec<u8>,
	expected: String,
}

fn unhex(text: &str) -> Vec<u8> {
	assert!(text.len().is_multiple_of(2));
	(0..text.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
		.collect()
}

fn check(hash: Hasher, expected: &str, line: usize, path: &str) {
	let mut out = vec![0; expected.len() / 2];
	hash.finalize_into(&mut out);
	assert_eq!(hex_lower(&out), expected, "corpus line {line}, {path}");
}

fn stream(hash: &mut Hasher, mut data: &[u8], mut seed: u64, update: fn(&mut Hasher, &[u8])) {
	update(hash, &[]);
	while !data.is_empty() {
		seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
		let limit = match seed & 3 {
			0 => 1,
			1 => hash.algorithm().rate() - 1,
			2 => hash.algorithm().rate() + 1,
			_ => 2048,
		};
		let n = (1 + (seed >> 32) as usize % limit).min(data.len());
		update(hash, &data[..n]);
		data = &data[n..];
	}
	update(hash, &[]);
}

// Refill each lane as soon as its next update is shorter than a full block.
// Compare the extracted state (including its scalar tail) directly to hashlib.
fn check_four(alg: Algorithm, cases: &[Case]) {
	let Some(mut four) = Hasher4::new(alg) else {
		return;
	};
	let mut waiting = cases.iter();
	let mut lanes: [Option<&Case>; 4] = std::array::from_fn(|_| waiting.next());
	let mut offsets = [0; 4];
	let rate = alg.rate();
	loop {
		for i in 0..4 {
			while let Some(case) = lanes[i] {
				let tail = &case.data[offsets[i]..];
				if tail.len() >= rate {
					break;
				}
				let mut hash = four.take_lane(i);
				hash.update(tail);
				check(hash, &case.expected, case.line, "four-way lane");
				four.reset_lane(i);
				lanes[i] = waiting.next();
				offsets[i] = 0;
			}
		}
		let mut remaining = lanes
			.iter()
			.zip(offsets)
			.filter_map(|(slot, offset)| slot.map(|case| &case.data[offset..]));
		let Some(first) = remaining.next() else { break };
		let shortest = remaining.fold(first.len(), |n, data| n.min(data.len()));
		let cap = 1 + (lanes.iter().flatten().next().unwrap().seed % 7) as usize;
		let bytes = (shortest / rate).min(cap) * rate;
		four.absorb_blocks(std::array::from_fn(|i| match lanes[i] {
			Some(case) => &case.data[offsets[i]..offsets[i] + bytes],
			None => &first[..bytes],
		}));
		for (i, lane) in lanes.iter().enumerate() {
			if lane.is_some() {
				offsets[i] += bytes;
			}
		}
	}
}

#[test]
#[ignore = "run python3 tests/fuzz.py to generate independent expected digests"]
fn differential() {
	let path = std::env::var_os("SHA3SUM_FUZZ_CORPUS").expect("run python3 tests/fuzz.py");
	let input = BufReader::new(File::open(path).unwrap());
	let mut group = Vec::new();
	let mut group_alg = Algorithm::Sha3_224;
	let mut counts = [0; 6];
	for (index, line) in input.lines().enumerate() {
		let line = line.unwrap();
		let fields: Vec<_> = line.split('\t').collect();
		let [id, seed, input, expected, bit_text, bit_expected] = fields[..] else {
			panic!("malformed corpus at line {}", index + 1);
		};
		let alg = Algorithm::from_perl_bits(id.parse().unwrap()).unwrap();
		if alg != group_alg || group.len() == 64 {
			check_four(group_alg, &group);
			group.clear();
		}
		group_alg = alg;
		let case = Case {
			line: index + 1,
			seed: seed.parse().unwrap(),
			data: unhex(input),
			expected: expected.to_owned(),
		};

		let mut hash = Hasher::new(alg);
		hash.update(&case.data);
		check(hash, expected, case.line, "one shot");
		let mut hash = Hasher::new(alg);
		stream(&mut hash, &case.data, case.seed, Hasher::update);
		check(hash, expected, case.line, "streaming");
		let mut hash = Hasher::new(alg);
		stream(
			&mut hash,
			&unhex(bit_text),
			case.seed,
			Hasher::update_bits_ascii,
		);
		check(hash, bit_expected, case.line, "ASCII bits");
		group.push(case);
		counts[Algorithm::ALL.iter().position(|&a| a == alg).unwrap()] += 1;
	}
	check_four(group_alg, &group);
	assert!(counts.iter().all(|&n| n > 0), "missing algorithm");
	println!(
		"byte/bit pairs per algorithm {counts:?}, AVX2 four-way {}",
		Hasher4::new(group_alg).is_some()
	);
}
