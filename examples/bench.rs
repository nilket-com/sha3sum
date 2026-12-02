//! In-memory throughput of the SHA-3 core on one thread, best of 5 runs per
//! algorithm: `cargo run --release --example bench [MiB]` (default 256).
//! The x4 column hashes four distinct quarter-size inputs with `Hasher4`.

use sha3sum::{Algorithm, Hasher, Hasher4};
use std::hint::black_box;
use std::time::Instant;

fn best_of<F: FnMut()>(mut f: F) -> f64 {
	let mut best = f64::MAX;
	for _ in 0..5 {
		let t = Instant::now();
		f();
		best = best.min(t.elapsed().as_secs_f64());
	}
	best
}

fn main() {
	let mib: usize = std::env::args()
		.nth(1)
		.and_then(|s| s.parse().ok())
		.unwrap_or(256);
	let data: Vec<u8> = (0..mib << 20).map(|i| (i * 31 + 7) as u8).collect();
	println!("{:<9} {:>12} {:>12}", "", "scalar", "x4 (AVX2)");
	for alg in Algorithm::ALL {
		let scalar = best_of(|| {
			let mut h = Hasher::new(alg);
			for chunk in data.chunks(1 << 18) {
				h.update(chunk);
			}
			black_box(h.finalize());
		});
		let x4 = Hasher4::new(alg).map(|_| {
			let quarter = data.len() / 4 / alg.rate() * alg.rate();
			let q: [&[u8]; 4] = std::array::from_fn(|k| &data[k * quarter..(k + 1) * quarter]);
			let step = (1 << 18) / alg.rate() * alg.rate();
			best_of(|| {
				let mut h4 = Hasher4::new(alg).unwrap();
				for off in (0..quarter).step_by(step) {
					let end = (off + step).min(quarter);
					h4.absorb_blocks(q.map(|s| &s[off..end]));
				}
				for k in 0..4 {
					black_box(h4.take_lane(k).finalize());
				}
			}) * data.len() as f64
				/ (4 * quarter) as f64
		});
		let fmt = |t: f64| format!("{:7.1} MiB/s", mib as f64 / t);
		println!(
			"{:<9} {:>12} {:>12}",
			alg.tag(),
			fmt(scalar),
			x4.map_or("n/a".into(), fmt)
		);
	}
}
