//! Stream four independent regular files through one SIMD worker. Buffer
//! lengths and EOF come from read(), so growing files and short reads work
//! just as they do on the scalar path.

use std::fs::File;
use std::io::{self, Read};
use std::ops::Range;

use crate::input::{self, Mode};
use crate::scheduler::Job;
use sha3sum::{Hasher, Hasher4, hex_lower};
use std::sync::mpsc::Sender;

struct Lane {
	input: Option<(usize, File)>,
	buf: Vec<u8>,
	data: Range<usize>,
	eof: bool,
}

impl Lane {
	fn new(size: usize) -> Self {
		Self {
			input: None,
			buf: vec![0; size],
			data: 0..0,
			eof: false,
		}
	}

	fn fill(&mut self, rate: usize) -> io::Result<()> {
		if self.data.len() >= rate || self.eof {
			return Ok(());
		}
		self.buf.copy_within(self.data.clone(), 0);
		self.data = 0..self.data.len();
		let file = &mut self.input.as_mut().unwrap().1;
		while self.data.len() < rate {
			match file.read(&mut self.buf[self.data.end..]) {
				Ok(0) => {
					self.eof = true;
					break;
				}
				Ok(n) => self.data.end += n,
				Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
				Err(e) => return Err(e),
			}
		}
		Ok(())
	}
}

/// A remaining file that can be finished by any available worker.
pub struct Tail {
	pub index: usize,
	file: File,
	hash: Hasher,
	buf: Vec<u8>,
}

impl Tail {
	pub fn finish(mut self) -> io::Result<String> {
		input::digest(&mut self.file, self.hash, Mode::Binary, &mut self.buf)
	}
}

pub fn worker<'a>(
	mut hash: Hasher4,
	mut jobs: impl Iterator<Item = (usize, Job<'a>)>,
	tails: Sender<Tail>,
	mut emit: impl FnMut(usize, io::Result<String>) -> bool,
) {
	let rate = hash.rate();
	// Each ordinary full read ends at a block boundary.
	let mut lanes: [Lane; 4] = std::array::from_fn(|_| Lane::new((128 * 1024) / rate * rate));
	loop {
		for (k, lane) in lanes.iter_mut().enumerate() {
			loop {
				if lane.input.is_none() {
					let Some((i, job)) = jobs.next() else { break };
					match File::open(job.path) {
						Ok(file) => {
							lane.input = Some((i, file));
							lane.data = 0..0;
							lane.eof = false;
							hash.reset_lane(k);
						}
						Err(e) => {
							if !emit(i, Err(e)) {
								return;
							}
							continue;
						}
					}
				}
				let result = match lane.fill(rate) {
					Ok(()) if lane.data.len() >= rate => break,
					Ok(()) => {
						let mut tail = hash.take_lane(k);
						tail.update(&lane.buf[lane.data.clone()]);
						Ok(hex_lower(&tail.finalize()))
					}
					Err(e) => Err(e),
				};
				let (i, _) = lane.input.take().unwrap();
				if !emit(i, result) {
					return;
				}
			}
		}

		let active = lanes.iter().filter(|l| l.input.is_some()).count();
		if active <= 2 {
			// The input queue is empty. Hand off the long tail so two files
			// from this SIMD worker can finish on different cores.
			for (k, mut lane) in lanes.into_iter().enumerate() {
				if let Some((index, file)) = lane.input.take() {
					let mut scalar = hash.take_lane(k);
					scalar.update(&lane.buf[lane.data]);
					if tails
						.send(Tail {
							index,
							file,
							hash: scalar,
							buf: lane.buf,
						})
						.is_err()
					{
						return;
					}
				}
			}
			return;
		}
		let mut live = lanes.iter().filter(|l| l.input.is_some());
		let first = live.next().unwrap();
		let len = live.fold(first.data.len(), |n, l| n.min(l.data.len())) / rate * rate;
		let slices = std::array::from_fn(|k| {
			// An idle vector slot may absorb the same data as any live slot.
			let l = if lanes[k].input.is_some() {
				&lanes[k]
			} else {
				first
			};
			&l.buf[l.data.start..l.data.start + len]
		});
		hash.absorb_blocks(slices);
		for lane in &mut lanes {
			if lane.input.is_some() {
				lane.data.start += len;
			}
		}
	}
}
