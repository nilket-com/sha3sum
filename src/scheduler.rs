use std::cmp::Reverse;
use std::ffi::OsStr;
use std::io::{self, Write};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, mpsc};
use std::thread;

use crate::batch;
use crate::input::{self, Mode};
use sha3sum::{Algorithm, Hasher4};

#[derive(Clone, Copy)]
pub struct Job<'a> {
	pub path: &'a OsStr,
	pub algorithm: Algorithm,
	pub mode: Mode,
}

impl Job<'_> {
	fn hash(self, buf: &mut [u8]) -> io::Result<String> {
		input::hash_path(self.path, self.algorithm, self.mode, buf)
	}

	// A stream forms an ordering barrier. Missing files and directories can
	// go through the ordinary queue to report their actual open/read errors.
	fn estimated_size(self) -> Option<u64> {
		if self.path == "-" {
			return None;
		}
		match Path::new(self.path).metadata() {
			Ok(m) if m.is_file() => Some(m.len()),
			Ok(m) if !m.is_dir() => None,
			_ => Some(0),
		}
	}
}

// OS errors for the per-process/system-wide open-file limit. Retry these
// after every parallel reader in the window has released its file.
fn descriptor_limit(result: &io::Result<String>) -> bool {
	let code = result.as_ref().err().and_then(io::Error::raw_os_error);
	if cfg!(unix) {
		matches!(code, Some(23 | 24)) // ENFILE / EMFILE
	} else {
		cfg!(windows) && code == Some(4) // ERROR_TOO_MANY_OPEN_FILES
	}
}

// Inspect at most one window of operands at a time. This bounds both manifest
// read-ahead and the results that may finish ahead of the first operand.
pub const WINDOW: usize = 2048;

pub struct Scheduler {
	workers: usize,
	vector_workers: usize,
	min_vector_workers: usize,
	buf: Vec<u8>,
}

impl Scheduler {
	pub fn new(jobs: Option<NonZeroUsize>) -> Self {
		let cpus = if jobs.is_some_and(|j| j.get() == 1) {
			1
		} else {
			thread::available_parallelism().map_or(1, usize::from)
		};
		let workers = jobs.map_or(cpus, usize::from);
		// An explicit -j bounds simultaneously open inputs, also for SIMD.
		let vector_workers = jobs.map_or(cpus, |j| (j.get() / 4).min(cpus));
		Self {
			workers,
			vector_workers,
			// Keep enough cores busy to offset giving four files to each worker.
			min_vector_workers: cpus.div_ceil(3),
			buf: Vec::new(),
		}
	}

	pub fn process(
		&mut self,
		jobs: &[Job<'_>],
		out: &mut dyn Write,
		mut emit: impl FnMut(&mut dyn Write, usize, io::Result<String>) -> io::Result<()>,
	) -> io::Result<()> {
		if (self.workers == 1 && self.vector_workers == 0) || jobs.len() == 1 {
			self.buf.resize(input::BUFFER_SIZE, 0);
			for (i, &job) in jobs.iter().enumerate() {
				// The next input can be a FIFO whose writer waits for the
				// preceding result, including at a manifest window boundary.
				out.flush()?;
				emit(out, i, job.hash(&mut self.buf))?;
			}
			return Ok(());
		}
		let mut start = 0;
		let mut sizes = Vec::with_capacity(jobs.len());
		for (i, job) in jobs.iter().enumerate() {
			if let Some(size) = job.estimated_size() {
				sizes.push(size);
				continue;
			}
			self.regular(&jobs[start..i], &sizes, |j, r| emit(out, start + j, r))?;
			out.flush()?;
			self.buf.resize(input::BUFFER_SIZE, 0);
			emit(out, i, job.hash(&mut self.buf))?;
			start = i + 1;
			sizes.clear();
		}
		self.regular(&jobs[start..], &sizes, |j, r| emit(out, start + j, r))
	}

	fn regular(
		&mut self,
		jobs: &[Job<'_>],
		sizes: &[u64],
		mut emit: impl FnMut(usize, io::Result<String>) -> io::Result<()>,
	) -> io::Result<()> {
		if jobs.is_empty() {
			return Ok(());
		}
		if jobs.len() == 1 {
			self.buf.resize(input::BUFFER_SIZE, 0);
			return emit(0, jobs[0].hash(&mut self.buf));
		}
		let large = sizes.iter().filter(|&&size| size >= 4096).count();
		let groups = self.vector_workers.min(large / 4);
		let algorithm = jobs[0].algorithm;
		let vector = if groups >= self.min_vector_workers
			&& jobs
				.iter()
				.all(|j| j.algorithm == algorithm && matches!(j.mode, Mode::Text | Mode::Binary))
		{
			Hasher4::new(algorithm)
		} else {
			None
		};
		let (workers, width) = if vector.is_some() {
			(groups, 4)
		} else {
			(self.workers.min(jobs.len()), 1)
		};
		let read_size = if sizes.iter().all(|&n| n <= 8192) {
			8192
		} else {
			input::BUFFER_SIZE
		};
		// Reserve a first input (or four) for each worker; share the rest dynamically.
		// Give the longest inputs a head start and group similar lengths,
		// keeping all four lanes useful even when file sizes vary widely.
		let mut sorted = Vec::new();
		if vector.is_some() && !sizes.is_sorted_by(|a, b| a >= b) {
			sorted.extend(0..jobs.len());
			sorted.sort_by_key(|&i| Reverse(sizes[i]));
		}
		let sorted = &sorted;
		let next = AtomicUsize::new(workers * width);
		let (tails, tail_rx) = mpsc::channel();
		let tail_queue = Mutex::new(tail_rx);
		let tail_rx = &tail_queue;
		let next = &next;
		thread::scope(move |scope| {
			let (tx, rx) = mpsc::channel();
			for worker in 0..workers {
				let tx = tx.clone();
				let vector = vector.clone();
				let tails = tails.clone();

				thread::Builder::new().spawn_scoped(scope, move || {
					let remaining = std::iter::from_fn(|| {
						let i = next.fetch_add(1, Ordering::Relaxed);
						(i < jobs.len()).then_some(i)
					});
					let assigned =
						(worker * width..(worker + 1) * width)
							.chain(remaining)
							.map(|position| {
								let i = sorted.get(position).copied().unwrap_or(position);
								(i, jobs[i])
							});
					if let Some(hash) = vector {
						batch::worker(hash, assigned, tails, |i, r| tx.send((i, r)).is_ok());
						loop {
							let Ok(tail) = tail_rx.lock().unwrap().recv() else {
								break;
							};
							if tx.send((tail.index, tail.finish())).is_err() {
								break;
							}
						}
					} else {
						let mut buf = vec![0; read_size];
						for (i, job) in assigned {
							if tx.send((i, job.hash(&mut buf))).is_err() {
								break;
							}
						}
					}
				})?;
			}
			drop(tails);
			drop(tx);
			let mut pending: Vec<_> = (0..jobs.len()).map(|_| None).collect();
			let mut printed = 0;
			for (index, digest) in rx {
				pending[index] = Some(digest);
				while let Some(Some(result)) = pending.get(printed) {
					if descriptor_limit(result) {
						break;
					}
					emit(printed, pending[printed].take().unwrap())?;
					printed += 1;
				}
			}
			for (i, slot) in pending.into_iter().enumerate().skip(printed) {
				let mut result = slot.expect("each assigned job reports a result");
				if descriptor_limit(&result) {
					self.buf.resize(input::BUFFER_SIZE, 0);
					result = jobs[i].hash(&mut self.buf);
				}
				emit(i, result)?;
			}
			Ok(())
		})
	}
}
