use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;

use crate::args::{CheckOptions, Options};
use crate::input::Mode;
use crate::scheduler::{Job, Scheduler, WINDOW};
use sha3sum::Algorithm;

fn escape(name: &[u8]) -> Cow<'_, [u8]> {
	if !name.iter().any(|b| matches!(b, b'\\' | b'\n' | b'\r')) {
		return Cow::Borrowed(name);
	}
	let mut out = Vec::with_capacity(name.len());
	for &byte in name {
		match byte {
			b'\\' => out.extend(b"\\\\"),
			b'\n' => out.extend(b"\\n"),
			b'\r' => out.extend(b"\\r"),
			b => out.push(b),
		}
	}
	Cow::Owned(out)
}

fn unescape(name: &[u8]) -> Option<Vec<u8>> {
	let mut out = Vec::with_capacity(name.len());
	let mut bytes = name.iter().copied();
	while let Some(byte) = bytes.next() {
		out.push(if byte == b'\\' {
			match bytes.next()? {
				b'n' => b'\n',
				b'r' => b'\r',
				b'\\' => b'\\',
				_ => return None,
			}
		} else {
			byte
		});
	}
	Some(out)
}

pub fn write_sum(
	out: &mut dyn Write,
	name: &OsStr,
	sum: &str,
	alg: Algorithm,
	mode: Mode,
	tag: bool,
) -> io::Result<()> {
	#[cfg(not(unix))]
	if name.to_str().is_none() {
		return Err(io::Error::new(
			io::ErrorKind::InvalidData,
			"filename cannot be represented in a UTF-8 manifest",
		));
	}
	let name = escape(name.as_encoded_bytes());
	if matches!(name, Cow::Owned(_)) {
		out.write_all(b"\\")?;
	}
	if tag {
		write!(out, "{} (", alg.tag())?;
		out.write_all(&name)?;
		writeln!(out, ") = {sum}")
	} else {
		write!(out, "{sum} {}", mode.marker() as char)?;
		out.write_all(&name)?;
		out.write_all(b"\n")
	}
}

struct Record {
	algorithm: Algorithm,
	mode: Mode,
	sum: Vec<u8>,
	path: OsString,
}

fn parse(line: &[u8]) -> Option<Record> {
	let start = line.iter().position(|b| !matches!(b, b' ' | b'\t'))?;
	let line = &line[start..];
	let escaped = line.starts_with(b"\\");
	let line = line.strip_prefix(b"\\").unwrap_or(line);
	let i = line.iter().position(|b| matches!(b, b' ' | b'\t'))?;
	let field = &line[..i];
	let (algorithm, mode, sum, name) = if field.starts_with(b"SHA") {
		let alg = Algorithm::from_tag(std::str::from_utf8(field).ok()?)?;
		let tail = line[i..].strip_prefix(b" (")?;
		let k = tail.len().checked_sub(alg.output_len() * 2)?;
		let name = tail[..k].strip_suffix(b") = ")?;
		(alg, Mode::Binary, &tail[k..], name)
	} else {
		let alg = Algorithm::from_hex_len(field.len())?;
		let mode = Mode::from_marker(*line.get(i + 1)?)?;
		(alg, mode, field, &line[i + 2..])
	};
	if name.is_empty() || name.contains(&0) || !sum.iter().all(u8::is_ascii_hexdigit) {
		return None;
	}
	let name = if escaped {
		Cow::Owned(unescape(name)?)
	} else {
		Cow::Borrowed(name)
	};
	Some(Record {
		algorithm,
		mode,
		sum: sum.to_vec(),
		path: os_name(name)?,
	})
}

#[cfg(unix)]
fn os_name(bytes: Cow<'_, [u8]>) -> Option<OsString> {
	use std::os::unix::ffi::OsStringExt;
	Some(OsString::from_vec(bytes.into_owned()))
}
#[cfg(not(unix))]
fn os_name(bytes: Cow<'_, [u8]>) -> Option<OsString> {
	String::from_utf8(bytes.into_owned())
		.ok()
		.map(OsString::from)
}

fn status_line(out: &mut dyn Write, name: &[u8], status: &[u8]) -> io::Result<()> {
	let name = escape(name);
	if matches!(name, Cow::Owned(_)) {
		out.write_all(b"\\")?;
	}
	out.write_all(&name)?;
	out.write_all(b": ")?;
	out.write_all(status)?;
	out.write_all(b"\n")
}

#[derive(Default)]
struct Counts {
	valid: u64,
	matched: u64,
	malformed: u64,
	failed: bool,
}

impl Counts {
	fn record(
		&mut self,
		entry: &Record,
		result: io::Result<String>,
		opts: &CheckOptions,
		out: &mut dyn Write,
	) -> io::Result<()> {
		let status: &[u8] = match result {
			Ok(digest) if digest.as_bytes().eq_ignore_ascii_case(&entry.sum) => {
				self.matched += 1;
				if opts.quiet {
					return Ok(());
				}
				b"OK"
			}
			Ok(_) => {
				self.failed = true;
				b"FAILED"
			}
			Err(e) if opts.ignore_missing && e.kind() == io::ErrorKind::NotFound => return Ok(()),
			Err(e) => {
				self.failed = true;
				if !opts.status {
					eprintln!("sha3sum: {}: {e}", Path::new(&entry.path).display());
				}
				b"FAILED open or read"
			}
		};
		if !opts.status {
			status_line(out, entry.path.as_encoded_bytes(), status)?;
		}
		Ok(())
	}

	fn verify(
		&mut self,
		pending: &mut Vec<Record>,
		scheduler: &mut Scheduler,
		opts: &CheckOptions,
		out: &mut dyn Write,
	) -> io::Result<()> {
		if pending.is_empty() {
			return Ok(());
		}
		let jobs: Vec<_> = pending
			.iter()
			.map(|entry| Job {
				path: &entry.path,
				algorithm: entry.algorithm,
				mode: entry.mode,
			})
			.collect();
		scheduler.process(&jobs, out, |out, i, result| {
			self.record(&pending[i], result, opts, out)
		})?;
		pending.clear();
		Ok(())
	}
}

pub fn check_files(options: &Options, out: &mut dyn Write) -> io::Result<bool> {
	let opts = &options.verify;
	let mut scheduler = Scheduler::new(options.jobs);
	let mut success = true;
	for path in &options.files {
		// Opening the next manifest can block on a FIFO writer.
		out.flush()?;
		let stdin_manifest = path == "-";
		let (input, streaming): (Box<dyn Read>, bool) = if stdin_manifest {
			(Box::new(io::stdin().lock()), true)
		} else {
			match File::open(path) {
				Ok(f) => {
					let stream = !f.metadata().is_ok_and(|m| m.is_file());
					(Box::new(f), stream)
				}
				Err(err) => {
					if !opts.status {
						eprintln!("sha3sum: {}: {err}", Path::new(path).display());
					}
					success = false;
					continue;
				}
			}
		};
		let mut reader = BufReader::new(input);
		let label = if stdin_manifest {
			Cow::Borrowed("standard input")
		} else {
			path.to_string_lossy()
		};
		let mut counts = Counts::default();
		let mut number = 0u64;
		let mut pending = Vec::new();
		let mut line = Vec::new();
		loop {
			// On pipes, return available results before waiting for more input.
			if pending.len() == WINDOW || (streaming && !reader.buffer().contains(&b'\n')) {
				counts.verify(&mut pending, &mut scheduler, opts, out)?;
				if streaming {
					out.flush()?;
				}
			}
			line.clear();
			match reader.read_until(b'\n', &mut line) {
				Ok(0) => break,
				Ok(_) => {}
				Err(e) => {
					if !opts.status {
						eprintln!("sha3sum: {label}: {e}");
					}
					counts.failed = true;
					break;
				}
			}
			number += 1;
			let record = if let Some(lf) = line.strip_suffix(b"\n") {
				lf.strip_suffix(b"\r").unwrap_or(lf)
			} else {
				&line
			};
			if record.starts_with(b"#") {
				continue;
			}
			let Some(entry) = parse(record) else {
				counts.malformed += 1;
				if opts.warn && !opts.status {
					counts.verify(&mut pending, &mut scheduler, opts, out)?;
					eprintln!("sha3sum: {label}:{number}: malformed checksum line");
				}
				continue;
			};
			counts.valid += 1;
			if stdin_manifest && entry.path == "-" {
				counts.verify(&mut pending, &mut scheduler, opts, out)?;
				let e = io::Error::new(
					io::ErrorKind::InvalidInput,
					"standard input already holds the manifest",
				);
				counts.record(&entry, Err(e), opts, out)?;
			} else {
				pending.push(entry);
			}
		}
		counts.verify(&mut pending, &mut scheduler, opts, out)?;
		if counts.malformed > 0 {
			if !opts.status {
				eprintln!(
					"sha3sum: {label}: {} malformed checksum line(s)",
					counts.malformed
				);
			}
			counts.failed |= opts.strict;
		}
		if counts.valid == 0 || (opts.ignore_missing && counts.matched == 0) {
			counts.failed = true;
			if !opts.status {
				eprintln!("sha3sum: {label}: no files verified");
			}
		}
		success &= !counts.failed;
	}
	Ok(success)
}
