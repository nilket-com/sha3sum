mod args;
mod batch;
mod input;
mod manifest;
mod scheduler;
mod topology;

use scheduler::{Job, Scheduler, WINDOW};
use std::ffi::OsStr;
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use args::{Command, Options};

fn report(
	opts: &Options,
	out: &mut dyn Write,
	path: &OsStr,
	result: io::Result<String>,
) -> io::Result<bool> {
	match result {
		Ok(sum) => {
			manifest::write_sum(out, path, &sum, opts.algorithm, opts.mode, opts.tag)?;
			Ok(true)
		}
		Err(e) => {
			eprintln!("sha3sum: {}: {e}", Path::new(path).display());
			Ok(false)
		}
	}
}

fn generate(opts: &Options, out: &mut dyn Write) -> io::Result<bool> {
	if let [path] = opts.files.as_slice() {
		let digest = input::hash_path(
			path,
			opts.algorithm,
			opts.mode,
			&mut vec![0; input::BUFFER_SIZE],
		);
		return report(opts, out, path, digest);
	}
	let mut scheduler = Scheduler::new(opts.jobs);
	let mut success = true;
	for paths in opts.files.chunks(WINDOW) {
		let jobs: Vec<_> = paths
			.iter()
			.map(|path| Job {
				path,
				algorithm: opts.algorithm,
				mode: opts.mode,
			})
			.collect();
		scheduler.process(&jobs, out, |out, i, digest| {
			success &= report(opts, out, &paths[i], digest)?;
			Ok(())
		})?;
	}
	Ok(success)
}

fn run() -> io::Result<bool> {
	let mut out = BufWriter::new(io::stdout().lock());
	let success = match args::parse() {
		Ok(Command::Print(text)) => {
			writeln!(out, "{text}")?;
			true
		}
		Ok(Command::Run(opts)) if opts.check => manifest::check_files(&opts, &mut out)?,
		Ok(Command::Run(opts)) => generate(&opts, &mut out)?,
		Err(e) => {
			eprintln!("sha3sum: {e}\nTry 'sha3sum --help' for usage.");
			false
		}
	};
	out.flush()?;
	Ok(success)
}

fn main() -> ExitCode {
	match run() {
		Ok(true) => ExitCode::SUCCESS,
		Ok(false) => ExitCode::FAILURE,
		Err(e) if e.kind() == io::ErrorKind::BrokenPipe => ExitCode::FAILURE,
		Err(e) => {
			eprintln!("sha3sum: {e}");
			ExitCode::FAILURE
		}
	}
}
