use std::env;
use std::ffi::OsString;
use std::num::NonZeroUsize;

use crate::input::Mode;
use sha3sum::Algorithm;

const HELP: &str = "\
Usage: sha3sum [OPTION]... [FILE]...
  or:  sha3sum --check [OPTION]... [SUMFILE]...
Print or verify SHA-3 (FIPS 202) checksums. With no FILE, or when FILE is -,
read standard input. Many files are hashed in parallel, and output stays in
argument order.

Algorithm:
  -a, --algorithm ALG   SHA3-256 (default), SHA3-224, SHA3-384, SHA3-512,
                        SHAKE128 or SHAKE256, in any letter case. Also 224,
                        256, 384, 512, 128000 (SHAKE128) and 256000 (SHAKE256).
                        SHAKE prints one full block: 168 or 136 bytes.

Input:
  -b, --binary          mark lines with '*' (same digest as --text)
  -t, --text            mark lines with ' ' (default; bytes are not converted)
  -U, --universal       convert CRLF and lone CR to LF before hashing, so a
                        text file hashes the same from Windows, Mac and Unix
  -0, --bits            treat each '0' or '1' as one message bit and ignore
                        everything else, for bit-level test vectors
  -j, --jobs N          hash at most N files at once (default: CPU count)

Output:
      --tag             BSD style: SHA3-256 (FILE) = DIGEST
                        (cannot be combined with -t, -U, -0 or -c)

Checking:
  -c, --check           verify the checksum lines in each SUMFILE; each line
                        names its own algorithm, so one SUMFILE may mix
                        algorithms and both line styles
      --ignore-missing  skip files that do not exist (fails if none verified)
  -q, --quiet           print only failures, not OK lines
  -s, --status          print nothing; only the exit status reports
      --strict          fail if any line is improperly formatted
  -w, --warn            report each improperly formatted line

  -h, --help            show this help
  -v, --version         show the version

A line is DIGEST, a space, a mode mark (' ' text, '*' binary, 'U' universal,
'^' bits) and FILE. A FILE containing a newline, carriage return or backslash
is written escaped (\\n, \\r, \\\\) on a line that starts with '\\'. SUMFILE
lines starting with '#' are comments.

Examples:
  sha3sum file.iso                     SHA3-256 of one file
  sha3sum -a 512 *.tar.gz > SHA3SUMS   record SHA3-512 checksums
  sha3sum -c SHA3SUMS                  verify them
  sha3sum -c --quiet SHA3SUMS          report only problems
  printf hello | sha3sum               hash standard input
  sha3sum -- -odd-name                 hash a file whose name starts with -

Exit status: 0 if every file was read and, with --check, every checksum
matched; 1 otherwise, including usage errors.";

#[derive(Default)]
pub struct CheckOptions {
	pub quiet: bool,
	pub status: bool,
	pub strict: bool,
	pub warn: bool,
	pub ignore_missing: bool,
}

pub struct Options {
	pub algorithm: Algorithm,
	pub mode: Mode,
	pub tag: bool,
	pub check: bool,
	pub verify: CheckOptions,
	pub jobs: Option<NonZeroUsize>,
	pub files: Vec<OsString>,
}

pub enum Command {
	Run(Options),
	Print(&'static str),
}

pub fn parse() -> Result<Command, String> {
	let mut opts = Options {
		algorithm: Algorithm::Sha3_256,
		mode: Mode::Text,
		tag: false,
		check: false,
		verify: CheckOptions::default(),
		jobs: None,
		files: Vec::new(),
	};
	let mut explicit_mode = None;
	let mut args = env::args_os().skip(1);
	while let Some(arg) = args.next() {
		if arg == "--" {
			opts.files.extend(args);
			break;
		}
		if !arg.as_encoded_bytes().starts_with(b"-") || arg == "-" {
			opts.files.push(arg);
			continue;
		}
		let arg = arg
			.to_str()
			.ok_or("invalid option; use -- before filenames starting with '-'")?;
		let (flags, mut attached) = if let Some(long) = arg.strip_prefix("--") {
			let (name, value) = long
				.split_once('=')
				.map_or((long, None), |(n, v)| (n, Some(v)));
			let flag = match name {
				"algorithm" => "a",
				"jobs" => "j",
				"binary" => "b",
				"text" => "t",
				"universal" | "UNIVERSAL" => "U",
				"bits" | "01" => "0",
				"tag" if value.is_none() => {
					opts.tag = true;
					continue;
				}
				"check" => "c",
				"quiet" => "q",
				"status" => "s",
				"strict" if value.is_none() => {
					opts.verify.strict = true;
					continue;
				}
				"warn" => "w",
				"ignore-missing" if value.is_none() => {
					opts.verify.ignore_missing = true;
					continue;
				}
				"help" => "h",
				"version" => "v",
				_ => return Err(format!("unrecognized option '{arg}'")),
			};
			if value.is_some() && flag != "a" && flag != "j" {
				return Err(format!("unexpected value in '{arg}'"));
			}
			(flag, value.map(OsString::from))
		} else {
			(&arg[1..], None)
		};
		let mut flags = flags.chars();
		while let Some(flag) = flags.next() {
			match flag {
				'a' | 'j' => {
					let value = if flags.as_str().is_empty() {
						attached
							.take()
							.or_else(|| args.next())
							.ok_or_else(|| format!("-{flag} requires a value"))?
					} else {
						OsString::from(flags.as_str())
					};
					let value = value.to_str().ok_or("expected a UTF-8 option value")?;
					if flag == 'a' {
						opts.algorithm = Algorithm::from_tag(&value.to_ascii_uppercase())
							.or_else(|| value.parse().ok().and_then(Algorithm::from_perl_bits))
							.ok_or_else(|| {
								format!(
									"unrecognized algorithm '{value}' (use SHA3-224, SHA3-256, \
									 SHA3-384, SHA3-512, SHAKE128 or SHAKE256)"
								)
							})?;
					} else {
						opts.jobs = Some(
							value
								.parse()
								.map_err(|_| "jobs must be a positive integer")?,
						);
					}
					break;
				}
				'b' | 't' | 'U' | '0' => {
					let mode = match flag {
						'b' => Mode::Binary,
						't' => Mode::Text,
						'U' => Mode::Universal,
						_ => Mode::Bits,
					};
					if explicit_mode.replace(mode).is_some_and(|old| old != mode) {
						return Err("conflicting input modes".into());
					}
					opts.mode = mode;
				}
				'c' => opts.check = true,
				'q' => opts.verify.quiet = true,
				's' => opts.verify.status = true,
				'w' => opts.verify.warn = true,
				'h' => return Ok(Command::Print(HELP)),
				'v' => {
					return Ok(Command::Print(concat!(
						"sha3sum ",
						env!("CARGO_PKG_VERSION")
					)));
				}
				_ => return Err(format!("unrecognized option '-{flag}'")),
			}
		}
	}
	if opts.tag && (opts.check || explicit_mode.is_some_and(|m| m != Mode::Binary)) {
		return Err("--tag requires byte input and checksum generation".into());
	}
	let check_opts = &opts.verify;
	if !opts.check
		&& (check_opts.quiet
			|| check_opts.status
			|| check_opts.strict
			|| check_opts.warn
			|| check_opts.ignore_missing)
	{
		return Err("verification options require --check".into());
	}
	if opts.files.is_empty() {
		opts.files.push(OsString::from("-"));
	}
	Ok(Command::Run(opts))
}
