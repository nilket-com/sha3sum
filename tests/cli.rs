use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

const ABC224: &str = "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf";
const ABC256: &str = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";

struct TempDir(PathBuf);
impl TempDir {
	fn new() -> Self {
		static NEXT: AtomicUsize = AtomicUsize::new(0);
		loop {
			let path = std::env::temp_dir().join(format!(
				"sha3sum-test-{}-{}",
				std::process::id(),
				NEXT.fetch_add(1, Ordering::Relaxed)
			));
			match fs::create_dir(&path) {
				Ok(()) => return Self(path),
				Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
				Err(e) => panic!("create test directory: {e}"),
			}
		}
	}
}
impl Drop for TempDir {
	fn drop(&mut self) {
		let _ = fs::remove_dir_all(&self.0);
	}
}

fn run(dir: &Path, args: &[impl AsRef<OsStr>], input: &[u8]) -> Output {
	let mut child = Command::new(env!("CARGO_BIN_EXE_sha3sum"))
		.args(args)
		.current_dir(dir)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child.stdin.take().unwrap().write_all(input).unwrap();
	child.wait_with_output().unwrap()
}

#[test]
fn stdin_algorithms_and_modes() {
	let dir = TempDir::new();
	for (args, expected, data) in [
		(&[][..], format!("{ABC256}  -\n"), &b"abc"[..]),
		(&["-a224"][..], format!("{ABC224}  -\n"), b"abc"),
		(&["-ba256"][..], format!("{ABC256} *-\n"), b"abc"),
		(
			&["--algorithm=sha3-384", "--bits"][..],
			String::from(
				"b5a8cb0bf073b6b68d95cd33f5b09289670120bb931fc838b830d2592268b9e145a09088172b96eafb0093ef9a85df08 ^-\n",
			),
			b"000 1x100\n",
		),
	] {
		let output = run(&dir.0, args, data);
		assert!(output.status.success());
		assert_eq!(output.stdout, expected.as_bytes());
	}
	let repeated = run(&dir.0, &["-", "-"], b"abc");
	assert!(repeated.status.success());
	assert_eq!(
		repeated.stdout,
		format!(
			"{ABC256}  -\na7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a  -\n"
		)
		.as_bytes()
	);
}

#[test]
fn parallel_generation_preserves_operand_order() {
	let dir = TempDir::new();
	let files: Vec<_> = (0..19).map(|i| format!("item-{i}")).collect();
	for (i, file) in files.iter().enumerate() {
		fs::write(dir.0.join(file), vec![i as u8; (19 - i) * 2000]).unwrap();
	}
	let args = |jobs: &str| {
		let mut args = vec![jobs.to_owned()];
		args.extend(files.iter().cloned());
		args
	};
	let serial = run(&dir.0, &args("-j1"), b"");
	let parallel = run(&dir.0, &args("-j3"), b"");
	assert!(serial.status.success() && parallel.status.success());
	assert_eq!(parallel.stdout, serial.stdout);
	let lines = String::from_utf8(parallel.stdout).unwrap();
	let names: Vec<_> = lines
		.lines()
		.map(|line| line.split_once("  ").unwrap().1)
		.collect();
	assert_eq!(names, files);
}

#[test]
fn universal_newlines_at_read_boundary() {
	let dir = TempDir::new();
	let mut text = vec![b'x'; 256 * 1024 - 1];
	text.extend(b"\r\nfoo\rbar\n\r");
	fs::write(dir.0.join("crlf"), &text).unwrap();
	text.truncate(256 * 1024 - 1);
	text.extend(b"\nfoo\nbar\n\n");
	fs::write(dir.0.join("lf"), &text).unwrap();
	let output = run(&dir.0, &["--universal", "crlf"], b"");
	let expected = run(&dir.0, &["lf"], b"");
	assert!(output.status.success() && expected.status.success());
	assert_eq!(
		output.stdout.strip_suffix(b" Ucrlf\n").unwrap(),
		expected.stdout.strip_suffix(b"  lf\n").unwrap()
	);
}

#[test]
fn verify_mixed_manifests_and_exit_codes() {
	let dir = TempDir::new();
	fs::write(dir.0.join("-data"), b"abc").unwrap();
	let plain = run(&dir.0, &["--", "-data"], b"");
	assert_eq!(plain.stdout, format!("{ABC256}  -data\n").as_bytes());
	let tag = run(&dir.0, &["--tag", "--", "-data"], b"");
	assert_eq!(
		tag.stdout,
		format!("SHA3-256 (-data) = {ABC256}\n").as_bytes()
	);
	let manifest = format!(
		"# header\n{ABC224}  -data\r\nSHA3-256 (-data) = {}\n",
		ABC256.to_uppercase()
	);
	let checked = run(&dir.0, &["-c"], manifest.as_bytes());
	assert_eq!(checked.stdout, b"-data: OK\n-data: OK\n");
	assert!(checked.status.success());

	let dirty = format!("{manifest}bad line\n");
	assert!(run(&dir.0, &["-cq"], dirty.as_bytes()).status.success());
	let strict = run(&dir.0, &["-cw", "--strict"], dirty.as_bytes());
	assert!(!strict.status.success());
	assert!(String::from_utf8_lossy(&strict.stderr).contains(":4:"));
	let skipped = format!("{ABC256}  absent\n");
	assert!(
		!run(&dir.0, &["-c", "--ignore-missing"], skipped.as_bytes())
			.status
			.success()
	);
	assert!(
		run(
			&dir.0,
			&["-c", "--ignore-missing"],
			format!("{skipped}{manifest}").as_bytes()
		)
		.status
		.success()
	);

	fs::write(dir.0.join("-data"), b"different").unwrap();
	let failed = run(&dir.0, &["-cs"], manifest.as_bytes());
	assert!(!failed.status.success() && failed.stdout.is_empty() && failed.stderr.is_empty());
	let no_valid = run(&dir.0, &["-c"], b"nonsense\n");
	assert!(!no_valid.status.success());
	let continue_on_error = run(&dir.0, &["missing", "--", "-data"], b"");
	assert!(!continue_on_error.status.success());
	assert!(continue_on_error.stdout.ends_with(b"  -data\n"));
}

#[cfg(unix)]
#[test]
fn unusual_filenames_round_trip_in_both_formats() {
	use std::ffi::OsString;
	use std::os::unix::ffi::OsStringExt;
	let dir = TempDir::new();
	let name = OsString::from_vec(b"x) = \n\\\xff\r".to_vec());
	fs::write(dir.0.join(&name), b"abc").unwrap();
	for style in ["-b", "--tag"] {
		let sum = run(&dir.0, &[OsStr::new(style), &name], b"");
		assert!(sum.status.success());
		assert!(sum.stdout.starts_with(b"\\"));
		assert!(
			sum.stdout
				.windows(9)
				.any(|bytes| bytes == b" = \\n\\\\\xff\\")
		);
		let checked = run(&dir.0, &["--check", "--strict"], &sum.stdout);
		assert!(checked.status.success());
		assert!(checked.stdout.ends_with(b": OK\n"));
	}
}

#[test]
fn named_manifest_can_check_stdin() {
	let dir = TempDir::new();
	let record = format!("{ABC256}  -\n");
	fs::write(dir.0.join("sums"), &record).unwrap();
	let checked = run(&dir.0, &["-c", "sums"], b"abc");
	assert!(checked.status.success());
	assert_eq!(checked.stdout, b"-: OK\n");
	let conflict = run(&dir.0, &["-c"], record.as_bytes());
	assert!(!conflict.status.success());
	assert!(String::from_utf8_lossy(&conflict.stderr).contains("standard input"));
}

#[test]
fn invalid_arguments_report_an_error() {
	let dir = TempDir::new();
	for args in [
		&["-a"][..],
		&["-a", "128"][..],
		&["-j0"][..],
		&["-bU"][..],
		&["--tag", "-0"][..],
		&["--quiet"][..],
		&["--binary=yes"][..],
		&["--unknown"][..],
	] {
		let output = run(&dir.0, args, b"");
		assert!(!output.status.success(), "{args:?}");
		assert!(!output.stderr.is_empty() && output.stdout.is_empty());
	}
}

#[test]
fn bulk_hash_and_check_preserve_order_across_refills_and_windows() {
	let dir = TempDir::new();
	// Reuse 49 inputs of uneven lengths across a manifest window boundary.
	// Include read-buffer and SHA3-256 rate boundaries, empty files and tails.
	let sizes = [
		0, 135, 136, 137, 4097, 33_551, 262_143, 262_144, 262_145, 600_011,
	];
	let names: Vec<_> = (0..49).map(|i| format!("item{i}")).collect();
	for (i, name) in names.iter().enumerate() {
		fs::write(dir.0.join(name), vec![i as u8; sizes[i % sizes.len()]]).unwrap();
	}
	let mut paths: Vec<_> = names.iter().cycle().take(267).cloned().collect();
	paths.resize(2048, names[0].clone());
	paths.extend_from_slice(&names[..12]);
	let parallel = run(&dir.0, &paths, b"");
	let mut serial_args = vec![String::from("-j1")];
	serial_args.extend_from_slice(&paths);
	let serial = run(&dir.0, &serial_args, b"");
	assert!(serial.status.success() && parallel.status.success());
	assert_eq!(parallel.stdout, serial.stdout);
	fs::write(dir.0.join("sums"), &parallel.stdout).unwrap();
	let ok = run(&dir.0, &["-cs", "sums"], b"");
	assert!(ok.status.success() && ok.stdout.is_empty() && ok.stderr.is_empty());
	fs::remove_file(dir.0.join("item6")).unwrap();
	fs::write(dir.0.join("item4"), b"modified").unwrap();
	let serial = run(&dir.0, &["-cj1", "sums"], b"");
	let parallel = run(&dir.0, &["-c", "sums"], b"");
	assert!(!serial.status.success() && !parallel.status.success());
	assert_eq!(parallel.stdout, serial.stdout);
	assert_eq!(parallel.stderr, serial.stderr);
}

#[test]
#[cfg(target_os = "linux")]
fn parallel_readers_recover_under_a_low_descriptor_limit() {
	let dir = TempDir::new();
	fs::write(dir.0.join("block"), vec![42; 64 * 1024]).unwrap();
	let serial = run(&dir.0, &["block"], b"");
	assert!(serial.status.success());
	let expected = serial.stdout.repeat(32);
	fs::write(dir.0.join("sums"), &expected).unwrap();
	let limited = |args: &[&str]| {
		Command::new("sh")
			.args(["-c", r#"ulimit -n 9 && exec "$@""#, "limited"])
			.arg(env!("CARGO_BIN_EXE_sha3sum"))
			.args(args)
			.current_dir(&dir.0)
			.output()
			.unwrap()
	};
	let mut args = vec!["-j32"];
	args.extend(["block"; 32]);
	let generated = limited(&args);
	assert!(generated.status.success());
	assert_eq!(generated.stdout, expected);
	let checked = limited(&["-j32", "-cs", "sums"]);
	assert!(checked.status.success() && checked.stderr.is_empty());
}

#[test]
fn a_live_manifest_returns_results_before_eof() {
	use std::io::{BufRead, BufReader};
	use std::sync::mpsc;
	use std::time::Duration;
	let dir = TempDir::new();
	fs::write(dir.0.join("data"), b"abc").unwrap();
	let mut child = Command::new(env!("CARGO_BIN_EXE_sha3sum"))
		.args(["-c", "-"])
		.current_dir(&dir.0)
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.spawn()
		.unwrap();
	let stdout = child.stdout.take().unwrap();
	let (tx, rx) = mpsc::channel();
	let reader = std::thread::spawn(move || {
		for line in BufReader::new(stdout).lines() {
			if tx.send(line.unwrap()).is_err() {
				break;
			}
		}
	});
	let mut stdin = child.stdin.take().unwrap();
	writeln!(stdin, "{ABC256}  data").unwrap();
	let first = rx.recv_timeout(Duration::from_secs(10));
	drop(stdin);
	let status = child.wait().unwrap();
	reader.join().unwrap();
	assert_eq!(first.unwrap(), "data: OK");
	assert!(status.success());
}
