# sha3sum

A dedicated SHA-3 checksum utility in pure Rust with zero crate dependencies. It streams files and standard input, hashes independent regular files concurrently, and prints results in argument order.

## Install and use

```sh
cargo install --path . --locked --offline
printf 'codex' | sha3sum | cut -c 1-8
# 6632d3c6
```

With no arguments, `sha3sum` reads stdin and prints the full SHA3-256 digest first. These commands create and verify a file manifest.

```sh
sha3sum file1 file2 > SHA3SUMS
sha3sum --check SHA3SUMS
```

Select another algorithm by name or SHA-3 size, for example `-a sha3-512` or `-a 224`. The CLI also accepts `-a shake128` and `-a shake256`, which produce 168 and 136 bytes respectively. The Rust library supports SHAKE output of any requested length through `Hasher::finalize_into`.

## Manifests and input modes

The default output uses a hex digest, a space, a mode marker, and the filename. Use `--tag` for BSD-style output. Verification recognizes the algorithm per record, accepts both formats in one manifest, and resolves filenames from the working directory. A mismatch or unreadable file yields a failing exit status. Use `--strict` to fail on malformed lines, `--quiet` to omit successful records, or `--status` for silent verification.

By default the program hashes the exact input bytes. The `-b` option adds a binary marker. Use `--universal` to normalize every CRLF or CR to LF, including in binary-looking input. Use `--bits` to hash a stream of ASCII bits, ignoring everything except `0` and `1`. Unix filenames retain their original bytes. Newlines, carriage returns and backslashes are escaped in manifest records. For filenames containing a carriage return, use this verifier or a verifier that supports the `\r` escape.

Generation and verification both hash independent regular files in parallel and report results in input order. On x86-64 CPUs with AVX2, a worker can hash four files at once when a batch contains enough large inputs. A single file or stdin uses the scalar implementation, which detects BMI1/BMI2 on x86-64 and has a portable fallback. Set `-j N` to limit the number of concurrently open data files, or `-j 1` to process them one at a time. Stdin and special files such as FIFOs are read in argument order.

Verification reads regular manifests in windows of up to 2,048 records. When a manifest arrives over a pipe, it reports completed records before waiting for more input. See `sha3sum --help` for the full option list.

## Test and benchmark

```sh
cargo test --offline --locked
cargo build --release --offline --locked
python3 bench/compare.py --rounds 9 --openssl-jobs 8
```

The comparison uses Python 3.9+, Bash, `cut`, uutils `cksum` with SHA-3 support, `sha3sum.perl`, and OpenSSL. Use `--workload` to select a case or `--baseline /path/to/sha3sum` to compare two builds. Each tool gets a warmup before the timed runs. The harness shuffles the command order, includes process startup, and checks every generated digest and filename against the expected output. For verification it also checks that a deliberately corrupted manifest fails.

### SHA3-256 on Bigfoot

![Bigfoot SHA3-256 benchmark. On 32 one-MiB files, sha3sum reached 3,135 MiB/s versus 2,076 MiB/s for eight OpenSSL processes. All seven workloads are listed in the data tables below.](bench/comparison.png)

<details>
<summary>Benchmark data and methodology</summary>

Bigfoot runs Ubuntu 26.04.1 LTS on an Intel Core i9-12900 with 16 cores and 24 hardware threads. Measurements used warm filesystem caches and default worker selection. We built the release on Bigfoot with rustc 1.98.1, fat LTO and one codegen unit. The other tools were uutils `cksum` 0.10.0, `sha3sum.perl` 1.05 and OpenSSL 3.5.5.

Throughput in MiB/s, median of nine runs. Each row covers 32 MiB of input. The OpenSSL ×8 column splits the files among eight concurrent `openssl dgst` processes and includes their startup time.

| Workload | sha3sum | cksum | Perl | OpenSSL | OpenSSL ×8 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 × 32 MiB | 654 | 226 | 319 | 542 | — |
| 8 × 4 MiB | 2,893 | 227 | 322 | 541 | 2,125 |
| 32 × 1 MiB | 3,135 | 230 | 317 | 541 | 2,076 |
| 64 files alternating 1022 KiB and 2 KiB | 3,068 | 225 | 318 | 538 | 2,123 |
| Verify 32 × 1 MiB | 2,994 | 223 | 321 | — | — |

End-to-end elapsed time in milliseconds. The stdin case times the full Bash pipeline from the install example.

| Workload | Runs | sha3sum | cksum | Perl | OpenSSL |
| --- | ---: | ---: | ---: | ---: | ---: |
| Five-byte stdin pipeline | 31 | 3.17 | 3.39 | 13.52 | 4.15 |
| 2,048 files of 128 bytes each | 9 | 4.27 | 11.09 | 24.58 | 9.93 |

In a separate nine-run comparison on the same 32 × 1 MiB workload, sha3sum reached 3,272 MiB/s and 24 concurrent OpenSSL processes reached 2,585 MiB/s. Reproduce it with `python3 bench/compare.py --workload batch --rounds 9 --openssl-jobs 24`.

To redraw the image from these tables, run `python3 bench/render_comparison.py` with Matplotlib installed.

</details>
