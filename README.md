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

### SHA3-256 on an Intel Core i7-10610U

![SHA3-256 benchmark comparison. On 32 one-MiB files, sha3sum reached 2,613 MiB/s versus 1,039 MiB/s for eight OpenSSL processes. Throughput and elapsed times for all seven workloads follow in the data tables.](bench/comparison.png)

<details>
<summary>Benchmark data and methodology</summary>

Measurements used warm filesystem caches on Linux, four cores and eight hardware threads, and default worker selection. The installed binary was built with rustc 1.100.1, thin LTO and 16 codegen units. The other tools were uutils `cksum` 0.12.0, `sha3sum.perl` 1.05 and OpenSSL 4.0.3.

Throughput in MiB/s, median of nine runs. Each row covers 32 MiB of input. The OpenSSL ×8 column splits the files among eight concurrent `openssl dgst` processes and includes their startup time.

| Workload | sha3sum | cksum | Perl | OpenSSL | OpenSSL ×8 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 × 32 MiB | 404 | 52 | 195 | 357 | — |
| 8 × 4 MiB | 1,209 | 52 | 181 | 340 | 918 |
| 32 × 1 MiB | 2,613 | 52 | 182 | 352 | 1,039 |
| 64 files alternating 1022 KiB and 2 KiB | 1,440 | 52 | 187 | 351 | 949 |
| Verify 32 × 1 MiB | 2,089 | 51 | 181 | — | — |

End-to-end elapsed time in milliseconds. The stdin case times the full Bash pipeline from the install example.

| Workload | Runs | sha3sum | cksum | Perl | OpenSSL |
| --- | ---: | ---: | ---: | ---: | ---: |
| Five-byte stdin pipeline | 31 | 4.47 | 4.90 | 17.57 | 4.75 |
| 2,048 files of 128 bytes each | 9 | 4.83 | 19.52 | 44.55 | 16.17 |

In the same run, the previous scalar build hashed 32 × 1 MiB at 1,275 MiB/s, verified that manifest at 419 MiB/s, and took 6.55 ms for 2,048 tiny files. Its single-file throughput was 409 MiB/s and its five-byte pipeline took 4.30 ms. CPU model, filesystem cache state and system load affect these measurements.

To redraw the image from these tables, run `python3 bench/render_comparison.py` with Matplotlib installed.

</details>
