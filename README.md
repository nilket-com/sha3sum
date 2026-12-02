# sha3sum

A dedicated SHA-3 checksum utility in pure Rust with zero crate dependencies. It streams files and standard input, hashes independent regular files concurrently, and prints results in argument order.

## Install and use

Download a Linux x86-64 or AArch64 binary from the [GitHub releases](https://github.com/nilket-com/sha3sum/releases), or install from a source checkout with Cargo.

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

Generation and verification both hash independent regular files in parallel and report results in input order. On x86-64 CPUs with AVX2, a worker can hash four files at once when a batch contains enough large inputs. On Linux the scheduler counts the physical cores available to the process when sizing the four-way worker pool. Smaller batches can use scalar workers on separate files. A single file or stdin uses the scalar implementation, which detects BMI1/BMI2 on x86-64 and has a portable fallback. Set `-j N` to limit the number of concurrently open data files, or `-j 1` to process them one at a time. Stdin and special files such as FIFOs are read in argument order.

Verification reads regular manifests in windows of up to 2,048 records. When a manifest arrives over a pipe, it reports completed records before waiting for more input. See `sha3sum --help` for the full option list.

## Test and benchmark

```sh
cargo test --offline --locked
python3 tests/fuzz.py --seed 0x5a3202 --cases 1024
cargo build --release --offline --locked
python3 bench/compare.py --rounds 9 --openssl-jobs 32
```

The differential fuzzer generates a byte message and an ASCII bit stream for each case of each algorithm. It checks one-shot and streaming results, SHAKE output lengths across squeeze boundaries, and four-way lane refills on AVX2 machines. Expected outputs come from Python 3.9+ `hashlib` for bytes and Perl `Digest::SHA3` for bit strings. Both are test-only dependencies. To replay the same inputs on another CPU, pass `--write-corpus cases.tsv`, then run `SHA3SUM_FUZZ_CORPUS=cases.tsv cargo test --release --offline --locked --test differential -- --ignored --nocapture`. A mismatch reports the corpus line and hashing path.

The comparison uses Python 3.9+, Bash, `cut`, uutils `cksum` with SHA-3 support, `sha3sum.perl`, and OpenSSL. Use `--workload` to select a case or `--baseline /path/to/sha3sum` to compare two builds. Each tool gets a warmup before the timed runs. The harness shuffles the command order, includes process startup, and checks every generated digest and filename against the expected output. For verification it also checks that a deliberately corrupted manifest fails.

### SHA3-256 on Strix

![Strix SHA3-256 throughput and elapsed time. Across 384 four-MiB files, sha3sum reached 14.07 GiB/s and 32 concurrent OpenSSL processes reached 10.82 GiB/s. The data tables below cover all eight workloads.](bench/comparison.png)

<details>
<summary>Benchmark data and methodology</summary>

Strix runs Ubuntu 26.04.1 LTS on an Intel Core i9-14900K. All eight performance cores and 16 efficiency cores were online, giving the scheduler 32 hardware threads. The release was built on Strix with rustc 1.98.1, fat LTO and one codegen unit. The comparison used uutils `cksum` 0.10.0, `sha3sum.perl` 1.05 and OpenSSL 3.5.5. [Benchmarked source](https://github.com/nilket-com/sha3sum/tree/4da7669a732a9a328505bcfc297d0c31f957fb0514d1587662c6057a5775e705)

**File throughput in GiB/s.** Each figure is the median of nine runs on warm files. The sustained run hashes 1.5 GiB from 384 files. Each other row covers 32 MiB. The OpenSSL pool splits the inputs among eight processes for the eight-file workload and 32 for larger batches. Timings include process startup. The benchmark prints MiB/s, with 1,024 MiB/s to one GiB/s. The earlier scheduler was also timed in the tool comparison using the optional `--baseline` argument.

| Workload | sha3sum | cksum | Perl | OpenSSL | OpenSSL pool |
| --- | ---: | ---: | ---: | ---: | ---: |
| 384 × 4 MiB | 14.07 | 0.30 | 0.45 | 0.74 | 10.82 |
| 1 × 32 MiB | 0.85 | 0.29 | 0.40 | 0.69 | — |
| 8 × 4 MiB | 3.28 | 0.28 | 0.40 | 0.69 | 1.79 |
| 32 × 1 MiB | 3.71 | 0.28 | 0.39 | 0.68 | 2.90 |
| 64 files alternating 1022 KiB and 2 KiB | 4.32 | 0.28 | 0.40 | 0.66 | 2.92 |
| Verify 32 × 1 MiB | 5.05 | 0.28 | 0.39 | — | — |

**Effect of the scheduler change.** In 13 paired rounds on Strix, throughput for 96 four-MiB files went from 7.35 to 10.74 GiB/s. At 192 files it went from 10.83 to 11.90 GiB/s. At 384 files the two builds finished about 1% apart, at 13.84 and 13.70 GiB/s respectively.

**Core scaling on 384 × 4 MiB.** A separate run compared the same executable across CPU affinity masks, with one warmup followed by 13 shuffled rounds. P denotes a performance core and E an efficiency core. The first four masks allow one logical CPU per listed physical core. Default affinity makes all 32 logical CPUs available to the scheduler.

| CPU affinity | GiB/s |
| --- | ---: |
| 8P | 10.67 |
| 8P + 4E | 12.49 |
| 8P + 8E | 13.10 |
| 8P + 16E | 13.67 |
| Default affinity | 13.68 |

**End-to-end elapsed time in milliseconds.** The stdin case times the full Bash pipeline from the install example.

| Workload | Runs | sha3sum | cksum | Perl | OpenSSL |
| --- | ---: | ---: | ---: | ---: | ---: |
| Five-byte stdin pipeline | 31 | 2.61 | 2.79 | 14.32 | 3.38 |
| 2,048 files of 128 bytes each | 9 | 3.48 | 8.67 | 20.77 | 8.05 |

Run just the 1.5 GiB comparison with `python3 bench/compare.py --workload sustained --rounds 9 --openssl-jobs 32`. To repeat the affinity sweep on this Strix configuration, run the following command.

```sh
pcores=0,2,4,6,8,10,12,14
python3 bench/compare.py --workload sustained --rounds 13 \
  --cpu-set "$pcores" --cpu-set "$pcores,16-19" \
  --cpu-set "$pcores,16-23" --cpu-set "$pcores,16-31"
```

To redraw the graphic from these tables, run `python3 bench/render_comparison.py` with Matplotlib installed.

</details>

The [earlier Bigfoot comparison](https://github.com/nilket-com/sha3sum/tree/7f5a49c69abdc8f908aa061aa2c499a63bfaef63aad1fbfc28424733a5a7d9bd#sha3-256-on-bigfoot) records the i9-12900 results for the previous scheduler.

### Single-stream SHA3-256 in memory

With one 64 MiB input already in memory, sha3sum's scalar code was 11–32% faster than OpenSSL's scalar assembly on the five cores tested. OpenSSL's single-state AVX2 assembly was fastest on the i7 laptop. Throughput is in MiB/s.

| CPU | sha3sum scalar | OpenSSL scalar | OpenSSL single-state AVX2 |
| --- | ---: | ---: | ---: |
| Laptop i7-10610U | 435 | 392 | **509** |
| Bigfoot i9-12900, performance core | **736** | 614 | 502 |
| Bigfoot i9-12900, efficiency core | **529** | 402 | 202 |
| Strix i9-14900K, performance core | **935** | 784 | 635 |
| Strix i9-14900K, efficiency core | **613** | 465 | 234 |

The Rust benchmark hashes the buffer in 256 KiB chunks and finalizes the digest. The OpenSSL harness times `SHA3_absorb` on the whole 136-byte blocks in the buffer. Both report the fastest of five passes per invocation. Bigfoot and Strix runs were pinned to the listed core type. The laptop and Strix figures are medians of five invocations per implementation. [Rust benchmark](examples/bench.rs) · [OpenSSL scalar assembly generator](https://github.com/openssl/openssl/blob/78cbc7a470ca5795eec74f1ab119ec37927165b9/crypto/sha/asm/keccak1600-x86_64.pl) · [OpenSSL AVX2 assembly generator](https://github.com/openssl/openssl/blob/78cbc7a470ca5795eec74f1ab119ec37927165b9/crypto/sha/asm/keccak1600-avx2.pl)
