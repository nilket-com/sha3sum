"""Compare installed SHA-3 CLIs on identical inputs with warm filesystem caches."""

import argparse
from contextlib import ExitStack
import hashlib
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time


def parallel_openssl(argv, files, workers, work):
    # Contiguous groups preserve operand order when the outputs are joined.
    # These bulk workloads emit only a few checksum lines per process.
    with ExitStack() as stack:
        procs = []
        for i in range(workers):
            group = files[i * len(files) // workers : (i + 1) * len(files) // workers]
            proc = subprocess.Popen([*argv, *group], cwd=work, stdout=subprocess.PIPE)
            procs.append(stack.enter_context(proc))
        output = bytearray()
        for proc in procs:
            output.extend(proc.communicate()[0])
            if proc.returncode:
                raise subprocess.CalledProcessError(proc.returncode, proc.args)
        return bytes(output)


def measure(label, commands, work, rounds, validate, rng, total_bytes=0):
    times = {name: [] for name in commands}
    order = list(commands)
    for i in range(rounds + 1):
        # Warm each tool once, then interleave measurements to distribute clock drift.
        rng.shuffle(order)
        for name in order:
            command = commands[name]
            start = time.perf_counter()
            output = command() if callable(command) else subprocess.check_output(command, cwd=work)
            elapsed = time.perf_counter() - start
            if not validate(output):
                raise RuntimeError(f"unexpected output from {name} on {label}")
            if i:
                times[name].append(elapsed)
    print(f"{label}, median of {rounds}", flush=True)
    for name, samples in times.items():
        seconds = statistics.median(samples)
        speed = f"  {total_bytes / (1024**2 * seconds):8.1f} MiB/s" if total_bytes else ""
        print(f"  {name:16} {seconds * 1000:8.2f} ms{speed}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/sha3sum"))
    parser.add_argument("--baseline", type=Path, help="also time an earlier sha3sum release")
    parser.add_argument("--openssl-jobs", type=int, help="also split bulk hashing across this many OpenSSL processes")
    parser.add_argument("--cpu-set", action="append", metavar="LIST",
                        help="compare sha3sum on this Linux CPU list against its default affinity "
                             "for the sustained workload (repeat for multiple lists)")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--bits", type=int, choices=[224, 256, 384, 512], default=256)
    parser.add_argument("--workload", choices=["all", "short", "single", "eight", "batch", "mixed",
                                              "check", "tiny", "sustained"], default="all")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    if args.openssl_jobs is not None and args.openssl_jobs < 1:
        parser.error("--openssl-jobs must be positive")
    if args.cpu_set and (args.workload != "sustained" or args.openssl_jobs):
        parser.error("--cpu-set requires --workload sustained and a run without --openssl-jobs")
    alg = str(args.bits)
    commands = {"sha3sum": [str(args.binary.resolve()), "-a", alg]}
    if args.baseline:
        commands["prior sha3sum"] = [str(args.baseline.resolve()), "-a", alg]
    if args.cpu_set:
        for cpus in args.cpu_set:
            commands[f"CPU {cpus}"] = ["taskset", "-c", cpus, *commands["sha3sum"]]
    else:
        commands.update({
            "cksum (uutils)": ["cksum", "-a", "sha3", "-l", alg, "--untagged"],
            "sha3sum.perl": ["sha3sum.perl", "-a", alg],
            "openssl dgst": ["openssl", "dgst", f"-sha3-{alg}", "-r"],
        })
    rng = random.Random(202)
    patterns = {
        "single": [32 << 20], "eight": [4 << 20] * 8, "batch": [1 << 20] * 32,
        "mixed": [1022 << 10, 2 << 10] * 32, "check": [1 << 20] * 32,
        "tiny": [128] * 2048, "sustained": [4 << 20] * 384,
    }
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        if args.workload in ("all", "short"):
            short = {}
            for name, argv in commands.items():
                cmd = argv[:1] if args.bits == 256 and name in ("sha3sum", "prior sha3sum") else argv
                short[name] = ["bash", "-o", "pipefail", "-c",
                               """printf 'codex' | "$@" | cut -c 1-8""", "bench", *cmd]
            prefix = hashlib.new(f"sha3_{alg}", b"codex").hexdigest()[:8].encode() + b"\n"
            measure("short stdin pipeline", short, work, max(31, args.rounds),
                    lambda out: out == prefix, rng)
        for name, sizes in patterns.items():
            if args.workload not in ("all", name):
                continue
            files, sums = [], []
            for i, size in enumerate(sizes):
                filename = f"file-{i:04}"
                data = rng.randbytes(size)
                (work / filename).write_bytes(data)
                files.append(filename)
                sums.append(hashlib.new(f"sha3_{alg}", data).hexdigest().encode())
            if name == "check":
                def manifest(digests):
                    return b"".join(f"SHA3-{alg} ({f}) = ".encode() + s + b"\n"
                                    for f, s in zip(files, digests))
                # A successful exit must actually reflect verification.
                check = {k: [v[0], "--check", "--status", "SUMS"]
                         for k, v in commands.items() if k != "openssl dgst"}
                sums_file = work / "SUMS"
                sums_file.write_bytes(manifest([b"0" * len(sums[0]), *sums[1:]]))
                for tool, argv in check.items():
                    if subprocess.run(argv, cwd=work, capture_output=True).returncode == 0:
                        raise RuntimeError(f"{tool} accepted a mismatched checksum")
                sums_file.write_bytes(manifest(sums))
                measure("verify 32 x 1 MiB", check, work, args.rounds,
                        lambda output: output == b"", rng, sum(sizes))
            else:
                def valid(output):
                    lines = output.splitlines()
                    if len(lines) != len(files):
                        return False
                    for line, digest, filename in zip(lines, sums, files):
                        if line not in (digest + b"  " + filename.encode(),
                                        digest + b" *" + filename.encode()):
                            return False
                    return True
                argv = {k: [*v, *files] for k, v in commands.items()}
                if args.openssl_jobs and name in ("eight", "batch", "mixed", "sustained"):
                    workers = min(args.openssl_jobs, len(files))
                    argv[f"openssl dgst ×{workers}"] = lambda: parallel_openssl(
                        commands["openssl dgst"], files, workers, work)
                unit = "file" if len(files) == 1 else "files"
                measure(f"{name} ({len(files)} {unit})", argv, work, args.rounds, valid,
                        rng, sum(sizes) if name != "tiny" else 0)


if __name__ == "__main__":
    main()
