"""Generate a replayable differential corpus and run the Rust integration test."""

import argparse
import hashlib
import os
from pathlib import Path
import random
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
# CLI selector, hashlib name, sponge rate and default digest size in bytes.
ALGORITHMS = (
    (224, "sha3_224", 144, 28), (256, "sha3_256", 136, 32),
    (384, "sha3_384", 104, 48), (512, "sha3_512", 72, 64),
    (128000, "shake_128", 168, 168), (256000, "shake_256", 136, 136),
)
BIT_STRINGS = [f"{i:08b}".encode() for i in range(256)]
PERL_ORACLE = """
while (<STDIN>) {
    chomp;
    my ($algorithm, $bits) = split /\t/, $_, 2;
    my $hash = Digest::SHA3->new($algorithm);
    $hash->add_bits($bits);
    print $hash->hexdigest, "\\n";
}
"""


def length(rng, i, unit):
    # Exhaust both sides of the first four block boundaries, then vary the
    # number of blocks and the offset. Used with byte, bit and squeeze rates.
    if i < 4 * 17:
        block, offset = divmod(i, 17)
        return max(0, block * unit + offset - 8)
    if rng.randrange(2):
        return max(0, rng.randrange(17) * unit + rng.randrange(-9, 10))
    return rng.randrange(8 * unit + 1)


def message(rng, size):
    pattern = rng.randrange(10)
    if pattern < 2:
        return bytes([pattern * 255]) * size
    if pattern == 2:
        return (bytes(range(256)) * ((size + 255) // 256))[:size]
    return rng.randbytes(size)


def generate(path, seed, count):
    rng = random.Random(seed)
    with path.open("w", encoding="ascii", newline="\n") as corpus:
        for algorithm, name, rate, default in ALGORITHMS:
            for start in range(0, count, 128):
                rows = []
                requests = []
                for i in range(start, min(start + 128, count)):
                    data = message(rng, length(rng, i, rate))
                    h = hashlib.new(name, data)
                    output = (h.hexdigest(length(rng, i, rate))
                              if name.startswith("shake") else h.hexdigest())
                    # Independent message and bit count, including partial bytes.
                    nbits = length(rng, i, rate * 8)
                    packed = message(rng, (nbits + 7) // 8)
                    bits = b"".join(BIT_STRINGS[b] for b in packed)[:nbits]
                    split = rng.randrange(nbits + 1)
                    text = bits[:split] + b"\xff\x00\r\n 2" + bits[split:]
                    requests.append(str(algorithm).encode() + b"\t" + bits + b"\n")
                    rows.append((str(algorithm), str(rng.getrandbits(64)),
                                 data.hex(), output, text.hex()))
                reference = subprocess.run(
                    ["perl", "-MDigest::SHA3", "-e", PERL_ORACLE],
                    input=b"".join(requests), stdout=subprocess.PIPE, check=True,
                ).stdout.decode("ascii").splitlines()
                if len(reference) != len(rows):
                    raise ValueError("incomplete response from Digest::SHA3")
                for row, expected in zip(rows, reference):
                    if len(bytes.fromhex(expected)) != default:
                        raise ValueError("wrong digest length from Digest::SHA3")
                    corpus.write("\t".join((*row, expected)) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=lambda s: int(s, 0), default=0x5A3202)
    parser.add_argument("--cases", type=int, default=1024,
                        help="byte/bit input pairs per algorithm")
    parser.add_argument("--write-corpus", type=Path, metavar="PATH",
                        help="only write the corpus for replay on other CPUs")
    args = parser.parse_args()
    if args.cases < 1:
        parser.error("--cases must be positive")
    print(f"Seed {args.seed:#x}, {args.cases} byte/bit pairs per algorithm", flush=True)
    with tempfile.TemporaryDirectory() as tmp:
        path = args.write_corpus or Path(tmp) / "corpus.tsv"
        generate(path, args.seed, args.cases)
        if args.write_corpus is None:
            subprocess.run(
                ["cargo", "test", "--release", "--offline", "--locked",
                 "--test", "differential", "--", "--ignored", "--nocapture"],
                cwd=ROOT, env={**os.environ, "SHA3SUM_FUZZ_CORPUS": str(path)},
                check=True,
            )


if __name__ == "__main__":
    main()
