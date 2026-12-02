"""Render comparison.png from the two README data tables with Matplotlib."""

from hashlib import sha3_256
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
from matplotlib.figure import Figure
from matplotlib.patches import Rectangle


HERE = Path(__file__).resolve().parent
WIDTH, HEIGHT = 1040, 829
LEFT, RIGHT = 40, WIDTH - 40
DATA_START = 310
TOOLS = ["sha3sum", "OpenSSL ×8", "OpenSSL", "Perl", "cksum"]
CELL = (RIGHT - DATA_START) / len(TOOLS)
ICE, BLUE, MUTED = "#edf7ff", "#53b9ff", "#9bb1cd"
RULE, ELECTRIC = "#15466e", "#168dff"


def read_table(markdown, columns):
    lines = iter(markdown.splitlines())
    header = "| " + " | ".join(columns) + " |"
    next(line for line in lines if line == header)
    next(lines)  # Markdown alignment row
    rows = []
    for line in lines:
        if not line.startswith("|"):
            break
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) != len(columns):
            raise ValueError(f"Unexpected number of benchmark values in {line!r}")
        rows.append(dict(zip(columns, cells)))
    return rows


def number(value):
    return float(value.replace(",", ""))


def main():
    markdown = (HERE.parent / "README.md").read_text(encoding="utf-8")
    throughput = read_table(markdown, ["Workload", "sha3sum", "cksum", "Perl", "OpenSSL", "OpenSSL ×8"])
    latency = read_table(markdown, ["Workload", "Runs", "sha3sum", "cksum", "Perl", "OpenSSL"])
    batch = next(row for row in throughput if row["Workload"] == "32 × 1 MiB")
    ratio = number(batch["sha3sum"]) / number(batch["OpenSSL ×8"])

    fig = Figure(figsize=(WIDTH / 72, HEIGHT / 72), dpi=72, facecolor="black")
    ax = fig.add_axes([0, 0, 1, 1], xlim=(0, WIDTH), ylim=(HEIGHT, 0))
    ax.set_axis_off()

    def box(x, y, w, h, color):
        ax.add_patch(Rectangle((x, y), w, h, facecolor=color, edgecolor="none"))

    def label(x, y, value, size=16, color=ICE, *, bold=False, mono=False, align="left"):
        ax.text(x, y, value, ha=align, va="center", fontsize=size, color=color,
                family="DejaVu Sans Mono" if mono else "DejaVu Sans",
                weight="bold" if bold else "normal")

    # Echo the grid of the data table with a blue rule along the upper edge.
    box(LEFT, 21, RIGHT - LEFT, 1, RULE)
    box(LEFT, 20, 88, 3, ELECTRIC)
    label(LEFT, 59, "SHA3-256 benchmarks", 40, bold=True)
    label(LEFT, 97, "Bigfoot   ·   Intel Core i9-12900   ·   16 cores / 24 threads   ·   Linux, warm cache",
          16, MUTED)
    digest = sha3_256(b"codex").digest()
    label(RIGHT - 77, 57, 'stdin  "codex"', 13, MUTED, mono=True, align="right")
    label(RIGHT - 77, 81, digest.hex()[:8], 20, BLUE, mono=True, bold=True, align="right")
    # The 5 × 5 motif encodes the first 25 digest bits in reading order.
    for i in range(25):
        bit = digest[i // 8] & (0x80 >> (i % 8))
        box(RIGHT - 56 + i % 5 * 12, 40 + i // 5 * 12, 9, 9,
            ELECTRIC if bit else "#0c2440")

    box(LEFT, 124, RIGHT - LEFT, 86, "#031021")
    box(LEFT, 124, 4, 86, ELECTRIC)
    label(LEFT + 16, 165, f"{ratio:.2f}×", 47, BLUE, bold=True)
    label(244, 153, "the throughput of eight OpenSSL processes", 18, bold=True)
    label(244, 181, f"{batch['Workload']}   ·   {batch['sha3sum']} vs {batch['OpenSSL ×8']} MiB/s",
          15, MUTED)
    for y, fraction, color in [(152, 1, ELECTRIC), (175, 1 / ratio, "#7196bb")]:
        box(766, y, 205, 8, "#0d2138")
        box(766, y, 205 * fraction, 8, color)

    def section(y, title, units, rows):
        label(LEFT, y, title, 23, bold=True)
        label(RIGHT, y, units, 15, BLUE, mono=True, align="right")
        head = y + 25
        top = head + 36
        row_height = 51
        bottom = top + row_height * len(rows)
        box(LEFT, head, RIGHT - LEFT, 36, "#061b34")
        for i in range(len(rows)):
            box(LEFT, top + i * row_height, RIGHT - LEFT, row_height,
                "#03070d" if i % 2 == 0 else "#060c14")
        box(DATA_START, head, CELL, 36, "#093162")
        box(DATA_START, top, CELL, bottom - top, "#051c35")
        label(LEFT + 13, head + 18, "Workload", 14, MUTED, bold=True)
        max_value = max(number(row[tool]) for row in rows for tool in TOOLS
                        if row.get(tool, "—") != "—")
        for j, tool in enumerate(TOOLS):
            x = DATA_START + j * CELL
            box(x, head, 1, bottom - head, RULE)
            label(x + 13, head + 18, "sha3sum.perl" if tool == "Perl" else tool,
                  14, ICE if j == 0 else MUTED, bold=True)
        box(LEFT, head, RIGHT - LEFT, 1.4, "#187bcb")
        for i, row in enumerate(rows):
            y0 = top + row_height * i
            box(LEFT, y0, RIGHT - LEFT, 1, RULE)
            name = row["Workload"]
            if name.startswith("64 files alternating "):
                label(LEFT + 13, y0 + 17, "64 mixed files", 16)
                label(LEFT + 13, y0 + 36, name.split("alternating ")[1], 13, MUTED)
            else:
                label(LEFT + 13, y0 + 24, name, 16)
            for j, tool in enumerate(TOOLS):
                x = DATA_START + j * CELL + 13
                value = row.get(tool, "—")
                if value == "—":
                    label(x, y0 + 19, value, 17, MUTED)
                    continue
                label(x, y0 + 19, value, 19, BLUE if j == 0 else ICE, mono=True, bold=j == 0)
                length = CELL - 28
                box(x, y0 + 36, length, 3, "#11304b")
                box(x, y0 + 36, length * number(value) / max_value, 3,
                    ELECTRIC if j == 0 else "#6296c7")
        box(LEFT, bottom, RIGHT - LEFT, 1.4, "#187bcb")

    section(246, "File throughput", "MiB/s   ↑ higher is faster", throughput)
    section(604, "Elapsed time", "ms   ↓ lower is faster", latency)
    label(LEFT, 798, "Medians of 9 runs, or 31 for the stdin pipeline. Timings include process startup.",
          15, MUTED)
    fig.savefig(HERE / "comparison.png", dpi=144, metadata={"Title": "SHA3-256 benchmarks"})


if __name__ == "__main__":
    main()
