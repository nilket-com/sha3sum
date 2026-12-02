"""Render comparison.png from the two README data tables with Matplotlib."""

from hashlib import sha3_256
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
from matplotlib.figure import Figure
from matplotlib.patches import Rectangle


HERE = Path(__file__).resolve().parent
WIDTH, HEIGHT = 1040, 1052
LEFT, RIGHT = 40, WIDTH - 40
DATA_START = 310
TOOLS = ["sha3sum", "OpenSSL pool", "OpenSSL", "Perl", "cksum"]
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
    throughput = read_table(markdown, ["Workload", "sha3sum", "cksum", "Perl", "OpenSSL", "OpenSSL pool"])
    scaling = read_table(markdown, ["CPU affinity", "GiB/s"])
    latency = read_table(markdown, ["Workload", "Runs", "sha3sum", "cksum", "Perl", "OpenSSL"])
    sustained = next(row for row in throughput if row["Workload"] == "384 × 4 MiB")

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
    label(LEFT, 97, "Strix   ·   Intel Core i9-14900K   ·   24 cores / 32 threads   ·   Linux, warm cache",
          16, MUTED)
    digest = sha3_256(b"codex").digest()
    label(RIGHT - 77, 57, 'stdin  "codex"', 13, MUTED, mono=True, align="right")
    label(RIGHT - 77, 81, digest.hex()[:8], 20, BLUE, mono=True, bold=True, align="right")
    # The 5 × 5 motif encodes the first 25 digest bits in reading order.
    for i in range(25):
        bit = digest[i // 8] & (0x80 >> (i % 8))
        box(RIGHT - 56 + i % 5 * 12, 40 + i // 5 * 12, 9, 9,
            ELECTRIC if bit else "#0c2440")

    box(LEFT, 124, RIGHT - LEFT, 92, "#031021")
    box(LEFT, 124, 4, 92, ELECTRIC)
    label(LEFT + 16, 169, sustained["sha3sum"], 48, BLUE, bold=True)
    label(232, 177, "GiB/s", 22, ICE, bold=True)
    label(340, 157, "Sustained SHA3-256", 20, bold=True)
    label(340, 186, "384 files × 4 MiB   ·   1.5 GiB total", 15, MUTED)
    top_speed = max(number(sustained[tool]) for tool in ("sha3sum", "OpenSSL pool"))
    for y, tool, name, color in [(146, "sha3sum", "sha3sum", ELECTRIC),
                                 (182, "OpenSSL pool", "OpenSSL ×32", "#7196bb")]:
        label(754, y, name, 13, MUTED)
        label(975, y, sustained[tool], 14, ICE, mono=True, align="right")
        box(754, y + 11, 221, 5, "#0d2138")
        box(754, y + 11, 221 * number(sustained[tool]) / top_speed, 5, color)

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
            if name == "384 × 4 MiB":
                label(LEFT + 13, y0 + 17, name, 16, bold=True)
                label(LEFT + 13, y0 + 36, "1.5 GiB total", 13, BLUE)
            elif name.startswith("64 files alternating "):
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

    section(250, "File throughput", "GiB/s   ↑ higher is faster", throughput)
    label(LEFT, 655, "Core scaling", 23, bold=True)
    label(RIGHT, 655, "384 × 4 MiB   ·   GiB/s", 15, BLUE, mono=True, align="right")
    width = (RIGHT - LEFT) / len(scaling)
    peak = max(number(row["GiB/s"]) for row in scaling)
    for i, row in enumerate(scaling):
        x = LEFT + i * width
        default = row["CPU affinity"] == "Default affinity"
        box(x, 681, width, 80, "#051c35" if default else "#060c14")
        box(x, 681, width, 1.4, ELECTRIC)
        box(x, 683, 1, 78, RULE)
        label(x + 13, 700, row["CPU affinity"], 15, MUTED)
        label(x + 13, 729, row["GiB/s"], 22, BLUE if default else ICE, bold=True, mono=True)
        box(x + 13, 748, width - 26, 4, "#11304b")
        box(x + 13, 748, (width - 26) * number(row["GiB/s"]) / peak, 4,
            ELECTRIC if default else "#6296c7")
    label(LEFT, 781, "P = performance core   ·   E = efficiency core   ·   Default affinity allows all 32 hardware threads.",
          14, MUTED)
    section(814, "Elapsed time", "ms   ↓ lower is faster", latency)
    label(LEFT, 1006, "Warm-cache medians of 9 runs, 13 for core scaling and 31 for stdin. Timings include startup.",
          15, MUTED)
    label(LEFT, 1029, "OpenSSL pool uses 8 processes for 8 files and 32 processes for larger batches.", 14, MUTED)
    fig.savefig(HERE / "comparison.png", dpi=144, metadata={"Title": "SHA3-256 benchmarks on Strix"})


if __name__ == "__main__":
    main()
