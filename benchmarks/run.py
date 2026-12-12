"""Measure checkride against a labelled corpus.

Every entry directly under the corpus directory (a file, or a directory
for cross-file cases) is one scan unit. Ground truth is written next to
the code it describes, as a trailing comment:

    shutil.rmtree(path)        # expect: human-oversight, error-handling
    os.remove(p)               # known-miss: human-oversight
    if not normalize(path):    # known-fp: input-validation

  expect      a real issue checkride must report on this line
  known-miss  a real issue checkride does not report (a false negative)
  known-fp    something checkride reports that is not a real issue
  expect-clean  no issue here, and checkride must not report one (a true
              negative: the safe half of a safe/unsafe pair)

and, once per unit, the verdict a reviewer would give it:

    # expect-verdict: FAIL_CRITICAL      (or NOT_CRITICAL)

followed by `, known-wrong` when checkride gives the other verdict today.
Such a unit counts as a wrong verdict without failing the run; getting it
right fails the run until the marker is removed.

Precision and recall are computed against expect + known-miss; the
false-positive rate is FP / (FP + expect-clean), shown only for a corpus
that labels its safe sites. The run
fails if what checkride reports differs in any way from expect + known-fp:
a regression and an unrecorded improvement both need a label change, made
on purpose, in the same commit.

Only the four rules whose ground truth a reviewer can judge independently
of checkride's own definition are measured. Audit logging and rate
limiting are presence checks -- "is there a logging call" -- so labelling
them would only restate the rule.

    python benchmarks/run.py [--corpus DIR] [--markdown]
"""

import argparse
import io
import os
import re
import sys
import tokenize
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from checkride.config import Config
from checkride.scanner import scan

MEASURED_RULES = (
    "human-oversight",
    "input-validation",
    "error-handling",
    "permissive-defaults",
)
LABEL_RE = re.compile(r"#\s*(expect-clean|expect|known-miss|known-fp)\s*:\s*([a-z, -]+)")
VERDICT_RE = re.compile(
    r"#\s*expect-verdict\s*:\s*(FAIL_CRITICAL|NOT_CRITICAL)(\s*,\s*known-wrong)?"
)

Key = tuple[str, int, str]  # (file relative to the corpus, line, rule)


@dataclass
class Unit:
    name: str
    path: Path
    expect: set[Key] = field(default_factory=set)
    known_miss: set[Key] = field(default_factory=set)
    known_fp: set[Key] = field(default_factory=set)
    clean: set[Key] = field(default_factory=set)
    verdict: str | None = None
    verdict_known_wrong: bool = False


def _labels(unit: Unit, corpus: Path) -> None:
    files = [unit.path] if unit.path.is_file() else sorted(unit.path.rglob("*.py"))
    for file in files:
        rel = file.relative_to(corpus).as_posix()
        source = file.read_text(encoding="utf-8")
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type != tokenize.COMMENT:
                continue
            verdict = VERDICT_RE.search(tok.string)
            if verdict:
                unit.verdict = verdict.group(1)
                unit.verdict_known_wrong = verdict.group(2) is not None
                continue
            for match in LABEL_RE.finditer(tok.string):
                kind = match.group(1)
                for rule in (r.strip() for r in match.group(2).split(",")):
                    if not rule:
                        continue
                    if rule not in MEASURED_RULES:
                        raise SystemExit(f"{rel}:{tok.start[0]}: unmeasured rule {rule!r}")
                    key = (rel, tok.start[0], rule)
                    {"expect": unit.expect, "known-miss": unit.known_miss,
                     "known-fp": unit.known_fp, "expect-clean": unit.clean}[kind].add(key)
    if unit.verdict is None:
        raise SystemExit(f"{unit.name}: missing '# expect-verdict:' label")


def _detected(unit: Unit, corpus: Path) -> tuple[set[Key], str]:
    cwd = os.getcwd()
    os.chdir(corpus)
    try:
        report = scan(unit.path.relative_to(corpus), Config(min_score=0))
    finally:
        os.chdir(cwd)
    found = {
        (f.file, f.line, f.rule) for f in report.findings if f.rule in MEASURED_RULES
    }
    verdict = "FAIL_CRITICAL" if report.verdict == "FAIL_CRITICAL" else "NOT_CRITICAL"
    return found, verdict


def _ratio(num: int, den: int) -> str:
    return f"{100 * num / den:.1f}%" if den else "n/a"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--corpus", type=Path, default=Path(__file__).resolve().parent / "corpus"
    )
    parser.add_argument("--markdown", action="store_true", help="print a Markdown table")
    args = parser.parse_args(argv)
    corpus = args.corpus.resolve()

    units = [
        Unit(p.name, p) for p in sorted(corpus.iterdir())
        if p.suffix == ".py" or (p.is_dir() and not p.name.startswith(("_", ".")))
    ]
    stats = {rule: {"tp": 0, "fp": 0, "fn": 0, "tn": 0} for rule in MEASURED_RULES}
    drift: list[str] = []
    verdicts_right = 0

    for unit in units:
        _labels(unit, corpus)
        found, verdict = _detected(unit, corpus)
        truth = unit.expect | unit.known_miss
        for rule in MEASURED_RULES:
            mine = {k for k in found if k[2] == rule}
            real = {k for k in truth if k[2] == rule}
            stats[rule]["tp"] += len(mine & real)
            stats[rule]["fp"] += len(mine - real)
            stats[rule]["fn"] += len(real - mine)
            stats[rule]["tn"] += len({k for k in unit.clean - mine if k[2] == rule})
        should_report = unit.expect | unit.known_fp
        for key in sorted(found - should_report):
            drift.append(f"unexpected finding  {key[0]}:{key[1]}  [{key[2]}]")
        for key in sorted(should_report - found):
            drift.append(f"missing finding     {key[0]}:{key[1]}  [{key[2]}]")
        if verdict == unit.verdict:
            verdicts_right += 1
        if (verdict == unit.verdict) == unit.verdict_known_wrong:
            note = ", known-wrong" if unit.verdict_known_wrong else ""
            drift.append(
                f"verdict             {unit.name}: {verdict}, labelled {unit.verdict}{note}"
            )

    totals = {k: sum(s[k] for s in stats.values()) for k in ("tp", "fp", "fn", "tn")}
    # The false-positive rate needs labelled safe sites; a corpus without any
    # would report FP / FP = 100%, which says nothing.
    with_fpr = totals["tn"] > 0

    def row(name: str, s: dict[str, int]) -> tuple[object, ...]:
        cells: tuple[object, ...] = (
            name, s["tp"], s["fp"], s["fn"],
            _ratio(s["tp"], s["tp"] + s["fp"]), _ratio(s["tp"], s["tp"] + s["fn"]),
        )
        if with_fpr:
            cells += (s["tn"], _ratio(s["fp"], s["fp"] + s["tn"]) if s["tn"] else "n/a")
        return cells

    rows = [row(rule, s) for rule, s in stats.items()]
    rows.append(row("all measured rules", totals))

    if args.markdown:
        extra = (" TN | FP rate |", "---:|---:|") if with_fpr else ("", "")
        print("| Rule | TP | FP | FN | Precision | Recall |" + extra[0])
        print("|---|---:|---:|---:|---:|---:|" + extra[1])
        for cells in rows:
            print("| " + " | ".join(str(c) for c in cells) + " |")
        print(
            f"\nCritical-verdict accuracy: {verdicts_right}/{len(units)} scan units "
            f"({_ratio(verdicts_right, len(units))})."
        )
    else:
        head = f"{'rule':<22}{'TP':>5}{'FP':>5}{'FN':>5}{'precision':>12}{'recall':>9}"
        print(head + (f"{'TN':>5}{'FP rate':>9}" if with_fpr else ""))
        for c in rows:
            line = f"{c[0]:<22}{c[1]:>5}{c[2]:>5}{c[3]:>5}{c[4]:>12}{c[5]:>9}"
            print(line + (f"{c[6]:>5}{c[7]:>9}" if with_fpr else ""))
        print(f"\ncritical verdict correct for {verdicts_right}/{len(units)} scan units")

    if drift:
        print("\nresults differ from the labels:", file=sys.stderr)
        for line in drift:
            print(f"  {line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
