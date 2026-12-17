"""Compare two fidelity-report.yaml snapshots and emit a Markdown diff report
showing added, removed, and changed systems, control counts, and provider
dependency deltas.

Engine only: no repository paths or git path defaults. Everything a consumer
owns (repository root, default report path, and git-tracked paths for the
fidelity report and inheritance index) is supplied through a required
:class:`PortfolioDriftContract`.
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

TRACKED = (
    "controls",
    "nist_pct",
    "prose_pct",
    "evidence_link_pct",
    "inherited_pct",
    "threats",
    "scenarios",
)


@dataclass(frozen=True)
class PortfolioDriftContract:
    """Consumer-supplied repository paths for portfolio drift comparison."""

    repo_root: Path
    default_report: Path
    report_git_path: str
    inheritance_git_path: str


def git_show(
    ref: str,
    contract: PortfolioDriftContract,
    git_path: str | None = None,
    *,
    run_cmd: Callable[..., Any] = subprocess.run,
) -> str:
    target_path = contract.report_git_path if git_path is None else git_path
    result = run_cmd(
        ["git", "show", f"{ref}:{target_path}"],
        cwd=contract.repo_root,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.exit(f"git show {ref}:{target_path} failed:\n{result.stderr}")
    return str(result.stdout)


_git_show = git_show


def load_from_git(
    ref: str,
    contract: PortfolioDriftContract,
    *,
    run_cmd: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    return yaml.safe_load(git_show(ref, contract, run_cmd=run_cmd)) or {}


_load_from_git = load_from_git


def load_inheritance_from_git(
    ref: str,
    contract: PortfolioDriftContract,
    *,
    run_cmd: Callable[..., Any] = subprocess.run,
) -> dict[str, Any] | None:
    result = run_cmd(
        ["git", "show", f"{ref}:{contract.inheritance_git_path}"],
        cwd=contract.repo_root,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return None
    return yaml.safe_load(result.stdout) or {}


_load_inheritance_from_git = load_inheritance_from_git


def load_from_file(path: str | Path) -> dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


_load_from_file = load_from_file


def _systems_map(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {row["system"]: row for row in report.get("systems", [])}


def _coverage_map(report: dict[str, Any]) -> dict[str, Any]:
    return report.get("import_coverage", {})


def _dependency_counts(inh: dict[str, Any] | None) -> Counter[tuple[str, str]]:
    counts: Counter[tuple[str, str]] = Counter()
    if not inh:
        return counts
    entries = (inh.get("inheritance") or inh).get("entries") or []
    for entry in entries:
        consumer = str(entry.get("consumer") or "").strip()
        provider = str(entry.get("provider") or "").strip()
        if consumer and provider:
            counts[(consumer, provider)] += 1
    return counts


def _pct(v: Any) -> str:
    return f"{v}%" if v is not None else "n/a"


def render_report(
    old: dict[str, Any],
    new: dict[str, Any],
    from_label: str,
    to_label: str,
    old_inheritance: dict[str, Any] | None = None,
    new_inheritance: dict[str, Any] | None = None,
) -> str:
    old_sys = _systems_map(old)
    new_sys = _systems_map(new)

    added = sorted(set(new_sys) - set(old_sys))
    removed = sorted(set(old_sys) - set(new_sys))
    common = sorted(set(old_sys) & set(new_sys))

    old_cov = _coverage_map(old)
    new_cov = _coverage_map(new)

    lines: list[str] = []
    lines.append("# Portfolio Drift Report")
    lines.append("")
    lines.append(f"**From:** `{from_label}` ({old.get('generated_date', '?')})")
    lines.append(f"**To:** `{to_label}` ({new.get('generated_date', '?')})")
    lines.append("")

    # Portfolio-level summary
    lines.append("## Portfolio summary")
    lines.append("")
    lines.append("| Metric | Before | After | Δ |")
    lines.append("|--------|--------|-------|---|")

    def delta(k: str) -> str:
        a, b = old_cov.get(k), new_cov.get(k)
        if a is None or b is None:
            return "—"
        diff = b - a
        return f"+{diff}" if diff > 0 else str(diff)

    for label, key in [
        ("Systems", "total_systems"),
        ("Controls", "total_controls"),
        ("ctrl_id %", "ctrl_id_pct"),
        ("evidence_link %", "evidence_link_pct"),
        ("prose %", "prose_pct"),
    ]:
        a = old_cov.get(key, "—")
        b = new_cov.get(key, "—")
        d = delta(key)
        suffix = "%" if "pct" in key else ""
        a_str = f"{a}{suffix}" if a != "—" else "—"
        b_str = f"{b}{suffix}" if b != "—" else "—"
        lines.append(f"| {label} | {a_str} | {b_str} | {d} |")

    lines.append("")

    # Added systems
    if added:
        lines.append(f"## Added systems ({len(added)})")
        lines.append("")
        for s in added:
            r = new_sys[s]
            lines.append(
                f"- **{s}**: {r['controls']} controls, "
                f"NIST={_pct(r.get('nist_pct'))}, "
                f"evidence={_pct(r.get('evidence_link_pct'))}"
            )
        lines.append("")

    # Removed systems
    if removed:
        lines.append(f"## Removed systems ({len(removed)})")
        lines.append("")
        for s in removed:
            r = old_sys[s]
            lines.append(f"- **{s}**: was {r['controls']} controls")
        lines.append("")

    # Changed systems
    changes: list[tuple[str, list[str]]] = []
    for s in common:
        o, n = old_sys[s], new_sys[s]
        diffs = []
        for k in TRACKED:
            ov, nv = o.get(k), n.get(k)
            if ov != nv:
                suffix = "%" if "pct" in k else ""
                diffs.append(f"`{k}`: {ov}{suffix} → {nv}{suffix}")
        if diffs:
            changes.append((s, diffs))

    if changes:
        lines.append(f"## Changed systems ({len(changes)})")
        lines.append("")
        for s, diffs in changes:
            lines.append(f"- **{s}**: " + ", ".join(diffs))
        lines.append("")

    dep_lines: list[str] = []
    if old_inheritance is not None or new_inheritance is not None:
        old_deps = _dependency_counts(old_inheritance)
        new_deps = _dependency_counts(new_inheritance)
        for pair in sorted(set(old_deps) | set(new_deps)):
            before_c = old_deps.get(pair, 0)
            after_c = new_deps.get(pair, 0)
            if before_c == after_c:
                continue
            consumer, provider = pair
            if before_c == 0:
                dep_lines.append(
                    f"- **+ {consumer} → {provider}** ({after_c} inherited control(s))"
                )
            elif after_c == 0:
                dep_lines.append(
                    f"- **- {consumer} → {provider}** (was {before_c} inherited control(s))"
                )
            else:
                dep_lines.append(
                    f"- **~ {consumer} → {provider}**: {before_c} → {after_c} inherited control(s)"
                )

    if dep_lines:
        lines.append(f"## Provider dependency changes ({len(dep_lines)})")
        lines.append("")
        lines.extend(dep_lines)
        lines.append("")

    if not added and not removed and not changes and not dep_lines:
        lines.append("*No changes detected between snapshots.*")
        lines.append("")

    return "\n".join(lines)


render_markdown = render_report


def main(
    contract: PortfolioDriftContract,
    argv: list[str] | None = None,
    *,
    run_cmd: Callable[..., Any] = subprocess.run,
) -> None:
    ap = argparse.ArgumentParser(description="Compare two fidelity-report.yaml snapshots")
    source = ap.add_mutually_exclusive_group()
    source.add_argument(
        "--from",
        dest="from_ref",
        default=None,
        help="Git ref for 'before' snapshot (default: previous commit touching the file)",
    )
    ap.add_argument(
        "--to",
        dest="to_ref",
        default="HEAD",
        help="Git ref for 'after' snapshot (default: HEAD)",
    )
    source.add_argument("--from-file", help="'Before' snapshot from disk")
    ap.add_argument(
        "--to-file",
        help=f"'After' snapshot from disk (default: current {contract.report_git_path})",
    )
    ap.add_argument(
        "--from-inheritance",
        help=f"'Before' {contract.inheritance_git_path} snapshot from disk",
    )
    ap.add_argument(
        "--to-inheritance",
        help=f"'After' {contract.inheritance_git_path} snapshot from disk",
    )
    ap.add_argument("--out", help="Write Markdown report to this path (default: stdout)")
    args = ap.parse_args(argv)

    # Load "after"
    if args.to_file:
        new = load_from_file(args.to_file)
        to_label = args.to_file
        new_inh = load_from_file(args.to_inheritance) if args.to_inheritance else None
    else:
        new = load_from_git(args.to_ref, contract, run_cmd=run_cmd)
        to_label = args.to_ref
        new_inh = (
            load_from_file(args.to_inheritance)
            if args.to_inheritance
            else load_inheritance_from_git(args.to_ref, contract, run_cmd=run_cmd)
        )

    # Load "before"
    if args.from_file:
        old = load_from_file(args.from_file)
        from_label = args.from_file
        old_inh = load_from_file(args.from_inheritance) if args.from_inheritance else None
    elif args.from_ref:
        old = load_from_git(args.from_ref, contract, run_cmd=run_cmd)
        from_label = args.from_ref
        old_inh = (
            load_from_file(args.from_inheritance)
            if args.from_inheritance
            else load_inheritance_from_git(args.from_ref, contract, run_cmd=run_cmd)
        )
    else:
        # default: find the previous commit touching the report file
        result = run_cmd(
            ["git", "log", "--oneline", "-2", "--", contract.report_git_path],
            cwd=contract.repo_root,
            capture_output=True,
            text=True,
        )
        commits = [line.split()[0] for line in result.stdout.strip().splitlines()]
        if len(commits) < 2:
            sys.exit(
                "Only one commit in fidelity-report.yaml history; use --from to specify a ref."
            )
        from_label = commits[1]
        old = load_from_git(commits[1], contract, run_cmd=run_cmd)
        old_inh = (
            load_from_file(args.from_inheritance)
            if args.from_inheritance
            else load_inheritance_from_git(commits[1], contract, run_cmd=run_cmd)
        )

    report = render_report(old, new, from_label, to_label, old_inh, new_inh)

    if args.out:
        Path(args.out).write_text(report, encoding="utf-8")
        print(f"Wrote {args.out}", file=sys.stderr)
    else:
        print(report)
