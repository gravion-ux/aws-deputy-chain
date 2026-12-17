"""CLI: python -m deputy_chain analyze samples/sample_org.json [--json]"""
import argparse
import json
import sys

from .core import DeputyChain, SEVERITY_ORDER


def render_text(r: dict) -> str:
    lines = [
        "aws-deputy-chain — transitive confused-deputy / trust-laundering report",
        f"accounts={r['accounts']} roles={r['roles']} edges={r['edges']} "
        f"exploitable_edges={r['exploitable_edges']}",
        f"entry_points={len(r['entry_points'])}",
        "",
        f"== Findings ({len(r['findings'])}) ==",
    ]
    for f in r["findings"]:
        lines.append(f"[{f['severity'].upper():8}] {f['code']} "
                     f"{f['source']} -> {f['target']}")
        lines.append(f"           {f['message']}")
        lines.append(f"           fix: {f['fix']}")
    lines += ["", f"== Attack paths to privileged roles ({len(r['attack_paths'])}) =="]
    for p in r["attack_paths"]:
        tag = "ADMIN" if p["is_admin"] else f"score={p['privilege_score']}"
        lines.append(f"- {p['entry']}  ==({p['hops']} hops)==>  "
                     f"{p['target_name']} [{tag}]"
                     + ("  [TRUST LAUNDERING]" if p["laundering"] else ""))
        lines.append("    " + " -> ".join(p["chain"]))
    lines += ["", "== What-if: single fixes ranked by paths eliminated =="]
    for w in r["what_if_fixes"]:
        lines.append(f"- eliminates {w['paths_eliminated']} path(s), "
                     f"{w['paths_remaining']} remain: {w['source']} -> {w['target']}")
        lines.append(f"    fix: {w['fix']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aws-deputy-chain",
                                 description="Offline transitive confused-deputy "
                                             "and trust-laundering analyzer for AWS IAM snapshots.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="analyze a snapshot JSON file")
    a.add_argument("snapshot")
    a.add_argument("--json", action="store_true", help="machine-readable output")
    a.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                   help="exit 2 if any finding is at/above this severity (CI gate)")
    args = ap.parse_args(argv)

    with open(args.snapshot, encoding="utf-8") as fh:
        snapshot = json.load(fh)
    report = DeputyChain(snapshot).analyze()
    print(json.dumps(report, indent=2) if args.json else render_text(report))
    if args.fail_on:
        worst = max((SEVERITY_ORDER[f["severity"]] for f in report["findings"]),
                    default=-1)
        if worst >= SEVERITY_ORDER[args.fail_on]:
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
