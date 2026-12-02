#!/usr/bin/env python3
"""Merge the E2E matrix reports and verify every tool was invoked on each provider."""
import json
from pathlib import Path
from tool_matrix import ALL_TOOLS, GROUPS


def main():
    root = Path("remote/e2e-reports")
    rows = []
    bad = []
    for provider in ("silo", "seaweedfs"):
        seen = set()
        for group, members in GROUPS.items():
            path = root / f"{provider}-{group}.json"
            if not path.exists():
                bad.append(f"missing report: {path}")
                continue
            entry = json.loads(path.read_text())
            expected = set(members)
            got = set(entry.get("invoked_tools", []))
            if expected != got:
                bad.append(f"{path} expected {sorted(expected - got)}, unexpected {sorted(got - expected)}")
            overlap = seen & got
            if overlap:
                bad.append(f"duplicated coverage in {provider}: {sorted(overlap)}")
            seen |= got
            for name in members:
                result = entry.get("results", {}).get(name)
                status = result.get("status") if result else "MISSING"
                rows.append((provider, group, name, status))
                if status not in {"PASS", "UNSUPPORTED", "PRECONDITION"}:
                    bad.append(f"{provider}/{group}/{name}: {status}")
        if seen != set(ALL_TOOLS):
            bad.append(f"{provider} tool coverage: missing={sorted(set(ALL_TOOLS)-seen)}")

    counts = {provider: {"PASS": 0, "UNSUPPORTED": 0, "PRECONDITION": 0, "FAIL": 0}
              for provider in ("silo", "seaweedfs")}
    for provider, _, _, status in rows:
        if status in counts[provider]:
            counts[provider][status] += 1
    output = [
        "# 68 S3 tool E2E matrix",
        "",
        "| Provider | Invoked | PASS | UNSUPPORTED | PRECONDITION | FAIL |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for provider, summary in counts.items():
        output.append(
            f"| {provider} | {sum(summary.values())}/68 | "
            f"{summary['PASS']} | {summary['UNSUPPORTED']} | {summary['PRECONDITION']} | {summary['FAIL']} |"
        )
    output += [
        "",
        "Every listed tool was directly invoked via authenticated MCP tools/call.",
        "UNSUPPORTED means the S3 backend returned a recognized feature-not-implemented error.",
        "PRECONDITION means a real S3 request lacked a configured external target/role.",
        "Only PASS represents successful execution. FAIL is a real compatibility/error result and fails CI.",
        "",
        "## Per-tool results",
        "",
        "| Tool | Silo | SeaweedFS |",
        "| --- | --- | --- |",
    ]
    lookup = {(provider, name): status for provider, _, name, status in rows}
    for name in sorted(ALL_TOOLS):
        output.append(
            f"| {name} | {lookup.get(('silo',name),'MISSING')} | "
            f"{lookup.get(('seaweedfs',name),'MISSING')} |"
        )
    summary = "\n".join(output) + "\n"
    print(summary)
    Path("remote/e2e-summary.md").write_text(summary)
    if bad:
        raise AssertionError("\n".join(bad))


if __name__ == "__main__":
    main()
