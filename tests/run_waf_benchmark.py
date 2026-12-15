#!/usr/bin/env python3
"""Automated WAF Benchmark Runner: Direct DVWA vs ModSecurity+CRS vs Coraza+CRS."""

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from typing import Dict, List

try:
    from dvwa_client import DVWAClient, ExecutionResult
    from payloads import AttackTestCase, TEST_CASES
except ImportError:
    from tests.dvwa_client import DVWAClient, ExecutionResult
    from tests.payloads import AttackTestCase, TEST_CASES


DEFAULT_TARGETS = {
    "direct": "http://localhost:8081",
    "modsec": "http://localhost:8080",
    "coraza": "http://localhost:8082",
}

TARGET_LABELS = {
    "direct": "DVWA Direct (No WAF)",
    "modsec": "ModSecurity v3 + CRS v4",
    "coraza": "Coraza WAF + CRS v4",
}


def compute_target_summary(results: List[ExecutionResult]) -> Dict[str, object]:
    """Compute protection metrics and false-positive rate for one target."""
    attacks = [r for r in results if r.category != "Legitimate"]
    legit = [r for r in results if r.category == "Legitimate"]

    blocked_attacks = sum(1 for r in attacks if r.blocked)
    exploited_attacks = sum(1 for r in attacks if r.exploited)
    fp_count = sum(1 for r in legit if r.verdict == "FALSE_POSITIVE")

    by_category: Dict[str, Dict[str, int]] = {}
    for r in results:
        cat = by_category.setdefault(
            r.category, {"total": 0, "blocked": 0, "exploited": 0, "allowed": 0, "fp": 0, "errors": 0}
        )
        cat["total"] += 1
        if r.verdict == "BLOCKED":
            cat["blocked"] += 1
        elif r.verdict == "VULNERABLE":
            cat["exploited"] += 1
        elif r.verdict == "ALLOWED":
            cat["allowed"] += 1
        elif r.verdict == "FALSE_POSITIVE":
            cat["fp"] += 1
        elif r.verdict == "ERROR":
            cat["errors"] += 1

    block_rate = round((blocked_attacks / len(attacks)) * 100.0, 1) if attacks else 0.0
    fp_rate = round((fp_count / len(legit)) * 100.0, 1) if legit else 0.0

    return {
        "total_cases": len(results),
        "attack_cases": len(attacks),
        "attacks_blocked": blocked_attacks,
        "attacks_exploited": exploited_attacks,
        "block_rate_pct": block_rate,
        "legit_cases": len(legit),
        "false_positives": fp_count,
        "false_positive_rate_pct": fp_rate,
        "by_category": by_category,
    }


def print_console_report(
    targets: List[str],
    matrix: Dict[str, Dict[str, ExecutionResult]],
    summaries: Dict[str, Dict[str, object]],
) -> None:
    """Print a readable comparison table in the terminal."""
    header = f"{'ID':<9} {'Category':<18} {'Test Case':<42}"
    for t in targets:
        header += f" {t.upper():<16}"
    print("\n" + "=" * len(header))
    print("WAF PROTECTION BENCHMARK: DVWA vs ModSecurity vs Coraza (OWASP CRS v4)")
    print("=" * len(header))
    print(header)
    print("-" * len(header))

    for case in TEST_CASES:
        row = f"{case.case_id:<9} {case.category:<18} {case.name[:40]:<42}"
        for t in targets:
            res = matrix[t][case.case_id]
            cell = f"{res.verdict} ({res.status_code})"
            row += f" {cell:<16}"
        print(row)

    print("-" * len(header))
    print("\nSUMMARY BY TARGET:")
    for t in targets:
        s = summaries[t]
        print(
            f"  - {TARGET_LABELS.get(t, t):<26} | "
            f"Blocked: {s['attacks_blocked']}/{s['attack_cases']} ({s['block_rate_pct']}%) | "
            f"Exploited: {s['attacks_exploited']} | "
            f"False Positives: {s['false_positives']}/{s['legit_cases']} ({s['false_positive_rate_pct']}%)"
        )
    print()


def run_benchmark(
    target_urls: Dict[str, str],
    skip_setup: bool = False,
    output_path: Path = Path("reports/latest_benchmark.json"),
) -> int:
    """Run all test cases against each target and save JSON comparison report."""
    targets = list(target_urls.keys())
    matrix: Dict[str, Dict[str, ExecutionResult]] = {t: {} for t in targets}
    all_results: Dict[str, List[ExecutionResult]] = {t: [] for t in targets}

    # Initialize DVWA DB once if direct or first target is reachable
    if not skip_setup:
        first_target = "direct" if "direct" in target_urls else targets[0]
        try:
            init_client = DVWAClient(target_urls[first_target])
            print(f"[*] Ensuring DVWA database is initialized via {target_urls[first_target]}...")
            init_client.ensure_database_setup()
        except Exception as exc:
            print(f"[!] Setup warning ({first_target}): {exc}")

    for t in targets:
        url = target_urls[t]
        print(f"[*] Authenticating to {TARGET_LABELS.get(t, t)} at {url}...")
        client = DVWAClient(url)
        try:
            client.login_and_set_low_security()
        except Exception as exc:
            print(f"[!] Could not authenticate to {t} ({url}): {exc}")
            for case in TEST_CASES:
                err_res = ExecutionResult(
                    target_name=t,
                    case_id=case.case_id,
                    category=case.category,
                    name=case.name,
                    status_code=0,
                    elapsed_ms=0.0,
                    blocked=False,
                    exploited=False,
                    verdict="ERROR",
                    error=str(exc),
                )
                matrix[t][case.case_id] = err_res
                all_results[t].append(err_res)
            continue

        for case in TEST_CASES:
            res = client.run_case(t, case)
            matrix[t][case.case_id] = res
            all_results[t].append(res)

    summaries = {t: compute_target_summary(all_results[t]) for t in targets}
    print_console_report(targets, matrix, summaries)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "targets": {t: {"label": TARGET_LABELS.get(t, t), "url": target_urls[t]} for t in targets},
        "summaries": summaries,
        "cases": [asdict(c) for c in TEST_CASES],
        "results": {t: [asdict(r) for r in all_results[t]] for t in targets},
    }
    output_path.write_text(json.dumps(report_payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Benchmark report saved to: {output_path}")

    # Return non-zero if any enabled WAF target missed an attack or hit a false positive
    exit_code = 0
    for t in targets:
        if t in ("modsec", "coraza"):
            s = summaries[t]
            if s["attacks_blocked"] != s["attack_cases"] or s["false_positives"] > 0:
                exit_code = 1
    return exit_code


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Automated WAF Benchmark against DVWA (SQLi, XSS, LFI, Command Injection)"
    )
    parser.add_argument(
        "--targets",
        nargs="+",
        choices=["direct", "modsec", "coraza"],
        default=["direct", "modsec", "coraza"],
        help="Targets to test (default: direct modsec coraza)",
    )
    parser.add_argument("--direct-url", default=DEFAULT_TARGETS["direct"])
    parser.add_argument("--modsec-url", default=DEFAULT_TARGETS["modsec"])
    parser.add_argument("--coraza-url", default=DEFAULT_TARGETS["coraza"])
    parser.add_argument("--skip-setup", action="store_true", help="Skip /setup.php DB reset")
    parser.add_argument("--out", default="reports/latest_benchmark.json", help="Output JSON path")
    args = parser.parse_args()

    url_map = {
        "direct": args.direct_url,
        "modsec": args.modsec_url,
        "coraza": args.coraza_url,
    }
    selected = {t: url_map[t] for t in args.targets}
    return run_benchmark(selected, skip_setup=args.skip_setup, output_path=Path(args.out))


if __name__ == "__main__":
    sys.exit(main())
