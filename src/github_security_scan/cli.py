"""
GitHub Security Scanner — checks repos for vulnerability and Dependabot alerts.

Usage:
    gh-security-scan                    # scan all repos
    gh-security-scan --group personal   # scan one group
    gh-security-scan --config path.yml  # use a custom config file
"""

import argparse
import json
import os
import subprocess
import sys

import yaml

# ── ANSI helpers ──────────────────────────────────────────────────────────────

BOLD = "\033[1m"
DIM = "\033[2m"
RESET = "\033[0m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
CYAN = "\033[36m"

SEVERITY_COLORS = {
    "critical": "\033[91m",  # bright red
    "high": RED,
    "medium": YELLOW,
    "low": DIM,
}

SEVERITY_ORDER = ["critical", "high", "medium", "low"]


def color(text, code):
    return f"{code}{text}{RESET}"


# ── GitHub API via gh CLI ─────────────────────────────────────────────────────


def gh_api(endpoint):
    """Call the GitHub REST API through `gh api`. Returns parsed JSON or None."""
    try:
        result = subprocess.run(
            ["gh", "api", endpoint, "--paginate"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            return None
        return json.loads(result.stdout)
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return None


def fetch_dependabot_alerts(repo):
    return gh_api(f"/repos/{repo}/dependabot/alerts?state=open&per_page=100")


def fetch_code_scanning_alerts(repo):
    return gh_api(f"/repos/{repo}/code-scanning/alerts?state=open&per_page=100")


def fetch_secret_scanning_alerts(repo):
    return gh_api(f"/repos/{repo}/secret-scanning/alerts?state=open&per_page=100")


# ── Summarise alerts ──────────────────────────────────────────────────────────


def severity_summary(alerts, severity_key):
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for alert in alerts:
        level = severity_key(alert)
        if level in counts:
            counts[level] += 1
        else:
            counts["low"] += 1
    return counts


def format_counts(counts):
    parts = []
    for sev in SEVERITY_ORDER:
        n = counts[sev]
        label = sev[0].upper()
        c = SEVERITY_COLORS[sev] if n > 0 else DIM
        parts.append(f"{c}{label}:{n}{RESET}")
    return "  ".join(parts)


# ── Display ───────────────────────────────────────────────────────────────────

SEPARATOR = color("─" * 72, DIM)


def summarize_repo(repo, dependabot, code_scanning, secret_scanning):
    dep_ok = dependabot is not None
    dep_alerts = dependabot if dep_ok else []
    dep_counts = severity_summary(
        dep_alerts,
        lambda a: (a.get("security_vulnerability") or a.get("security_advisory") or {})
        .get("severity", "low")
        .lower(),
    )

    # Code scanning
    cs_ok = code_scanning is not None
    cs_alerts = code_scanning if cs_ok else []
    cs_counts = severity_summary(
        cs_alerts,
        lambda a: (a.get("rule") or {}).get("security_severity_level", "low").lower(),
    )

    ss_ok = secret_scanning is not None
    ss_alerts = secret_scanning if ss_ok else []
    ss_count = len(ss_alerts)

    total_issues = sum(dep_counts.values()) + sum(cs_counts.values()) + ss_count

    return {
        "repo": repo,
        "total_open_alerts": total_issues,
        "dependabot": {
            "ok": dep_ok,
            "open_alerts": len(dep_alerts),
            "severity": dep_counts,
        },
        "code_scanning": {
            "ok": cs_ok,
            "open_alerts": len(cs_alerts),
            "severity": cs_counts,
        },
        "secret_scanning": {
            "ok": ss_ok,
            "open_alerts": ss_count,
        },
    }


def print_repo(summary):
    repo = summary["repo"]
    total_issues = summary["total_open_alerts"]
    dependabot = summary["dependabot"]
    code_scanning = summary["code_scanning"]
    secret_scanning = summary["secret_scanning"]

    if total_issues == 0 and dependabot["ok"]:
        status = color("✔ clean", GREEN)
    elif total_issues > 0:
        status = color(f"⚠ {total_issues} alert{'s' if total_issues != 1 else ''}", RED)
    else:
        status = color("? could not fetch", YELLOW)

    print(f"\n{BOLD}{CYAN}{repo}{RESET}  {status}")
    print(SEPARATOR)

    # Dependabot
    if not dependabot["ok"]:
        print(f"  {'Dependabot':<20} {color('not enabled / no access', DIM)}")
    elif dependabot["open_alerts"] == 0:
        print(f"  {'Dependabot':<20} {color('no open alerts', GREEN)}")
    else:
        print(f"  {'Dependabot':<20} {format_counts(dependabot['severity'])}")

    # Code scanning
    if not code_scanning["ok"]:
        print(f"  {'Code scanning':<20} {color('not enabled / no access', DIM)}")
    elif code_scanning["open_alerts"] == 0:
        print(f"  {'Code scanning':<20} {color('no open alerts', GREEN)}")
    else:
        print(f"  {'Code scanning':<20} {format_counts(code_scanning['severity'])}")

    # Secret scanning
    if not secret_scanning["ok"]:
        print(f"  {'Secret scanning':<20} {color('not enabled / no access', DIM)}")
    elif secret_scanning["open_alerts"] == 0:
        print(f"  {'Secret scanning':<20} {color('no open alerts', GREEN)}")
    else:
        ss_count = secret_scanning["open_alerts"]
        lbl = f"{ss_count} exposed secret{'s' if ss_count != 1 else ''}"
        print(f"  {'Secret scanning':<20} {color(lbl, RED)}")

    return total_issues


# ── Config ────────────────────────────────────────────────────────────────────

DEFAULT_CONFIG = os.path.join(os.getcwd(), "repos.yml")


def load_config(path):
    try:
        with open(path) as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        print(color(f"Error: config file not found: {path}", RED), file=sys.stderr)
        sys.exit(1)


def resolve_repos(config, group=None):
    if group:
        repos = config.get(group)
        if repos is None:
            print(
                color(f"Error: group '{group}' not found in config.", RED),
                file=sys.stderr,
            )
            print(
                f"Available groups: {', '.join(config.keys())}",
                file=sys.stderr,
            )
            sys.exit(1)
        return repos

    seen = set()
    result = []
    for repos in config.values():
        for r in repos:
            if r not in seen:
                seen.add(r)
                result.append(r)
    return result


def output_json(payload):
    print(json.dumps(payload, indent=2, sort_keys=True))


# ── Main ──────────────────────────────────────────────────────────────────────


def main():
    parser = argparse.ArgumentParser(
        description="Scan GitHub repos for security alerts."
    )
    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG,
        help="Path to YAML config file (default: ./repos.yml)",
    )
    parser.add_argument(
        "--group",
        help="Only scan repos in this group",
    )
    parser.add_argument(
        "--list-groups",
        action="store_true",
        help="List available groups and exit",
    )
    args = parser.parse_args()
    json_output = not sys.stdout.isatty()

    config = load_config(args.config)

    if args.list_groups:
        if json_output:
            output_json(
                {
                    "groups": [
                        {"name": name, "repo_count": len(repos), "repos": repos}
                        for name, repos in config.items()
                    ]
                }
            )
            return

        for name, repos in config.items():
            print(f"{color(name, CYAN)} ({len(repos)} repo{'s' if len(repos) != 1 else ''})")
            for r in repos:
                print(f"  - {r}")
        return

    repos = resolve_repos(config, args.group)
    group_label = args.group or "all"

    if not json_output:
        print(
            f"\n{BOLD}GitHub Security Scan{RESET}  "
            f"{DIM}group={group_label}  repos={len(repos)}{RESET}"
        )
        print(color("═" * 72, DIM))

    total = 0
    summaries = []
    for repo in repos:
        dep = fetch_dependabot_alerts(repo)
        cs = fetch_code_scanning_alerts(repo)
        ss = fetch_secret_scanning_alerts(repo)
        summary = summarize_repo(repo, dep, cs, ss)
        summaries.append(summary)
        total += summary["total_open_alerts"]
        if not json_output:
            print_repo(summary)

    if json_output:
        output_json(
            {
                "group": group_label,
                "repo_count": len(repos),
                "total_open_alerts": total,
                "repositories": summaries,
            }
        )
    else:
        print(f"\n{color('═' * 72, DIM)}")
        if total == 0:
            print(color("  All clear — no open security alerts found.", GREEN))
        else:
            print(color(f"  Total open alerts: {total}", RED))
        print()


if __name__ == "__main__":
    main()
