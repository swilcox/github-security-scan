# github-security-scan

A small CLI that scans a list of GitHub repositories for open security alerts
and prints a colorized summary to the terminal. For each repo it reports:

- **Dependabot** alerts (by severity: critical / high / medium / low)
- **Code scanning** alerts (by severity)
- **Secret scanning** alerts (count of exposed secrets)

Repos are grouped in a YAML config file so you can scan a subset or everything
at once.

## Requirements

- Python 3.12+
- The [`gh`](https://cli.github.com/) CLI, authenticated (`gh auth login`)
  with a token that has access to the repos you want to scan. To read
  Dependabot, code scanning, and secret scanning alerts you need
  `security_events` (or `repo`) scope and admin/security-manager access on
  each repo.

## Install

Using [uv](https://github.com/astral-sh/uv):

```sh
uv sync
```

This installs the `gh-security-scan` script into the project's virtual env.

## Configure

Copy the sample config and edit it to list your repos:

```sh
cp sample-repos.yml repos.yml
```

`repos.yml` is gitignored so your repo list stays local. See
[`sample-repos.yml`](./sample-repos.yml) for the format — repos are organized
into named groups:

```yaml
personal:
  - your-username/project-a
  - your-username/project-b

work:
  - your-org/service-x
```

## Usage

```sh
# Scan every repo across all groups
uv run gh-security-scan

# Scan a single group
uv run gh-security-scan --group personal

# Use a custom config file
uv run gh-security-scan --config /path/to/other.yml

# List available groups
uv run gh-security-scan --list-groups

# Write machine-readable JSON when stdout is piped or redirected
uv run gh-security-scan --group personal | jq .
```

The exit output shows a per-repo breakdown plus a total of open alerts.
Repositories where an alert API is not enabled or not accessible are marked
"not enabled / no access" rather than treated as errors.

When stdout is connected to a terminal, output is a colorized summary. When
stdout is piped or redirected, output is JSON.
