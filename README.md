# rh_cve_digest

Generate a **CSV digest of recent Red Hat security advisories (RHSAs)**, with one row per advisory and affected product. Each row lists the CVEs the advisory addresses.

It queries the [Red Hat Security Data API](https://access.redhat.com/hydra/rest/securitydata) (CSAF format). Unwanted product lines such as EUS, AUS, OpenShift or JBoss can be filtered out. The output goes to stdout, so it's easy to pipe into a file, a spreadsheet, a cron job or a mail script.

## Features

- Pulls advisories released in the last *N* days
- Outputs clean CSV: `RHSA, severity, released_on, product, CVEs`
- Case-insensitive substring filtering to exclude product families you don't run
- Needs only Python 3 and `requests`
- Errors go to stderr, so redirecting stdout never pollutes your CSV

## Requirements

- Python 3.6+
- [`requests`](https://pypi.org/project/requests/)

```bash
pip install requests
# or on RHEL/Fedora:
sudo dnf install python3-requests
```

## Quick start

```bash
git clone https://github.com/claudeahoule/rh_cve_digest.git
cd rh_cve_digest
chmod +x rh_cve_digest.py

# Defaults: last 1 day, no exclusions
./rh_cve_digest.py

# With a config file, saved to a CSV
./rh_cve_digest.py -c rh_cve_digest.conf > digest.csv
```

## Configuration

The config file is JSON. Every key is optional, and you can omit `-c` entirely to use the defaults.

| Key                | Type    | Default | Description |
|--------------------|---------|---------|-------------|
| `days`             | integer | `1`     | How many days back to look for advisories |
| `exclude_products` | list    | `[]`    | Products to skip. Matching is a **case-insensitive substring** match against the product name |

Example:

```json
{
    "days": 3,
    "exclude_products": [
        "Red Hat Enterprise Linux 6",
        "Red Hat OpenShift",
        "Ansible",
        "EUS"
    ]
}
```

A fuller exclusion list is included in [`rh_cve_digest.conf`](rh_cve_digest.conf). It covers EUS/AUS/E4S/TUS streams, OpenShift, OpenStack, JBoss and more.

> **Tip:** Because matching is by substring, a short entry like `"EUS"` excludes every product with "EUS" in its name. Be specific if you only want to drop part of a family.

## Output

CSV with a header row and one row per advisory/product combination:

| Column        | Description |
|---------------|-------------|
| `RHSA`        | Advisory ID |
| `severity`    | `critical`, `important`, `moderate`, `low` |
| `released_on` | Release timestamp (UTC, ISO 8601) |
| `product`     | Affected product, as named in the advisory |
| `CVEs`        | Space-separated list of CVEs fixed by the advisory |

Example (snippet):

```csv
RHSA,severity,released_on,product,CVEs
RHSA-2026:106603,important,2026-12-02T05:44:17Z,Red Hat Enterprise Linux Server (v. 7 ELS),CVE-2026-116124
RHSA-2026:106406,moderate,2026-12-01T23:42:26Z,Red Hat Enterprise Linux Server (v. 7 ELS),CVE-2026-78367 CVE-2026-84837
RHSA-2026:106007,important,2026-12-01T21:00:45Z,Red Hat Enterprise Linux BaseOS (v. 10),CVE-2019-25781
```

An advisory that affects several products appears on several rows, one per product.

## Usage ideas

**Show only critical and important advisories:**
```bash
./rh_cve_digest.py -c rh_cve_digest.conf | grep -E ',(critical|important),'
```

**Run daily from cron and mail the result:**
```cron
0 7 * * * /opt/rh_cve_digest/rh_cve_digest.py -c /opt/rh_cve_digest/rh_cve_digest.conf | mail -s "Red Hat CVE digest" you@example.com
```

**Open it in a spreadsheet:** redirect to `digest.csv` and open it in LibreOffice Calc or Excel.

## How it works

1. Computes a cutoff date (`today - days`) and queries `/csaf.json?after=<date>` for the list of recent advisories.
2. Fetches each advisory's CSAF document from `/csaf/<RHSA>.json`.
3. Extracts the product names and CVE IDs, drops excluded products, and writes the rows as CSV.

## Roadmap

This is a small tool that I'm still growing and where it's headed. Ideas and pull requests are welcome.

- [ ] **JSON output**: an alternative to CSV, for scripting and for feeding other tools
- [ ] **`include_products`**: an allow-list to complement `exclude_products` (but probably going to be mutually exclusive), so you can say "only show me RHEL 9 and 10" instead of excluding everything else
- [ ] **Command-line options**: set `days`, product filters and the output format directly on the command line instead of through the config file only. The config file would remain as the place for persistent defaults.
- [ ] **Component details in the output**: list the affected components for each advisory
- [ ] **Fixed packages in the output**: list the fixed package versions (NEVRAs) for each advisory, so the digest shows exactly what to update to
- [ ] **Sort output**: Everyone likes a sort feature built-in, instead of piping output throug the sort tool, then trying to get the headers back at top, etc...
