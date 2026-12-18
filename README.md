# File Analyzer

A single-file Python utility that monitors the Downloads directory or scans an
individual file. It identifies file types, checks known malware signatures,
inspects archives and metadata, calculates entropy, and writes JSON and
Markdown reports.

## Features

- Watches `~/Downloads` for new files
- Scans a file on demand
- Checks MIME types and extension mismatches
- Calculates Shannon entropy
- Supports YARA rules and ClamAV
- Inspects archive contents with safe extraction limits
- Quarantines suspicious or malicious files
- Restores quarantined files
- Writes atomic JSON and Markdown reports
- Deduplicates repeated filesystem events

## Requirements

- Python 3.10 or newer
- Python package: `watchdog`

Optional tools improve detection:

- `file`
- `exiftool`
- `clamdscan` or `clamscan`
- `7z`
- `yara`

Install the Python dependency in a virtual environment:

```bash
python3 -m venv .venv
.venv/bin/pip install watchdog
```

## Usage

Watch the default Downloads directory:

```bash
./.venv/bin/python file_analyze.py watch
```

Scan one file:

```bash
./.venv/bin/python file_analyze.py scan /path/to/file
```

Restore a quarantined file:

```bash
./.venv/bin/python file_analyze.py restore /path/to/quarantine/sample
```

Restore to a specific directory:

```bash
./.venv/bin/python file_analyze.py restore /path/to/quarantine/sample --to ~/Downloads
```

Override working directories:

```bash
./.venv/bin/python file_analyze.py watch \
  --downloads ~/Downloads \
  --quarantine ~/.quarantine \
  --reports ~/.scan_reports \
  --yara-rules ~/.yara_rules
```

The path options can also be used with the `scan` and `restore` commands.

## Output

Reports are written to `~/.scan_reports` by default. Each report includes:

- SHA-256 hash
- MIME type and file description
- Entropy
- Severity-weighted score
- Clean, suspicious, malicious, or unverifiable verdict
- ClamAV and EXIF metadata
- Archive contents and extraction findings

A scan is written as a `.json` file for automation and a `.md` file for human
readability.

The log is written to `scanner.log` in the reports directory.

## Quarantine

By default, watch mode moves suspicious and malicious files to
`~/.quarantine`. Quarantine names include a timestamp, a short unique
identifier, and the original file name. This prevents separate samples with the
same name from overwriting each other.

The `restore` command removes the quarantine prefix and restores the file to
the Downloads directory unless `--to` is supplied.

## YARA Rules

Place YARA rule files in `~/.yara_rules`. Files ending in `.yar` or `.yara`
are discovered recursively.

## Safety Limits

Archive analysis is capped at:

- 3 recursion levels
- 500 MiB expanded size
- 2000 extracted files

Archives that exceed these limits are not extracted. Encrypted archives and
other unverifiable cases receive an `unverifiable` verdict.
