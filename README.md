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

Install the project and its Python dependency with uv:

```bash
uv sync
```

## Usage

Watch the default Downloads directory:

```bash
uv run file_analyze.py watch
```

Scan one file:

```bash
uv run file_analyze.py scan /path/to/file
```

Restore a quarantined file:

```bash
uv run file_analyze.py restore /path/to/quarantine/sample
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

For archive scans, ClamAV and metadata tools run on the original file. Extracted
members receive lightweight file-type and entropy checks, and progress is
logged every 50 members. This avoids starting expensive scanner processes for
every file in a large archive.

### Understanding a report

The score is a sum of finding weights, not a probability or confidence
percentage:

| Finding severity | Points |
| --- | ---: |
| `info` | 0 |
| `low` | 10 |
| `medium` | 25 |
| `high` | 50 |
| `critical` | 100 |

The verdict thresholds are:

- `clean`: score below 25
- `suspicious`: score from 25 through 99
- `malicious`: score of 100 or more
- `unverifiable`: the scanner could not inspect some content, such as an
  encrypted archive or archive that exceeds safety limits

Each listed finding contributes points. Repeated findings, including findings
from nested archives, are added separately, so a report can have a high score
because of many heuristic findings. In particular, archive members that are
executables or script files are not by themselves proof of malware. A
`malicious` verdict is the result of these rules and thresholds; it is not
confirmation that a file is infected. Likewise, `clean` means no configured
rule crossed the threshold, not a guarantee that a file is safe.

Other report fields:

- **SHA-256** identifies the exact file contents; it can be used to compare
  copies of the file.
- **MIME** and **file type** show what the file appears to be and help detect
  extension mismatches.
- **Entropy** measures byte randomness. High entropy can be normal for
  compressed or encrypted data and is only a heuristic.
- **Findings** list the rules that contributed to the score, with severity,
  explanation, and optional detail.
- **ClamAV** reports `infected: true` when a signature is found, `false` when
  the scan completed without a detection, or `null` when it could not provide
  a result. An error or `null` is not a clean scan.
- **Archive** summarizes discovered entries and expanded size, and includes
  some member paths. Archive member findings may be prefixed with `inner:`.
- **Action** records what the program did. A manual `scan` writes a report but
  does not quarantine the input; watch mode quarantines files classified as
  suspicious or malicious.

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
