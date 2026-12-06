<div align="center">

<img src="docs/icon.svg" width="88" height="88" alt="sigmatest">

# sigmatest

**See which events your rules catch.**

`sigmatest` is a small detection-engineering tool written in **Go**. It parses **Sigma rules** with a hand-written parser, prints each one as a **readable query**, and runs it against a **JSON Lines log** so you can see exactly which events fire which rule. The printed query and the matcher come from the same AST, so what you read is what runs.

[![Go](https://img.shields.io/badge/Go-1.27%2B-4cb3f0?style=flat-square&logo=go&logoColor=white&labelColor=0d3a55)](go.mod)
[![Dependencies](https://img.shields.io/badge/deps-yaml.v3%20only-4cb3f0?style=flat-square&labelColor=0d3a55)](go.mod)
[![Input](https://img.shields.io/badge/logs-JSON%20Lines-4cb3f0?style=flat-square&labelColor=0d3a55)](#log-format)
[![Tests](https://img.shields.io/badge/tests-go%20test-4cb3f0?style=flat-square&logo=go&logoColor=white&labelColor=0d3a55)](#verification--testing)

[**Website**](https://swayam5342.github.io/sigmatest/) &nbsp;&middot;&nbsp; [Demo](#demo) &nbsp;&middot;&nbsp; [Quick Start](#quick-start) &nbsp;&middot;&nbsp; [Example Output](#example-output) &nbsp;&middot;&nbsp; [Supported Sigma](#supported-sigma) &nbsp;&middot;&nbsp; [Architecture](#architecture)

</div>

<br>

## Table of Contents

| | |
| :--- | :--- |
| **Overview** | [Demo](#demo) &middot; [How It Works](#how-it-works) &middot; [Example Output](#example-output) |
| **Setup** | [Prerequisites](#prerequisites) &middot; [Quick Start](#quick-start) &middot; [Flags](#flags) |
| **Reference** | [Supported Sigma](#supported-sigma) &middot; [Query Format](#query-format) &middot; [Log Format](#log-format) &middot; [Sample Rules](#sample-rules) &middot; [Architecture](#architecture) |
| **Testing** | [Verification & Testing](#verification--testing) |

<br>

## Demo

<p align="center">
  <img src="docs/demo.gif" alt="sigmatest printing a Sigma rule, running it over a log with a malformed line, then running all four sample rules over the 12-event sample log" width="100%">
</p>

| | Command | What it shows |
| :---: | :--- | :--- |
| 1 | `cat rules/lsass_access.yml` | A Sigma rule: Sysmon event 10 targeting `lsass.exe`. |
| 2 | `go run . -logs testdata/mixed.jsonl` | The malformed line 2 is reported on stderr and skipped; the rule still catches lines 1 and 3, including the upper-case `LSASS.EXE`. |
| 3 | `go run . \| cut -c -135` | All four sample rules over the 12-event sample: 6 hits (event lines cut to fit the frame). |

> [!TIP]
> The demo is scripted with [VHS](https://github.com/charmbracelet/vhs). Regenerate it from the repo root with `vhs docs/demo.tape` (needs `pwsh`, `go` and `cut` on `PATH`).

<br>

## How It Works

| | Step | What happens |
| :---: | :--- | :--- |
| 1 | **Load** | Every `*.yml` in the rules directory is read, sorted by path. |
| 2 | **Compile** | Each `detection` block becomes a field matcher; the `condition` string is parsed into `AND` / `OR` / `NOT` nodes. |
| 3 | **Render** | The compiled tree prints itself as a query, for example `(EventID="10" AND TargetImage="*\lsass.exe")`. |
| 4 | **Match** | The same tree is evaluated against every log line. |
| 5 | **Report** | Each rule shows its level, title, query, hit count and the matching lines; a summary line closes the run. |

> [!NOTE]
> A rule that fails to compile, or a log line that isn't valid JSON, is reported on stderr and skipped. The rest of the run continues.

<br>

## Example Output

Run against the bundled sample (12 events, 4 rules):

```text
[high] Encoded PowerShell Command Line  (rules/encoded_powershell.yml)
  query: (((CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*") AND Image="*\powershell.exe") AND NOT ParentImage="*\msiexec.exe")
  hits:  1
    line 2: {"EventID":1,"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -NoP -enc SQBFAFgA",...}

[critical] LSASS Process Memory Access  (rules/lsass_access.yml)
  query: (EventID="10" AND TargetImage="*\lsass.exe")
  hits:  1
    line 7: {"EventID":10,"SourceImage":"C:\\Users\\bob\\AppData\\Local\\Temp\\procdump64.exe",...}

[medium] Office Application Spawning Shell  (rules/suspicious_parent.yml)
  query: ((Image="*\cmd.exe" OR Image="*\powershell.exe") AND (ParentImage="*\winword.exe" OR ParentImage="*\excel.exe"))
  hits:  2
    line 4: {"EventID":1,"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami /priv",...}
    line 10: {"EventID":1,"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",...}

[low] Whoami Privilege Discovery  (rules/whoami_recon.yml)
  query: CommandLine=~/(?i)whoami\s+/(all|priv)/
  hits:  2
    line 4: {"EventID":1,"Image":"C:\\Windows\\System32\\cmd.exe","CommandLine":"cmd.exe /c whoami /priv",...}
    line 11: {"EventID":1,"Image":"C:\\Windows\\System32\\whoami.exe","CommandLine":"whoami   /ALL",...}

4 rules, 12 events, 6 hits
```

(Long event lines are shortened here with `...`; the tool prints them in full.)

<br>

## Prerequisites

| Requirement | When |
| :--- | :--- |
| **Go 1.27+** | To build or run. |

<br>

## Quick Start

**1. Run the bundled demo** (from the repo root)

```bash
go run .
```

**2. Point it at your own rules and logs**

```bash
go run . -rules path/to/rules -logs path/to/events.jsonl
```

**3. Or build a binary**

```bash
go build -o sigmatest .
./sigmatest -rules rules -logs logs/sample.jsonl
```

### Flags

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `-rules` | `rules` | Directory of Sigma rule `.yml` files (not recursive). |
| `-logs` | `logs/sample.jsonl` | JSON Lines log file to test against. |

The exit code is `1` when the log file can't be opened or no rule loads, `0` otherwise.

<br>

## Supported Sigma

| Feature | Support |
| :--- | :--- |
| **Selections** | A map ANDs its fields; a list of maps ORs them; a list of values ORs them. |
| **Modifiers** | `contains`, `startswith`, `endswith`, `re`, `all`. |
| **Wildcards** | `*` and `?` in plain values; `\*`, `\?` and `\\` for a literal star, question mark or backslash (so `C:\Users\\*\AppData` is a backslash then a wildcard). Any other backslash is literal. |
| **Null** | `Field: null` matches when the field is absent. |
| **Case** | Matching is case-insensitive, except `re`, which is used as written (add `(?i)` yourself). |
| **Conditions** | `and`, `or`, `not`, parentheses, `1 of X*`, `all of X*`, `1 of them`, `all of them`. Precedence: `not` over `and` over `or`. |

> [!WARNING]
> Not supported, and reported as an error for the rule: keyword (fieldless) selections, other modifiers (`base64`, `base64offset`, `windash`, `cidr` and so on), aggregations (`| count() > 5`), and a `condition` given as a list. Also out of scope: nested or dotted field names, `logsource` filtering, and real SIEM backends.

<br>

## Query Format

| Sigma | Rendered as |
| :--- | :--- |
| `Field: value` | `Field="value"` |
| `Field\|contains: value` | `Field="*value*"` |
| `Field\|startswith: value` | `Field="value*"` |
| `Field\|endswith: value` | `Field="*value"` |
| `Field\|re: pattern` | `Field=~/pattern/` |
| `Field: null` | `Field IS NULL` |
| a list of values | `(Field="a" OR Field="b")`, or `AND` with `\|all` |

Selections combine with `AND`, `OR` and `NOT`, with parentheses wherever a group has more than one member.

<br>

## Log Format

One JSON object per line, with flat field names that match the rule's fields:

```json
{"EventID":10,"SourceImage":"C:\\Temp\\procdump64.exe","TargetImage":"C:\\Windows\\System32\\lsass.exe"}
```

| Rule | Detail |
| :--- | :--- |
| **Numbers** | Kept as exact text, so `EventID: 1` matches `1` but not `11`. |
| **Blank lines** | Skipped silently. |
| **Bad lines** | Anything other than exactly one JSON object (invalid JSON, `null`, trailing data) is reported on stderr and skipped. |
| **Line numbers** | 1-based raw file lines, so they line up with your editor. |
| **Line size** | No limit. |

<br>

## Sample Rules

| File | Level | Detects |
| :--- | :--- | :--- |
| [`encoded_powershell.yml`](rules/encoded_powershell.yml) | high | PowerShell with `-enc` / `-EncodedCommand`, except when started by `msiexec.exe`. |
| [`lsass_access.yml`](rules/lsass_access.yml) | critical | Sysmon event 10 (process access) targeting `lsass.exe`. |
| [`suspicious_parent.yml`](rules/suspicious_parent.yml) | medium | Word or Excel spawning `cmd.exe` or `powershell.exe`. |
| [`whoami_recon.yml`](rules/whoami_recon.yml) | low | `whoami /all` or `whoami /priv`. |

[`logs/sample.jsonl`](logs/sample.jsonl) plants at least one hit and one near miss for each rule: encoded PowerShell from `msiexec` (filtered out), an `EventID` 11 touching `lsass` (wrong event), `cmd` from `explorer` (wrong parent), and a bare `whoami` (no flag).

<br>

## Architecture

| Path | Responsibility |
| :--- | :--- |
| [`main.go`](main.go) | Flags, loading rules and logs, printing the report. |
| [`sigma/node.go`](sigma/node.go) | The AST (`And`, `Or`, `Not`, `FieldMatch`) with `Match` and `String`. |
| [`sigma/condition.go`](sigma/condition.go) | Recursive-descent parser for the `condition` string. |
| [`sigma/rule.go`](sigma/rule.go) | YAML loading and compiling each selection into nodes. |

<details>
<summary><b>Design notes</b></summary>

- **One AST, two uses.** `String()` renders the query and `Match()` evaluates it, so the converter and the matcher cannot drift apart.
- **Everything is a regexp.** Each value compiles once to an anchored, case-insensitive regexp (`eq` is `^v$`, `contains` is `v`, and so on), so matching has one code path and regexp metacharacters in values such as `.` or `(x86)` stay literal.
- **Hand-written on purpose.** Libraries like `sigma-go` and `pySigma` exist; the point here is to show the parsing and matching.

</details>

<br>

## Verification & Testing

```bash
go test ./...
go vet ./...
```
