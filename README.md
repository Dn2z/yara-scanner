# YARA Rule Scanner

[![Tests](https://github.com/Dn2z/yara-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/Dn2z/yara-scanner/actions/workflows/tests.yml)

A command-line tool that scans files and folders with [YARA](https://virustotal.github.io/yara/)
rules and reports which rules matched, what they mean, and exactly which
strings matched and where. Ships with five starter rules and a test suite.

## Why YARA matters

YARA is the standard pattern-matching language of malware analysis. Instead
of hunting for one exact file hash, an analyst writes a rule describing what
a malware family or a suspicious *behavior* looks like (strings, byte
patterns, file structure) and then runs it across thousands of files.
Antivirus vendors, incident responders, and threat-intel teams all share
YARA rules, so being able to write and run them is a directly transferable skill.

This tool only reads file bytes. It never executes anything, so it's safe to
point at any file, including real malware samples, as long as you don't run them.

## Features

- Scan a single file or a folder (`--recursive` for subfolders)
- Load one `.yar` file or a whole folder of rules at once
- Show matched strings with their offsets (`--strings`)
- JSON output for scripts and pipelines (`--json`)
- Per-file timeout and size limit so one huge file can't stall a scan
- Meaningful exit codes, so it can fail a CI job when something matches
- 27 automated tests that generate their own harmless samples

## Setup

```bash
git clone https://github.com/Dn2z/yara-scanner.git
cd yara-scanner
pip install -r requirements.txt
```

## Quick start

Generate a folder of harmless sample files, then scan them:

```bash
python3 make_samples.py
python3 yara_scanner.py rules samples --strings
```

(On Windows, use `python` instead of `python3`. Windows Defender may
quarantine `samples/eicar.txt` as soon as it's created. That's the EICAR test
file doing its job, so just restore it or ignore that sample.)

Example output:

```
[MATCH] samples/eicar.txt
  - EICAR_Test_File [test]  severity=info
      Detects the standard EICAR antivirus test string (harmless, used to test scanners)
      $eicar @ 0x0: X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIV...

[MATCH] samples/fake_injector.bin
  - Process_Injection_API_Trio [pe, injection]  severity=medium
      Windows executable referencing the classic remote process injection API trio
      $alloc @ 0x5: VirtualAllocEx
      $write @ 0x14: WriteProcessMemory
      $thread @ 0x27: CreateRemoteThread

[MATCH] samples/run_key_wide.bin
  - Registry_Run_Key_Reference [persistence]  severity=low
      References a Windows 'Run' registry key, a common way programs start at every login
      $run @ 0x0: Software\Microsoft\Windows\CurrentVersion\Run

Scanned 6 file(s): 5 with matches, 0 error(s), 0 skipped.
```

## Usage

```bash
python3 yara_scanner.py RULES TARGET [options]
```

| Option | What it does |
| --- | --- |
| `-r`, `--recursive` | Scan subfolders too |
| `-s`, `--strings` | Show which strings matched and at what offset |
| `--json` | Print the full report as JSON |
| `--timeout N` | Per-file timeout in seconds (default 60) |
| `--max-size-mb N` | Skip files bigger than N MB (default 200) |
| `--max-instances N` | Max matches shown per string (default 5) |

`RULES` can be a single `.yar` file or a folder. `TARGET` can be a file or a folder.

**Exit codes:** `0` nothing matched, `1` at least one rule matched, `2` error
(bad rules, missing path). That makes it easy to use in a script or CI job.

## The starter rules

| Rule | What it flags | Severity |
| --- | --- | --- |
| `EICAR_Test_File` | The standard antivirus test string | info |
| `Process_Injection_API_Trio` | A Windows executable referencing `VirtualAllocEx`, `WriteProcessMemory` and `CreateRemoteThread` together | medium |
| `PowerShell_Encoded_Command` | PowerShell run with a long Base64 `-EncodedCommand` | medium |
| `UPX_Packed_PE` | A Windows executable packed with UPX | low |
| `Registry_Run_Key_Reference` | A reference to the Windows `Run` startup key (ASCII or UTF-16) | low |

These are **heuristics**, not verdicts. Legitimate software uses all of these
techniques too, which is why each rule's metadata says so. In real analysis
you'd treat a match as a lead to investigate further.

## Writing your own rule

A rule has three parts: metadata, the strings to look for, and a condition.

```yara
rule My_First_Rule : example
{
    meta:
        description = "Flags files that mention a suspicious URL path"
        severity = "low"

    strings:
        $path = "/gate.php" ascii
        $agent = "Mozilla/4.0 (compatible)" ascii

    condition:
        any of them
}
```

Save it as `rules/my_rule.yar` and run the scanner again. It's picked up
automatically. Two things worth knowing:

- `uint16(0) == 0x5A4D` checks that a file starts with `MZ`, the signature of
  a Windows executable. The starter rules use it so a text file that merely
  *mentions* an API name doesn't match.
- `ascii wide` matches both plain text and UTF-16 text, which Windows programs
  use internally.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

The tests build their own harmless samples on the fly and check that each
rule fires when it should and, just as importantly, stays quiet when it shouldn't.

## Extending this project

- Add more rules (for example, rules for common packers, suspicious scripts or ransomware notes)
- Pull community rules from [YARA-Rules](https://github.com/Yara-Rules/rules) and scan with them
- Scan running-process dumps or memory images
- Combine with [pe-file-analyzer](https://github.com/Dn2z/pe-file-analyzer) and
  [ioc-extractor](https://github.com/Dn2z/ioc-extractor) into one triage tool

## Disclaimer

This tool is for defensive security research and learning. Always analyze
untrusted files in an isolated, offline virtual machine with reverting
snapshots, never on your host machine.

## License

MIT. See [LICENSE](LICENSE).
