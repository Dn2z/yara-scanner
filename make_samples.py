#!/usr/bin/env python3
"""
Creates a small folder of HARMLESS sample files you can scan with the
starter rules, so you can see the scanner work without touching real malware.

    python3 make_samples.py
    python3 yara_scanner.py rules samples --strings

Every file here is plain bytes: the EICAR antivirus test string, or text that
merely *mentions* suspicious things. None of it can run or do anything.

Note: some antivirus products (including Windows Defender) will quarantine
samples/eicar.txt the moment it is created. That is the test file doing its
job - just restore it or skip that sample.
"""

from pathlib import Path

OUT = Path(__file__).parent / "samples"

# "\\" below is a single backslash once Python reads it. Writing it this way
# keeps this source file from being flagged as an EICAR file itself.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

SAMPLES = {
    "eicar.txt": EICAR.encode("ascii"),
    # "MZ" is the magic number every Windows executable starts with.
    "fake_injector.bin": b"MZ\x90\x00 VirtualAllocEx WriteProcessMemory CreateRemoteThread",
    "fake_upx_packed.bin": b"MZ\x90\x00" + b"\x00" * 16 + b"UPX0" + b"\x00" * 8 + b"UPX1",
    "run_key_wide.bin": "Software\\Microsoft\\Windows\\CurrentVersion\\Run".encode("utf-16-le"),
    "encoded_powershell.txt": b"powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
    "clean.txt": b"Just an ordinary text file. Nothing to see here.",
}


def main():
    OUT.mkdir(exist_ok=True)
    for name, data in SAMPLES.items():
        (OUT / name).write_bytes(data)
        print(f"wrote {OUT / name}")
    print(f"\nNow try: python3 yara_scanner.py rules {OUT.name} --strings")


if __name__ == "__main__":
    main()
