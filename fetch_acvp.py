#!/usr/bin/env python3
"""Fetch the NIST ACVP ML-DSA (FIPS 204) test vectors used by validate_acvp.py.
Writes them into ../acvp/. Run once before validate_acvp.py."""
import urllib.request, os

BASE = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/master/"
        "gen-val/json-files/")
FILES = [
    "ML-DSA-keyGen-FIPS204/prompt.json",
    "ML-DSA-keyGen-FIPS204/expectedResults.json",
    "ML-DSA-sigGen-FIPS204/prompt.json",
    "ML-DSA-sigGen-FIPS204/expectedResults.json",
    "ML-DSA-sigVer-FIPS204/prompt.json",
    "ML-DSA-sigVer-FIPS204/expectedResults.json",
]

def main():
    outdir = os.path.join(os.path.dirname(__file__), "..", "acvp")
    os.makedirs(outdir, exist_ok=True)
    for f in FILES:
        dir_, name = f.split("/")
        dst = os.path.join(outdir, f"{dir_}_{name}")
        data = urllib.request.urlopen(BASE + f, timeout=60).read()
        open(dst, "wb").write(data)
        print(f"{len(data):>9} bytes -> {dst}")

if __name__ == "__main__":
    main()
