"""Offline RFC 3161 verification with independently obtained GitHub trust material."""

import argparse
import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import ssl
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def utc(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def timestamp_chain(roots, issued):
    raw = roots.read_bytes()
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    for line in raw.decode(encoding).splitlines():
        if not line.strip():
            continue
        for authority in json.loads(line).get("timestampAuthorities", []):
            if authority.get("uri") != "timestamp.githubapp.com":
                continue
            window = authority["validFor"]
            if utc(window["start"]) > issued or ("end" in window and issued >= utc(window["end"])):
                continue
            certs = authority["certChain"]["certificates"]
            yield [ssl.DER_cert_to_PEM_cert(base64.b64decode(c["rawBytes"], validate=True))
                   for c in certs]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("roots", type=Path, help="Trusted JSONL from gh attestation trusted-root")
    parser.add_argument("record", nargs="?", default="0001", help="Four decimal digits")
    args = parser.parse_args()
    require(re.fullmatch("[0-9]{4}", args.record), "Invalid record number.")
    directory = Path(__file__).resolve().parent
    location = directory / "records" / args.record
    if not location.exists():
        location = directory  # Also accept files downloaded together from a release.
    item = json.loads((location / "record.json").read_bytes())
    require(item["version"] == 1 and item["record"] == args.record, "Unexpected record.")
    for name in ("imprint_sha256", "commitment_sha256"):
        require(re.fullmatch("[0-9a-f]{64}", item[name]), "Expected a SHA-256 digest.")
    issued = utc(item["timestamp_utc"])
    require(issued.tzinfo == timezone.utc, "Expected UTC.")
    response = (location / "timestamp.tsr").read_bytes()
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    date = f"{months[issued.month - 1]} {issued.day} {issued:%H:%M:%S %Y} GMT"
    with tempfile.TemporaryDirectory(dir=".") as folder:
        # Relative paths also work with Windows builds using Unix path conventions.
        root = Path(folder).relative_to(Path.cwd()) if Path(folder).is_absolute() else Path(folder)
        ca, chain, receipt = root / "root.pem", root / "chain.pem", root / "response.tsr"
        receipt.write_bytes(response)
        info = subprocess.run(
            ["openssl", "ts", "-reply", "-in", receipt.as_posix(), "-text"],
            capture_output=True)
        require(info.returncode == 0, "Invalid timestamp response.")
        lines = [" ".join(line.split()) for line in info.stdout.decode("ascii", "replace").splitlines()]
        require("Time stamp: " + date in lines, "Timestamp mismatch.")
        require("Hash Algorithm: sha256" in lines, "Unexpected digest algorithm.")
        for certs in timestamp_chain(args.roots, issued):
            require(len(certs) >= 2, "Incomplete timestamp certificate chain.")
            ca.write_bytes(certs[-1].encode("ascii"))
            chain.write_bytes("".join(certs[:-1]).encode("ascii"))
            result = subprocess.run(
                ["openssl", "ts", "-verify", "-in", receipt.as_posix(),
                 "-digest", item["imprint_sha256"], "-CAfile", ca.as_posix(),
                 "-untrusted", chain.as_posix(), "-attime", str(int(issued.timestamp()))],
                capture_output=True)
            if result.returncode == 0:
                print("Verified timestamp and imprint at", item["timestamp_utc"])
                print("The separate commitment requires an opening to check its contents.")
                return
    raise SystemExit("Verification failed. Check the receipt, imprint and historical trust material.")


if __name__ == "__main__":
    main()
