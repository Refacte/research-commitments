# Research commitments

This repository publishes dated cryptographic commitments. The underlying inputs remain confidential.

| Record | Receipt time (UTC) | Evidence |
| --- | --- | --- |
| [0001](records/0001/record.json) | 2026-12-17 15:16:04 | [RFC 3161 receipt](records/0001/timestamp.tsr) · [Immutable release](https://github.com/Refacte/research-commitments/releases/tag/record-0001) |

## Two distinct checks

1. The **receipt time** applies to the SHA-256 message imprint in `imprint_sha256`. The timestamp authority signed that imprint. The receipt alone does not identify the input or the depositor.
2. The **release time** applies to the public record, including `commitment_sha256`. This separate salted commitment was created later. The earlier receipt does not timestamp it.

A verifier can authenticate the receipt and the release now. Checking what the commitment represents requires an opening. These records make no claim of authorship, priority or correctness.

## Verify the receipt

Use Python 3.10 or later, OpenSSL 3 and a recent GitHub CLI. Obtain the trusted roots independently with the first command. Run the second from the checkout or alongside the downloaded record and receipt. It works offline.

```sh
gh attestation trusted-root > trusted-root.jsonl
python verify.py trusted-root.jsonl 0001
```

The verifier checks the signed time and message imprint using the timestamp authority's chain valid at that time. Keep the authenticated trust material for later checks if the authority rotates its certificates. See [GitHub's trust guidance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline) and [OpenSSL timestamp verification](https://docs.openssl.org/3.5/man1/openssl-ts/).

## Verify the public release

The signed release statement binds the Git revision and the attached files. Run these commands with the GitHub CLI. Run the last two from the directory containing the two downloaded assets.

```sh
gh release verify record-0001 --repo Refacte/research-commitments --format json
gh release verify-asset record-0001 record.json --repo Refacte/research-commitments
gh release verify-asset record-0001 timestamp.tsr --repo Refacte/research-commitments
```

## Commitment format, version 1

Let `H` be SHA-256 returning 32 raw bytes. Concatenate the ASCII bytes of `research-commitment/v1`, one zero byte, a fresh 32-byte secret random salt and the 32 bytes of `H(input)`. Hash that concatenation and encode the result as lowercase hexadecimal.

```python
from hashlib import sha256

def commitment(data: bytes, salt: bytes) -> str:
    if len(salt) != 32:
        raise ValueError("Expected 32 salt bytes")
    return sha256(b"research-commitment/v1\x00" + salt + sha256(data).digest()).hexdigest()
```

An opening supplies the original input bytes and the salt. Compare the result with `commitment_sha256`. The verification script handles the receipt only and never needs the input or salt.
