# Conformance Checkers

Python checkers verify `spec/v1.md` and `spec/interp-layer-v1.md` against `testvectors/v1/`. The suite uses only the Python 3.10+ standard library (see `requirements.txt`).

## Run

Run this command from the repository root:

```bash
python3 conformance/check.py
```

## Suites

| Module | Specification | Checks |
| :--- | :--- | ---: |
| `check_rp.py` | `spec/v1.md` | `347 / 347` |
| `check_interp.py` | `spec/interp-layer-v1.md` | `14 / 14` |
| **Total** | **RuleDiff v1** | **`361 / 361`** |

`common.py` implements canonical UTF-8 JSON, domain-separated SHA-256 digests, strict Curve25519 Ed25519 verification, canonical base64, RFC 3339 UTC timestamps, and ISO 8601 durations.
