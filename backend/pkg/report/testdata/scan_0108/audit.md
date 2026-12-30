## Vulture: verdict `completed`

**PQC readiness:** `0/100 (status complete)`

Findings: 8

| Severity | Finding | Location | Check |
|---|---|---|---|
| `critical` | `SQL injection` | `app/orders.py:17` | `cwe.injection.sql` |
| `high` | `MD5 hash` | `app/auth.py:41` | `cbom.hash.md5` |
| `high` | `Hard-coded credential` | `deploy/settings.py:3` | `cwe.secret.aws_key` |
| `medium` | `Weak hash algorithm` | `app/auth.py:41` | `cwe.crypto.weak_hash` |
| `low` | `HTTP call without a timeout` | ``app/`client`.py:8`` | `chaos.timeout.missing` |
| `low` | `Finding from before check ids` | `app/legacy.py:5` | `  ` |
| `info` | `No retry on a failed call` | `app/client_über.py` | `chaos.retry.missing` |
| `urgent` | `Severity outside the known set` | `app/forms.py:12` | `cwe.input_validation.missing_validation` |
