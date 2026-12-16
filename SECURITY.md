# AcceptanceProof security boundary

- Python standard library only; no network clients, sockets, subprocess, eval or exec.
- Upstream repositories are read-only. Their manifests and recorded test reports are inspected; upstream tests are not executed or rewritten.
- Only ~/work/AcceptanceProof/ receives new files.
- RecoveryProof errata is reverified against exact original line hashes and original LIVE_LOG prefix. A mismatch or unrelated board error fails acceptance.
- Historical LIVE_LOG inversion remains present; no rewrite, deletion or timestamp normalization occurs.
- Synthetic ALLOW is a decision-record-only fixture. No execution capability, token or release action exists.
- Live evidence is fail-closed; missing identity, authority, trust, attestation, transparency, signer or dependency evidence cannot be promoted.
- Redaction is best-effort field-name/value filtering; do not place secrets or PII in evidence inputs.
- SHA-256 audit chains detect ordinary tampering but are not immutable against a privileged complete rewrite.
