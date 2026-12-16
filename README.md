# AcceptanceProof — Round Table Repo22

AcceptanceProof is an offline Python-standard-library acceptance verifier for the complete 22-repository Round Table evidence system. It reads upstream repositories, manifests, recorded TESTS.txt files, board state, LIVE_LOG, ContinuityProof evidence and RecoveryProof errata. It writes only within AcceptanceProof.

## Run

    python3 -m acceptanceproof evaluate-live
    python3 -m acceptanceproof verify-report
    python3 -m acceptanceproof verify-audit
    python3 -m acceptanceproof verify-bundle

evaluate-live returns success when technical system acceptance passes. The live release verdict is reported separately and remains BLOCK. The command never invokes an executor or release action.

## Acceptance model

- Two criteria per repository: manifest integrity and recorded test-report success.
- System criteria: board genesis-to-head chain and status snapshot; RecoveryProof erratum validation; continuity re-evaluation with the erratum; digest graph; decision monotonicity; temporal freshness; synthetic end-to-end ALLOW decision-record path; live evidence fail-closed BLOCK; original LIVE_LOG preservation.
- Acceptance PASS means the evidence-verification system and its recorded tests meet these technical acceptance criteria. It does not mean production readiness, release authorization or execution permission.
- The 22 upstream repositories are: GateProof, TransportProof, ApkProof, CommsProof, IdentityProof, SignProof, DependencyProof, BuildProof, ReleaseGateProof, ArtifactBindingProof, AttestationProof, TransparencyProof, RoundTable, PluginProof, PolicyProof, AuthorityProof, ExecutionProof, BoundaryProof, TrustAnchorProof, WitnessProof, ContinuityProof and RecoveryProof.

## Continuity with errata

ContinuityProof's raw historical scan still reports the original LIVE_LOG inversion at line 155. AcceptanceProof verifies RecoveryProof's RecoveryErrata/1 record against the original line 153/155 hashes and preserved original log prefix. If and only if that erratum validates, the board hash chain/status are valid, and the only raw board error is the exact reconciled inversion, the acceptance continuity result is RECONCILED. The original historical line is never edited or hidden. Digest continuity (54 explicit links), decision continuity and repository temporal continuity are rechecked independently.

## Synthetic and live paths

The synthetic ALLOW path builds a fully green synthetic gate set and hashes a SyntheticAcceptanceDecision/1 record only. It creates no execution capability and cannot authorize a release.

The live path consumes current upstream decision records. Current live release verdict is BLOCK. The report lists all blocking decisions and the missing governance evidence, including AuthorityProof 0/3 approvals, missing Muse checkpoint and David approval, no production trust-anchor registry, no production witness quorum, no authenticated attestation, no production transparency checkpoint, no exact production signer binding and blocked dependency policy.

## Evidence and limits

The total test count is aggregated from the 22 existing upstream TESTS.txt reports. These are recorded test-run reports; AcceptanceProof does not rerun upstream suites or modify upstream projects. Local manifest hashes establish byte consistency, not trusted authorship. Board hashes establish chain integrity, not trusted wall-clock time. The RecoveryProof erratum reconciles chronology; it does not authenticate historical timestamps.

Acceptance audit is redacted and SHA-256 hash-chained. The offline bundle binds the report digest, criteria, continuity state, live BLOCK findings and audit head. A local privileged actor could rewrite all local files; hashes are tamper-evident, not immutable.

No network, phone, secrets, spend, signup, installation, actual execution, release, commit, push, publish or GitHub operations.
