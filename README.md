# ProductionTrustVerifierAndGossipMonitor — Repo31

Offline Python standard-library trust-verification and gossip-monitor model. Integrates Repo30 checkpoint verification, Repo29 witness quorum, Repo28 identity/trust, Repo18 trust anchors, and Repo23 ReadinessProof. No production credentials, keys, certificates, identities, monitors, witnesses, connections or evidence are provisioned.

## Commands

    python3 -m ptvg preflight
    python3 -m ptvg evaluate-live
    python3 -m ptvg simulate-synthetic
    python3 -m ptvg verify-audit
    python3 -m ptvg verify-gossip
    python3 -m ptvg verify-bundle
    python3 -m unittest discover -s tests -v

## Implemented

- Explicit algorithm registry for Ed25519, ECDSA P-256/SHA-256 and RSA-PSS/SHA-256, including public-key/signature shape requirements. The verifier interface intentionally returns NOT_VERIFIED for production keys: Python standard library has no supported general X.509/public-key verification implementation.
- Deterministic HMAC test-vector adapter only. Test vectors are synthetic and do not implement the named public-key algorithms.
- Synthetic certificate-chain model for root/intermediate/leaf order, issuer/subject and key-fingerprint binding, CA/keyCertSign constraints, path length, validity windows, leaf EKU purpose, expected leaf name, permitted/excluded subject suffix constraints, and synthetic issuer signatures.
- CRL/OCSP-style revocation record model: serial binding, GOOD/REVOKED/SUSPENDED status, thisUpdate/nextUpdate/max-age freshness and fail-closed authenticity marker.
- Timestamp-token model binds authority ID, TSA fingerprint, evidence digest, issuance time, nonce and policy OID; verifies digest binding, token digest, skew and freshness.
- Independent monitor registry with operator, infrastructure and control-domain separation; signed observation records, cross-monitor checkpoint gossip, fork/split-view, rollback and chain-break detection.
- Production pipeline consumes Repo30, Repo29, Repo28, Repo18 and Repo23 live decisions and fails closed.
- ReadinessProof L3 evidence mapping, redacted hash-chain audit, offline integration bundle.

## Live decision

BLOCK: production verifier NOT VERIFIED; gossip monitors NOT VERIFIED; production checkpoints NOT VERIFIED; witness identities/cosignatures NOT VERIFIED; live quorum 0; readiness L0_BLOCKED; L3 NOT REACHED. Synthetic fixtures never affect this decision.

## In-person production establishment — no action performed

1. **Appoint trust governance.** Independently identify the policy owner, certificate authority, transparency-log operator, TSA, witness operators and monitor operators. Document legal identity, control, separation of duties, incident contacts and revocation authority.
2. **Establish root trust out-of-band.** In person, verify the root CA custody ceremony, HSM boundary, administrators, fingerprint, certificate policy, audit controls and recovery procedure. Independently pin the root fingerprint through a second authenticated channel. Do not import a root merely because it appears in a bundle.
3. **Issue intermediate and leaf certificates.** Have the authorized CA issue intermediate and leaf certificates with constrained path length, critical CA/key-usage extensions, explicit EKU, subject/SAN name constraints, validity windows, algorithm policy and documented key custody. Validate chain signatures using a separately reviewed production crypto provider.
4. **Provision revocation services.** Establish authenticated CRL and OCSP responders. Verify responder signing authority, serial/status binding, thisUpdate/nextUpdate, freshness, nonce behavior where supported, cache policy, revocation propagation and offline fail-closed behavior. Demonstrate revoked and suspended certificates cannot pass.
5. **Establish TSA identity and time.** Verify TSA operator identity, policy OID, signing certificate and trust chain. Bind a unique nonce, exact checkpoint/evidence digest and authenticated issuance time. Validate signature, accuracy, clock source, skew, expiry and token replay handling independently.
6. **Select public-key verifier.** Select a maintained, independently reviewed cryptographic implementation that supports the approved Ed25519, ECDSA P-256 and RSA-PSS profiles. Verify algorithm parameters, encoding, key size/curve, signature malleability rules, key usage, certificate path, revocation and test vectors. Repo31's standard-library fixture verifier is not a production substitute.
7. **Enroll independent monitors.** In person, verify monitor legal/control independence, operator, infrastructure and control-domain separation. Provision each monitor's hardware-backed signing identity under its own authority. Exchange and pin public-key fingerprints out-of-band; define monitor revocation, rotation, availability and evidence retention.
8. **Run independent gossip.** Each monitor retrieves signed tree heads independently from the log and independent mirrors, validates checkpoint signatures, Repo30 inclusion/consistency proofs, Repo29 witness cosignatures, Repo28 principal identity, trust anchors, TSA and freshness. Exchange observations through independently administered channels and compare same log/tree/size/sequence roots.
9. **Exercise incident scenarios.** Demonstrate alert and evidence preservation for split views, forked roots, rollback, chain breaks, stale observations, monitor collusion, revoked monitor keys, expired certificates, stale/revoked OCSP/CRL and replayed TSA tokens. Test recovery and key-compromise procedures.
10. **Submit independent assurance evidence.** Two independent reviewers verify trust ceremony records, certificate path, revocation response, TSA token, verifier test results, monitor registry, signed observations, gossip alerts, witness quorum and Repo30 checkpoint evidence. Submit to ReadinessProof; only its authorized independent evidence process may close L3 gaps.

No real keys, certificates, identities, witnesses, monitors, timestamps or checkpoints were created or enrolled.

## Security limitations

Python standard library has no built-in general X.509 parser/chain verifier or Ed25519/ECDSA/RSA-PSS verifier. This repository validates a constrained synthetic certificate data model and HMAC-backed fixture signatures only. It does not validate ASN.1 DER, certificate signature algorithms, real name constraints, OCSP/CRL signatures, TSA signatures, hardware-backed keys or production monitor identity. The monitor gossip engine is an offline model, not a live network service. All production assurance states remain NOT VERIFIED.
