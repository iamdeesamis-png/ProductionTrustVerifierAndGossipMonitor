# Security boundaries

- Offline Python standard library only. No package install, network client, subprocess or shell call in the library.
- Exactly 31 upstream repositories read-only; compare manifest digests before and after.
- No production credentials, private/public keys, certificates, identities, witnesses, monitors, connections, timestamps or checkpoints created.
- Ed25519/ECDSA/RSA-PSS are registry profiles only. Production verification is NOT_VERIFIED; HMAC is synthetic fixture behavior, not public-key cryptography.
- Certificate chain checks operate on a synthetic structured model, not ASN.1/X.509 DER.
- Revocation and TSA records are synthetic models; no authenticated responder or timestamp authority is contacted.
- Gossip observations are synthetic and offline. Independence labels do not establish real-world independence.
- Repo30/29/28/18 integration consumes existing local decision records; does not upgrade their assurance.
- ReadinessProof L3 mapping is evidence inventory only; no gaps close.
- Local hash-chain audit is tamper-evident only, not externally immutable.
- Deployment, execution and release flags are false.
