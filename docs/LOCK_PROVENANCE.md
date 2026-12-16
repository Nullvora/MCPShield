# Signed lock provenance (candidate)

Install the optional provenance extra from the rc7 tagged source (`python -m pip install ".[provenance]"`) or the exact verified rc7 distribution if separately published on PyPI. This uses Ed25519 from the cryptography library; no custom cryptographic primitive is implemented.

Review the lock locally using review-lock. Independently create/manage an Ed25519 key pair using your approved key-management process; the private key must be an unencrypted PKCS#8 PEM file for this initial CLI (keep offline, with restricted OS permissions; do not put it in the repository or runtime host). Distribute the matching SubjectPublicKeyInfo PEM public key through an authenticated channel. Do not trust a key supplied by the server.

    mcpshield sign-lock approved.lock approved.sig --private-key offline-key.pem --reviewed-sha256 sha256:REVIEWED_HEX
    mcpshield verify-lock-signature approved.lock approved.sig --public-key trusted-public.pem
    mcpshield proxy --lock approved.lock --lock-signature approved.sig --lock-public-key trusted-public.pem --name srv --policy policy.yaml -- reviewed-command

The detached signature is exactly 64 raw bytes. It covers the domain prefix MCPShield/lock-provenance/v1 followed by a NUL byte and the exact lock file bytes, including whitespace and fields outside the legacy pin digest. Signing requires a supplied exact reviewed file digest and validates the bounded lock structure. A new signature file is created exclusively; existing files are never replaced. Signed proxy mode requires all three paths and verifies/uses the same parsed snapshot before starting the child or creating audit/export state. Invalid signatures, wrong keys, malformed locks or missing optional dependency fail without launching the server. Unsigned mode is unchanged when no signature options are supplied.

A signature establishes that the holder of the corresponding private key signed those bytes; identity, key custody and authorization depend on external controls. It does not enforce rollback protection, revocation, time validity, signing-service identity, server/package identity or actual behavior. A previously signed older lock can still verify. Independently control which exact version and public key are permitted; rotate/revoke externally. Use tools.require_pinned:true for rejecting unreviewed tools. Strict/adaptive pin comparison scope is unchanged. No automatic approval, auto-signing, or auto-repin. Do not mistake signed metadata for execution attestation.
