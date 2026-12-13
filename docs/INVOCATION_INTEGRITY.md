# Invocation integrity: initial static constraints (candidate)

An opt-in runtime policy can restrict exact tool names to a list of SHA-256 digests of complete, operator-reviewed JSON argument objects. This is a static allowlist, not a user-intent detector, a one-time authorization grant, or proof of server behavior. Use a reviewed lock and existing deny rules as additional controls.

Generate the digest locally from an already reviewed JSON object using the installed library:

    python -c "import json,sys; from mcpshield.proxy.policy import argument_digest; print(argument_digest(json.load(sys.stdin)))" < reviewed-arguments.json

Example policy structure (replace the placeholder with the actual digest):

    mode: enforce
    tools:
      require_pinned: true
    arguments:
      exact_per_tool_sha256:
        send_report: ["sha256:REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS"]

Exact tool name matching only; absent tools retain existing policy behavior, an empty digest list denies every invocation of that tool, and multiple digests allow any exact reviewed object. Key order does not matter; JSON types and array order do. Missing fields, extra fields, or altered destinations do not match. The digest is of parsed arguments, not the full JSON-RPC message; metadata and other protocol fields are not covered. This mechanism is specific to MCPShield's Python JSON encoding and is not a cross-language canonicalization standard. Existing denial and pinning checks still apply. Monitor mode flags without blocking. The constraints are reusable, not single-use and not time-limited.

Do not store sensitive raw arguments in shared policy files; even digests can permit guessing low-entropy values. Existing logs and optional capture settings may still disclose information. Restrict access to reviewed files and policy. No network calls or runtime sandboxing are added. The server can ignore its arguments, and an authorized tool can still cause unintended effects; do not treat a matching digest as proof of legitimate execution.

## Next: externally issued invocation grants (design only)

A future trusted approval service must bind a signed, domain-separated grant to the reviewed complete definition, server identity, authorization context, session, exact canonical invocation, unique nonce and expiry. The runtime must verify against independently configured trust roots and atomically consume the grant before forwarding. Concurrent replay, restarts, grant theft, ambiguous send failures, time rollback and expiry must be handled; no automatic retry after uncertain execution. Neither server annotations nor model-generated approval text are authority. This is not implemented by the static constraint above. Require a separate threat model, key lifecycle, transport integration and adversarial validation before deployment.
