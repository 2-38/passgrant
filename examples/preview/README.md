# Offline preview

[Run the example](../../README.md#preview-one-operation-offline) from the repository root. The fixture contains a complete test chain and a public WebAuthn credential generated locally by the Rust example. Both private keys stay in memory. Repeated runs reuse the files in the repository’s `target/preview` directory even when Cargo builds elsewhere. Its fixed simulation time falls inside the signed interval. Use this credential only for the example.

For your own operation, supply the full chain and a trusted `StoredCredential` or array from the relying party. Obtain these public records, the RP ID and the allowed origins independently of the agent. Repeat `--origin` for multiple origins. Repeat `--revoked` for locally known revoked root or child IDs. Omit `--simulate-at` for the current clock. Keep secrets out of command arguments, including URL queries.

Match the route's scope, method, URL and `--always-step-up` setting. Supply `--amount` and `--currency` as the route would extract them, using the same units and case. The CLI reads no body and contacts no server or key store. It cannot check DPoP, live revocations, approvals or application policy.

## JSON contract (version 1)

With `--json`, read one object from stdout even on failure. Branch on `decision` and `exitCode`. The `reason` code gives the first applicable reason. Treat unrecognized results as inconclusive.

| Exit | Decision | Reason codes |
| --- | --- | --- |
| 0 | `direct` | `direct_scope` |
| 2 | `step_up` | `step_up_scope`, `always_step_up` |
| 3 | `out_of_scope` | `insufficient_scope`, `method_not_allowed_by_mandate`, `host_not_allowed_by_mandate`, `path_not_allowed_by_mandate`, `amount_exceeds_mandate`, `currency_mismatch` |
| 4 | `indeterminate` | `missing_amount`, `missing_currency`, `request_limit`, `custom_constraints` |
| 5 | `verification_failed` | `mandate_expired`, `mandate_revoked`, `unverified_chain` |
| 6 | `invalid_input` | `invalid_arguments`, `invalid_chain`, `invalid_credentials` |

Every result includes `version: 1`, `localOnly: true`, `grantsAccess: false`, a human-readable `notice`, `simulatedAt` (Unix seconds or null) and `revocations` (`none_checked` or `supplied_ids_only`). **A simulated direct result also exits 0.** For current estimates require `simulatedAt` to be null.

After full verification, definite mismatches take precedence over missing information. A monetary constraint without its corresponding input, a request limit without a live counter, or a custom constraint leaves the estimate indeterminate. Otherwise the final mandate's direct scope wins over an overlapping approval scope unless the route forces approval.
