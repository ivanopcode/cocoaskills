# Codex seed history and explicit origin adoption

The current writer creates revision C seeds. It strips the two complete native top-level tables for project trust and MCP, keeps the decoded values of all admitted remaining settings, and preserves native bytes. The marker records C and the sorted MCP server names. On resolve, the current writer reports the stored B/C exclusion; for A it reports ungoverned names and the re-provision hint. A pre-rule marker reports unknown inheritance and an empty A inventory has no warning. Status includes the installed writer revision, actual home revision, names and diagnostic. A historic seed revision alone cannot change currency. Resolve/repair/status do not refresh or relabel an existing native seed.

The real CLI tests replay 11 original C provisioning cases including malformed TOML, repeat independent provisioning for deterministic bytes, inspect status and preserve the native source. Nine original existing-home cases cover repair or status of A, B, C and pre-rule homes. The two original A/B writer outputs are used as historical controls and consumed by the present manager without invoking an obsolete writer.

For an existing csk-owned legacy home, inspecting a missing sidecar reports environment_provisioning_origin_required. Adoption requires the operator to supply the original authority in full. For example, an operator who explicitly selected CODEX_HOME at provisioning can supply the following inputs.

```sh
csk env origin adopt codex_cli --profile writing \
  --operator-home "$operator_anchor" --native-root "$original_native_root" \
  --selector-state present-value --selector-value "$original_selector_value" \
  --managed-target "$verified_managed_home" --lock-sha256 "$verified_profile_digest"
csk env origin inspect codex_cli --profile writing
```

Use --selector-state absent with no value for an originally absent selector. For a present empty selector, use --selector-state present-empty --selector-value ''. The input holder checks the existing marker/receipt, current lock, concrete target and every recorded credential entry against the explicitly supplied origin using metadata. The command requires a clean native path outside manager state and rechecks the plan under the manager lock. Only the new record is published. A repeated matching operation returns without a write; a conflicting origin cannot replace the record. Adoption grants no permission to migrate a credential file. Auth data, native settings and live sessions do not enter the adoption transaction.

All 16 published authority cases run against relocated physical fixtures through resolve/repair. Additional tests exercise each selector state, foreign markers, native-root aliases, detached or hard-linked credentials, corrupt records, wrong binding and refusal without side effects. Credential-file open guards cover Python and descriptor entry points. This evidence does not qualify login, token refresh or native Keychain behavior.
