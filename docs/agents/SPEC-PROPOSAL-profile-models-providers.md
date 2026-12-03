# CIP-NNNN — Profile-scoped model defaults and provider declarations

- Status — Draft for operator review
- Created — 2026-12-03
- Owner — Unassigned
- Related — CIP-0018, D0018, D0032, environments §§7.4, 10.3, 12.1
- Affects — Profile package identity, launch selection and native provider settings

## Summary

Permit the root role package to declare default model and effort per agent and a bounded provider table for environments that support native providers. The complete package pin covers the declaration. Older agents receive no synthesized model choice. Machine authority still controls which credential variables can be passed.

## Motivation and user stories

An operator installs a developer role that prefers one inference provider while a reviewer uses another. The two homes must launch with different defaults. An operator can supply a one-off model without editing either package. A profile author should be able to publish the provider's URL and model IDs without receiving any credentials.

## Current state

CIP-0018 lines 252–258 exclude model selectors, provider tables and endpoints from the Codex settings surface. Environments §10.3 limits profile influence over argv and environment values. The launcher SPEC §4.3 defines machine defaults. The private implementation adds agent-models.json as a root-package companion. It preserves the existing agent-context wire schema.

## Design

### Options considered

An untyped native config overlay would inherit the vendor's full execution surface, including hooks and arbitrary environment settings. A machine-only provider catalogue would keep credentials local but require separate role distribution and provider setup on each machine. A closed, pinned provider declaration supports role portability and a bounded native projection.

### Recommendation

Add this independently versioned companion. Any change requires a new package pin.

```json
{
  "schema_version": 1,
  "models": {
    "codex_cli": {"model": "team/reviewer", "effort": "high"},
    "pi": {"model": "team/reviewer"}
  },
  "providers": {
    "codex_cli": {
      "team": {
        "endpoint": "https://inference.example/v1",
        "env_name": "TEAM_INFERENCE_KEY",
        "models": ["reviewer"]
      }
    }
  }
}
```

Resolve each selector independently from explicit launcher option, root role, then machine defaults. A native model argument after the delimiter takes precedence. The native provider catalogue validates model names when available. The manager renders a typed vendor configuration per home. Codex uses a TOML provider table and env_key, OpenCode an OpenAI-compatible provider and an environment substitution, and pi its models.json provider with an environment reference. A selector or endpoint change must revalidate the managed part of the file before the next launch.

## Security considerations

Reject literal keys, URL userinfo, queries, fragments, arbitrary native flags and extra fields. Check each requested variable against the manager's reserved-name and passable_env_names rules. A missing reference fails before executing the agent. Never echo vendor model-list output or inline the credential in generated files. Restrict declarations to the pinned root package. The operator reviewing a new endpoint is authorizing a new recipient of credential-backed traffic. A future machine grant can bind a credential reference to an exact endpoint, provider and approved root generation. Keyring reference resolution needs a separately authorized recipient and secret-delivery strategy.

## Compatibility and migration

An absent companion yields existing defaults. Package-client negotiation must precede publishing a required provider declaration to older managers. Existing v1–v4 launch fragments remain closed. Model defaults live at the launch boundary. They cannot silently acquire a slot in a historical fragment.

## Specification changes

Specify closed per-adapter target fields, immutable declaration identity, precedence, endpoint syntax, credential reference admission and handling of collisions with native seed files. Allocate separate errors for a provider collision, unavailable credential reference and unknown required model. Decide the schema for a destination-bound machine grant before treating the prototype as an interoperable permission model.

## Implementation plan

Allocate the companion (1 LU). Adopt bounded native projection and lock/seed update semantics (2 LU). Freeze cross-implementation byte and failure vectors (1 LU). Add keyring-backed injection only after destination custody is specified.

## Test plan

Exercise launch argv and exit status, credential-variable absence, a malformed endpoint, reserved environment names, a changed native destination, colliding provider IDs, mixed old/new managers and byte-preserving rejection. Test the resolved provider with disposable accounts separately on each supported OS.

## Open questions for the operator

1. Should approval of a provider endpoint be a machine-wide mapping or a per-generation receipt?
2. Should named role defaults select only models declared by the profile, or also allow vendor catalogue names?
3. Which keyring broker may release a reference to a native provider, and how should a failed or revoked grant appear?
