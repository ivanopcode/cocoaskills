# Local repository bindings and workspace consent

An operator can bind a locally installed source to an explicit set of environments in the install invocation.

```sh
csk profile install /absolute/project/profile --env codex_cli --env pi --binding-id team-role
csk env trust list codex_cli
csk env trust remove pi /absolute/project
csk env trust unbind team-role
```

The source and repository root must be existing, distinct-from-home directories with no symlink path components. The Git observer starts under the checked directory handle and verifies the project root, unique root commit and unambiguous credential-free remote. It never fetches. A second check verifies identity and directory descriptors immediately before publishing. The profile registration, private binding and every environment reference share the manager transaction. If one selected environment or root is ineligible, none of the references are published. Role removal retires all of its binding references in the same transaction while retaining independent manual and launch grants.

A repeat of an installed binding ID preserves revoked or lapsed provenance. A fresh binding ID is an explicit new operator event. A binding-derived grant applies only at the exact environment/path pair; scoped revocation affects that pair. The implicit launch record is minted only after launch-plan admission. Existing consent is revalidated against the protected repository identity before use. The separate policy-grant envelope verifier has its own human-enrollment scope.

Tests use an isolated Git fixture to exercise duplicate install, independent IDs/environments, alias and credential-URL refusals, non-repository input, removal and preservation of the other reference. The implementation does not invent an extraction event when no context-extraction operation occurs.

Crash recovery is fail-closed for a new grant. A tagged workspace-binding-grant transaction can commit normally under the original checked handles. If the operation disappears in its prepared or committing phase, grant readers refuse until recovery restores all preimages. This includes the case in which grants.json had already been replaced. A retry can grant after repeating the live source checks. The original eight integration/negative tests include both real journal interruption points and subsequent successful retry. Ordinary installer transactions retain their existing recovery policy.

The final review added a second admission check against the actual graph-derived role name and reopened every source/root component immediately before publication. A published reader observes the binding index, grant set and installed registration under the existing manager lock; a verified empty ledger yields no authority. A durable binding must have exactly one matching reference per selected environment. Retiring a profile preserves historical revoked provenance. Additional controls concurrently replaced the manifest, paused a reader before a partially committed writer, and removed or contradicted each side of the grant/binding/registration relation. The final 16 binding tests passed on macOS.
