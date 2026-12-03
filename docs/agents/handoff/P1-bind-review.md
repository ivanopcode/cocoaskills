# Independent final review of workspace binding and grant recovery

Reviewed the local-repository installation seam, binding and grant storage, exact-directory observations, removal, and the transaction recovery branch against environments §§7.10.1–7.10.5. The prepared/committing journal class identifies a consent-producing transaction. Recovery rolls that transaction back instead of manufacturing consent. A pending journal makes trust reads unavailable. Profile removal plans retirement of the binding and its references alongside removal of the registration. The tests interrupt actual prepare and publication boundaries and exercise multiple bindings, environments and a previously revoked reference.

Initial verdict: changes requested on two facts the journal alone cannot establish.

1. The initial name inferred from agent-context.json can change before the admitted package snapshot is acquired. A held directory descriptor and unchanged repository identity do not bind the manifest name. Before journal preparation, compare the binding's selected identity with the actual alias/name produced by admission. A test should change the manifest during a fixture acquisition and assert there are no active grants for the earlier name.
2. An individually valid active implicit-bind row does not prove its binding or profile is still committed. Check the referenced binding is installed, its complete environment/root/source/profile/trigger tuple matches, and the protected profile registration is present. Missing, malformed or inconsistent records should refuse trust use and retirement until recovery. A nearby control should preserve an independent active explicit grant and a revoked reference after ordinary profile removal.

This review concerns aggregate committed state and crash recovery. It makes no qualified native GUI, hook-consent or external policy-issuer claim. Attended probes and real sessions were outside the review. Follow-up verification is recorded below after producer repairs.

## Final verdict

Accepted for the implemented A1 local profile-add and orphan-recovery scope after producer repairs. BindingEdits now carries the intended profile identity and publication compares it with the admitted graph result. Immediately before journaling, the producer re-opens both exact paths without following any component link and compares both directory and repository identity to its original observation.

Committed active implicit-bind references must now match their binding ID, selected environment, source, trigger, profile and root. Each installed binding must have one reference per environment and a protected matching profile registration. A missing grant side of a nonempty binding index is unknown. A removed binding retains its historical revoked references. The read path serializes nonempty snapshots with the machine mutex and checks recovery inside that lock, closing the read/check race. The preexisting no-authority fast path cannot emit a positive grant.

Independent run after fixes: 16/16 in tests/test_agent_trust_bind.py, macOS arm64 isolated fixtures, exit 0 (36.79 seconds). This includes six orphan/inconsistency plants, a profile identity change during acquisition, a reader overlapping a partly published grant, interrupted journal rollback and an idempotent subsequent retry. Log: work/.temp/profile-recheck-binding-02.log.
