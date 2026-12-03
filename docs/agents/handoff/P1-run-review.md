# Independent review of launch, model and machine policy

Reviewed the config migration preimages, system/user merge, package model validation, provider rendering, POSIX exec custody and model catalogue check. The station integration exercised launch_plan with actual admitted profiles, synthetic Claude argv and a real child process. Scope includes code review on the local candidate, with status below identifying required follow-up before a conformance claim.

* Fragment v4 permits typed Codex credential_store.config_overrides. The launcher initially did not apply it. Environments section 10.2 requires the selected cli_auth_credentials_store before provider execution and refusal of conflicting native overrides. Assert argv and post-refusal absence of a child for file/keyring cases.
* Provider configuration introduces an external endpoint, credential variable and model family. The initial schema permits arbitrary ambient environment variable names. Keep the reserved-name exclusions and machine authorization for passing a particular name in the provider extension. Admit the endpoint and source through operator policy. Test a shadowed or unlisted variable using inert fixture strings.
* Confirm pi environment-reference spelling from its versioned native source and include a semantic fixture. Valid JSON containing a variable name by itself is insufficient to establish credential resolution.
* Locked isolation in environments section 12.2 requires an exact conflict when a machine asks for shared against a locked isolated entry. A merge replacing the machine map without first comparing the two values hides the disagreement. Test full marker/link/config preimages on refusal.
* Native station destination selection should bind the observed agent's process to its new session ID. A singleton registry difference alone is insufficient origin proof when unhosted users can also create sessions in the home. Unknown origin parks delivery.

Initial verdict requested changes for the credential-store argv and secret admission paths. No real credential, app or provider registry was queried during review.
