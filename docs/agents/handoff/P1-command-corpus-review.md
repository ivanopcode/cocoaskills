# Independent profile command corpus review

Reviewed the native PATH constructor, verified package-to-export projection, retained registration selection and final launch paths. A profile with active exports requires registration decision metadata. Re-selection verifies the historical decision against the selected lock and performs a full executable check before changing the active pointer. The new tests cover A → B → A, a damaged retained B, a second role, an inherited alias and a real fake-vendor child PATH. The handoff accurately distinguishes translated operational predicates from full family qualification.

## Findings

1. The final verifier compares command names and skill source/commit/directory to the expected exports. Its full tool-origin check selects the verification branch from the receipt's own driver. Require the independently derived command kind/driver and immutable tool version to agree with that receipt. Compare the final executable digest to the separately verified tool artifact. Cover a consistent-looking receipt that has the right name/source tuple but an inconsistent driver or artifact origin.
2. launch_plan currently asks for command-root verification only when the incoming fragment advertises a root. The selected profile itself can require one. Verify the incoming lock pin and required-root presence against the actual selected profile for every plan, including valid earlier carrier shapes. The ordinary csk run producer emits the new decision. The shared local consumer must also refuse omission from its input.

Requested changes before acceptance of the full consumer/receipt contract. The namespace and retained-root fixes address the specific missing-registration and straightforward tampered-image cases described in the producer's handoff. Review did not qualify remote hosts or Windows command heads.

## Accepted after repair

The revised consumer loads the selected profile once and compares both its exact lock pin and its complete command-root decision with the supplied fragment before constructing PATH. Full verification uses the verified profile data. During independent export verification, the driver comes from the selected skill command and immutable catalog version. The full verifier compares the executable digest to the selected sealed tool payload or the fixed catalog forwarder; the Go path validates the protected original build receipt against the frozen source, command, source directory, target and result digest. Historical activation performs that verification before changing the active registration.

Independent rerun of the updated tests/test_agent_command_corpus.py in a private checkout on macOS: 23 passed in 18.09 seconds. It includes rootless predecessor refusal and retained wrong-driver/rebound-payload controls. The original run before repairs was 20 passed in 9.08 seconds. Evidence: work/.temp/command-review/review-fixed.log. Accepted for the published bounded corpus scope; the producer's unexecuted rows remain identified separately.
