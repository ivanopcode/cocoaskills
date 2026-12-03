# Relationship to upstream

| Classification | Contract | Local decision |
|---|---|---|
| same | Chapters 07, 24 | Bind work to one writer and keep the inbox outside the session |
| refines | Chapter 07 and CIP-0024 | Call the workbench a station. Level zero co-locates runner and host under one user |
| conflicts | Chapter 07 | Native stations may launch without a host |
| conflicts | home-leases.md | The csk station host owns the lease locally |
| conflicts | CIP-0018 | Propose scoped model and provider fields with machine admission |
| refines | D0021 | Remove the retired ax dependency |
| new | Chapter 24 | Local file mail, MCP pull and one-operation plugin processes |
| conflicts | Manager and launcher command and path names | csk namespace on this machine. Frozen wire names remain exact |
| new | CIP-0036 | Negotiate supported GUI delivery per session and build |
| conflicts | Launcher SPEC §4.3 versus environments §10.1 | Normative interactive/headless split wins for default permissions |
| refines | Frozen manager-config v2/v3 | Credential selectors use successor v5/v6. Machine Claude env uses v9. Earlier shapes stay closed |
| refines | CIP-0016 and D0021 | Explicit csk run/native and station up/hosted entry points take the place of the upstream backend selection and obsolete receiver lanes |
| conflicts | Home-lease HL01–HL11 | Local single-writer exclusion, PID/birth observation and private GUI reservation coexist with the external reservation ledger. Local identity is never presented as evidence from an upstream receiver |
| refines | Upstream package and wire names | Hash-pinned vendor schemas and vectors retain original text and byte identities. Manager-controlled paths and executable prefixes use csk names |
| new | Native control observation | Read-only OpenCode attach shares neither the provider credential nor an input handle |
| refines | GUI observation | Direct-child and singleton binding plus protected instance observation are supported. Unknown release requires reconciliation. No broad scan of other users' or agents' environments |
| refines | Environment-store verification revision 2 §0 and §4 | The offline policy evaluator accepts floors 1–4. Current installed home resolution uses strict local evidence, with no per-launch lowering control. The proposal explicitly leaves successor machine, manifest and lock carriers unallocated. Adoption of degraded launch at levels 1–2 requires allocation and joint review of those carriers. |
| refines | Environments §5.8 and the core identifier grammar | The registry permits dotted server IDs. csk emits bare TOML keys for bare-safe names and quotes a dotted server ID to preserve one logical key. |
| refines | Environments §7.6 | Xcode override paths beneath the operator home can be verified and consented. An explicit selection of an unresolved default produces environment_xcode_default_path_stub. Validate the path for the installed host release before teaching the probe a default. |
| conflicts | local-hosted-launches §§1–2 and its 18 selection cases | The corpus selects or migrates tb-sessiond/ax and a board receiver. The owner excludes both providers. csk run selects its native route without a receiver lookup. csk station up requires a validated local station and never downgrades an unavailable hosted runtime to a native launch |
| refines | In-process manager and unqualified detached launch | Refuse known Claude background/respawn and agy daemon-start forms until a vendor-observed detached holder can retain and release the selected home safely |
| conflicts | Environments §11.1 and csk closed usage diagnostics | Trusted matches identify the selected executable. An absent provider uses the literal `csk-<name>` in its install hint. Echoing an unknown user argument can reveal a credential on a usage-error path |
