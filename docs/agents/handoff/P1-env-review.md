# Independent review from the hosted runner

The station subprocess test exercised the public CLI using a fake provider. After killing the host PID only, a live fake Claude retained its inherited lease descriptor. An attempted station restart returned environment_home_leased and refused a duplicate turn. After the actual child exited, restart parked the ambiguous input. This covers the tested POSIX descriptor path on macOS. It does not qualify the observer, all writers or GUI descendants.

Review findings on the initial environment implementation:

1. Section 9.2 defines env unmanage on in-place targets only and explicitly protects managed homes. The initial _unmanage resolves managed_home and removes its surfaces, marker and selected credential link. Refuse the managed target before changes and use a real in-place ledger for in-place unmanage. Assert both marker bytes and user files survive the refusal.
2. The native Codex and pi seed logic recopies raw configuration after checking a short deny list of credential-like keys. Literal values under arbitrary HTTP header keys or experimental_bearer_token pass that filter. Allowlist admitted credential-free structures, refuse unknown sensitive provider sections and check that a rejected seed leaves neither backup nor projection containing the value.
3. Seed O_NOFOLLOW checks on the leaf do not establish authority over symlinked parents of native configuration paths. Refuse unexpected source ancestry before opening a file. Test with an independently owned decoy path.
4. Database and process proof for station exclusivity differ from the durable HL05/09 manager observer. Lost descriptor custody, profile update during an unobservable GUI lifetime and recovery of old uncertain outcomes need independent observation before claiming the lease family.
