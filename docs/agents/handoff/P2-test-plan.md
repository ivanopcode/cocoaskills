# Station witnesses

| Witness | Positive control | Forbidden outcome |
| --- | --- | --- |
| Request ID replay after ACK loss | Same payload returns the same row | Changed text or mode overwrites or delivers a second time |
| Crash after dispatch reservation | New queued item can dispatch in healthy state | Unknown item re-invoked following restart |
| Slow headless child | Status and stop continue to respond | A second write while busy; release acknowledged before wait |
| Two hosts or two stations for one profile | Disjoint homes can run | Concurrent ownership of one home |
| Fresh vs continue | First turn yields native ID; next turn passes same ID | Reuse on pin change or after uncertain result |
| File queue and a2a | Durable mail record wakes host and its authenticated sender is preserved | Text can forge sender metadata or break a prompt frame |
| Pause and rate limit | Resume allows one eligible coalesced turn | Wake starts during pause, within min-gap or past the hourly quota |
| Socket and token | Verified private token admits local client | Wrong token changes queue or stops host |
| MCP stdio | Listed tool names and successful local reads match backing mailbox | Pull wakes agent or an arbitrary mailbox name grants station control |
| Path authority | Absolute clean-root clone, dedicated record, private runtime directories | Ancestor instructions, path traversal, symlinked station root or unexpected record members accepted |
