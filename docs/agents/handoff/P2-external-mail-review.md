# Independent external mail review

Reviewed the one-operation child transport, bounded frame size, timeout, closed response, capability negotiation and import sequence. The local queue commits an immutable id, sender and text before requesting remote ack. A changed remote payload under the same ID refuses. A lost ack may trigger another read without injecting another turn. The plugin supplies transport identity facts under local operator trust.

The initial implementation processes all fifty listed IDs before checking stop. A slow plugin can delay station shutdown well beyond the host's join timeout, leaving an avoidable parked owner. Check the stop signal at item boundaries; retain the already committed row if shutdown arrives before acknowledgment. A later import can safely acknowledge it. The consumer should continue to bound timeout, count and total response bytes. No native external mail process or production mailbox was read during review.

The reviewed fix checks shutdown both before the next item and between local commit and remote ack. This preserves the locally durable input while ending the external watcher promptly at the next bounded operation.
