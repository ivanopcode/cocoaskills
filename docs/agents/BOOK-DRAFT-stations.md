# Stations on a single-user machine

Private draft against chapters 07 and 24 at bc1132c. The following text replaces the workbench definition and the unconditional host requirement in chapter 07, and extends the bridge discussion in chapter 24. Preserve the higher-isolation dispatcher and user-manager architecture for permanent teams.

## Chapter 07 — Starting a station

A station identifies a project checkout, a role profile, an agent (runtime, model and effort) and an interface kind. Two roles in one project have separate managed homes. Two clones with the same project name are distinct workspaces. Place the clones in a directory tree outside unrelated ancestor instructions. The role determines which instructions and tools may participate. Changing the model does not transfer the role's authority.

A person may start a native station directly. The manager resolves the profile, takes a lease on the selected home and enters the vendor process. Interactive control and any external ingress belong to that runtime. An incoming message starts a turn only when the runtime supplies an addressable ingress that can initiate or queue it. Other native sessions read mail at their next opportunity.

At level zero the session host and runner can share one process under the user's account. The host starts the agent in the selected clone, retains the home lease and owns the input channel. A separate operating-system account, dispatcher admission and credential broker remain higher isolation levels. A level-zero station cannot certify any of these properties.

In continue mode the host resumes a positively identified conversation under the original machine, environment, profile lock and home. A fresh turn starts a new conversation and receives only the explicitly admitted handoff package and mailbox items. A runtime restart and a new logical session are different events. The controller must reconcile an ambiguous delivery or stop before replaying work or freeing the home. A Desktop application may retain multiple sessions in its own session list. The operator returns to a session there.

## Chapter 24 — Mail and turn admission

The mailbox stores a body and its transport provenance. A doorbell says that work may be available. The station record supplies the sender grant. Text in the body cannot expand that grant. A host can observe an a2a mailbox, use a local file queue, or run without mail. MCP supplies the same status, list, read, acknowledge and send operations to an agent that can call tools.

An event wakes the host. The host coalesces a short burst, applies the station's pause, minimum interval and hourly limit, then observes session readiness. A busy session retains a next-turn item. Steering or interruption requires both an explicit station policy and the corresponding protocol capability. Unknown readiness parks the delivery. Timer fallback checks a cheap count first. The agent itself owns no waiter. A turn is complete only when the runtime supplies the required correlated receipt.

For a GUI station, starting a process, binding its managed home, observing a window and delivering a new turn are separate operations. Prefer a documented runtime ingress or a shared server with a controlled writer. A pull-only MCP tool cannot wake an idle GUI. When the host can only notify the operator, retain the queued letter until a later proven delivery. Never infer a successful turn from a notification, window appearance or receipt by a mail server.

A host may offer an observation-only attachment. For example, the level-zero OpenCode host reports its selected session and the receipt for a submitted turn. Attaching another observer neither adds a writer nor grants the observer the agent's credentials. The equivalent interface in a Desktop client needs a separate test of rendering and concurrency.
