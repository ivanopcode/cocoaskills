# Independent OpenCode review

Station host reviewer identified potential stale process-group signals after the directly owned server exited, missing stdout drainage after endpoint discovery and the need to document synchronous completion evidence. The pinned v1.18.30 API maps POST /session/:id/message to the completed message response. Keep group signals confined to the lifetime of the directly observable child. Require a successful, matched assistant completion, and drain the owned stdout pipe without retaining or printing provider data.
