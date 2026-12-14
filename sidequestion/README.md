# Streetz `/btw`

Independent side questions are supported in regular chats, task MainAgent, and the current task's own Workers. Enter `/btw <question>` in the main input box to submit; an empty `/btw` or the "Side Question" button opens the history. Desktop uses a resizable sidebar, and mobile uses a Drawer.

Side-question answers are generated from a snapshot of the Agent's context at submission time, supporting streaming display, follow-ups, stopping, and clearing. Closing the panel, refreshing the page, or disconnecting SSE does not cancel the model request. Stopping affects only the current side question; clearing cancels the side question and deletes its history while preserving the main context snapshot.

## Implementation Boundaries

Reuses Go, norma v0.3.7, Next.js, and existing Markdown / ResizablePanel / Drawer / AlertDialog components; no norma source code was modified and no dependencies were added for side questions. Planner, Workers inherited from other tasks, and tool-style subtask upgrades are out of scope.

```mermaid
flowchart LR
    A[Main Agent QueryDeps] --> B[Actual Provider Binding]
    B --> C[Immutable Structured Snapshot]
    B --> D[Main Agent Normal Tool Loop]
    C --> E[(PostgreSQL Latest Snapshot)]
    E --> F[Snapshot + Recent Successful Side Q&As + Question]
    F --> G[SideQuestionService Single Provider Request]
    G --> H[(Independent Side History & Usage)]
    H --> I[Accumulated Answer SSE / Side Panel]
```

- `capture.go` marks main-loop requests only in `Options.Deps.CallModel / CallModelSync`. The Provider decorator sits inside the concrete model, after outer routing-pool selection, so it records the actually selected model; compaction and summary requests do not overwrite the snapshot.
- Snapshots are published at request start, full model reply, and run terminal state. Partially generated replies in flight are not published; tool calls remain paired via norma's `MessagesForAPI`, and tool results enter the snapshot at the next main model request or run terminal state. Stream aborts preserve the previous valid boundary.
- Snapshots retain structured messages, system prompts, tool definitions, and generation parameters via JSON deep copy. Model inference does not hold snapshot locks or database transactions.
- `SideQuestionService` invokes the concrete Provider; when necessary, it first generates a side summary, and the final answer is allowed one retry after trimming only if context length is exceeded on the first attempt before any text or tool call has been emitted. It does not create an agent session, does not hook into the tool executor, main transcript, activity stream, or task graph, and does not go through the task model fallback chain. Retaining tool definitions in the answer request maintains compatibility with existing structured tool context; summary requests do not provide tools. Any newly returned tool calls have no execution path.
- One running request per parent session, at most four per server process, with a 120-second per-request timeout. Side questions use an independent cancellation context scoped to the service lifecycle.
- Side-question requests retain a model config reference and a non-sensitive identity digest; credentials are fetched from the existing config at request time. If the config is deleted, or identity fields such as model, protocol, or endpoint URL change, the main Agent must run first to refresh the snapshot. Tests do not alter the product's default model.

## Persistence and Recovery

`db/schema.sql` automatically creates `side_question_sessions` and `side_question_requests`. The former stores the parent resource, latest snapshot, run ID, version, and clear version; the latter stores the question, accumulated answer, status, model, snapshot timestamp, usage, event sequence number, and pagination ordinal.

Parent session keys use the conversation ID, or task ID + exploration ID + intent ID. Workers do not use reusable execution slot naming.

Snapshots are coalesced per parent session and flushed every 250 ms; the database compares `(run_id, version)` to prevent older versions from overwriting newer ones. The selected snapshot is saved again before side-question submission. Large in-memory snapshots are released after a successful save; pending versions are retained on failure. Accumulated answer content is written at most every 250 ms as streaming events arrive, and terminal states are saved immediately with bounded retries on database errors.

On startup, the service marks leftover `running` requests as `interrupted`, preserving persisted partial answers and usage without automatically replaying requests. The most recently saved context can be used directly for the next question. If a task main session has no main Agent snapshot, it uses read-only task-level context whenever the task already has a description, Planner/Worker results, or findings; each GET/POST rebuilds a synthetic snapshot with `RunID=0, Version=0` from the current task materials and current model. Legacy `(0,0)` rows in the database are used only for side-question session initialization, are never returned as the final context, and never enter `side.latest/seen`; subsequent real checkpoints (`RunID>0`) always take precedence. Conversation, Worker, and approval side questions still require their respective Agent snapshots or approval materials; only when no usable material exists is the corresponding preparation prompt shown.

Clearing increments the clear version and deletes requests; conditional updates prevent late callbacks from writing back. Physical parent resource deletion relies on foreign-key cascades; logical Worker deletion removes side-question data in the same transaction and rejects subsequent late snapshots. Task archiving first blocks new requests, waits for the main flow to stop, cancels side questions, and waits for them to persist; the archive format is v3 while remaining compatible with v1/v2 archives that lack side-question tables.

Full history is persisted and paginated by ordinal cursor at up to 20 items per page. Model requests replay at most the last 20 successful Q&A pairs verbatim while capping replay by token budget; older Q&As maintain a separate rolling summary. When the main context exceeds the budget, only the older portion of the side copy is summarized, preserving recent structured tool calls and results. Summarization, preparation progress, and usage all fall under the side question's concurrency, cancellation, and 120-second timeout limits. See [Context Budget and Open-Source References](CONTEXT_BUDGET.md) for details.

## HTTP Contract

The following paths act as `{parent}`, inheriting existing authentication and resource validation:

- `/api/conversations/{id}`
- `/api/tasks/{id}/chat`
- `/api/tasks/{id}/intents/{iid}`

| Request | Response and Behavior |
| --- | --- |
| `GET {parent}/side-questions?before={ordinal}` | `items` ordered newest to oldest, separate `current` running state, `snapshot` metadata, `next_cursor`; cursor 0 means latest page / no next page |
| `POST {parent}/side-questions` | JSON `{ "question": "...", "client_request_id": "UUID" }`; new requests return 202 with the request object; identical ID and question return the existing object with 200 |
| `DELETE {parent}/side-questions` | Cancels and clears side questions for the current parent session |
| `GET /api/side-questions/{requestID}/events` | `snapshot` SSE events with incrementing `id` sequence and full accumulated request object in `data`; emits `cleared` when cleared |
| `POST /api/side-questions/{requestID}/cancel` | Explicit cancellation; terminal state can be read from history or SSE |

Questions are limited to 4000 characters. Missing snapshot, changed model configuration, busy parent session, or idempotency ID conflict returns 409; hitting the global concurrency limit returns 429. Every SSE connection sends the accumulated state first without relying on previously received text chunks on the client. The frontend merges by request ID + sequence number and discards stale callbacks when switching parent sessions or clearing.

## Validation and References

See [VALIDATION.md](VALIDATION.md) for automated checks, real-model usage, and known limitations.

Independent request handling references [Grok CLI side-question.ts (pinned commit)](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts), and execution isolation references [OpenCode (pinned commit)](https://github.com/anomalyco/opencode/tree/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b). Streetz builds context from norma's structured messages rather than concatenating text from frontend logs.
