# Long Side Conversations and Context Budget

Fixed on 2026-09-11. The original implementation treated the request JSON character count directly as tokens and inherited the main task's 32K output reserve, causing valid side questions to be rejected prematurely when HTML, JS, and tool results were large.

## Open-Source Implementation Review

- [Grok CLI side context](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/agent.ts#L739): excerpts text from recent user and assistant messages with a character budget of ~2000 and at most 400 characters per message. It does not maintain continuous side-question history along this path.
- [Grok CLI standalone request](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts): uses an independent abort signal; caps output at 2048 tokens when supported by the model; provides no tools.
- [Grok CLI main session compaction](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/compaction.ts): estimates tokens, retains recent content, folds new content into the prior summary, and handles cross-turn truncation.
- [OpenCode session compaction](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/compaction.ts): estimates the full request, reserves output/buffer room, combines recent content with a rolling summary, and runs summary requests without tools; defaults to a recent budget of 8000 and a summary output cap of 4096 tokens.
- [OpenCode overflow recovery](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/runner/llm.ts): attempts overflow recovery only before assistant output begins; the retried call does not re-enter the same overflow recovery path.

Streetz adopts the independent output budget, recent content plus rolling summary, and bounded recovery patterns. It preserves norma v0.3.6 structured messages and tool pairing instead of copying Grok's text excerpting, and does not write OpenCode-style main-session compaction events into Streetz's main transcript.

## Request Budget and Execution

- Messages continue to use norma's per-content-block UTF-8 byte estimation with a 4/3 safety factor, plus overhead for system prompts, tool schemas, and message framing. This estimate is not an exact model token count.
- Side-question output defaults to at most 8192 tokens and never exceeds the main config's configured output cap. The server environment variable `STREETZ_BTW_MAX_OUTPUT_TOKENS` can set a cap in the range 256-32768; it does not alter the product default model or main task parameters.
- Input budget equals context window minus output cap and safety margin; unknown windows use the platform default of 200K. The safety margin is 5% of the window, clamped to a minimum of 128 and a maximum of 8192 tokens.
- Successful Q&As are loaded in batches of at most 20 pairs in ascending ordinal order. At most 20 pairs are retained verbatim, with a token budget of at most 1/4 of the input budget and no more than 16K.
- Excess Q&As are folded into a rolling summary. Summaries carry source history and context timestamps; historical assistant replies are not equivalent to fresh tool evidence, and the latest main snapshot takes precedence on conflict.
- When the main context is still too long, only older messages in the side copy are summarized, retaining up to 8K tokens of recent content; cut points never split tool calls from their results. Oversized single groups enter the summary as a whole.
- Summary inputs are split into UTF-8-safe chunks according to the actual remaining window, with an initial output cap of 2048 tokens. On an empty summary, truncation, or overly long summary, one automatic retry runs from the original input: the output budget is raised to 8192 tokens and the body is instructed to stay under 600 tokens. Chunking reserves output and prompt space for the retry up front; failed partial summaries are never fed into the next attempt. Tool calls and Provider errors fail immediately, and no invalid summary is cached. A single side question allows at most 12 summary calls (including retries) under the same 120-second timeout; hitting the cap fails explicitly without infinite looping.
- If the model returns a context-overflow error on the first attempt before emitting any text or tool calls, at most one retry is allowed after further reduction; if estimated size does not decrease, recovery stops immediately. Other model errors and partial streamed outputs do not trigger this recovery.
- All reported usage -- including summarization, failed attempts, and usage prior to cancellation -- is accumulated onto the same side-question request. When a Provider does not report usage, only zero is recorded; estimates are never disguised as actual usage.

## Persistence and UI

`side_question_sessions.memory` stores the older Q&A summary, covered ordinal, and main-context summary cached by snapshot identity. `side_question_requests.context_info` stores the preparation stage, actual replayed pair count, summary usage, and budget estimates.

Summaries are saved only while the originating request is still running and the clear version matches; clearing also wipes the cache, and late writes cannot restore cleared data. New snapshots do not reuse summaries from old snapshots. Summary fields are saved with v3 task archives; restoring older v3 archives missing those fields populates empty objects, and v1/v2 remain compatible.

POST accepts and returns the request first, while preparation and compaction run in the background without holding admission locks or database transactions. SSE and history display the preparing, organizing Q&As, compacting copy, and answering stages; compaction failure is persisted as the request's failed terminal state. The frontend preserves the error and restores the failed question's draft instead of covering the input box with a floating toast; history polling no longer clears submission errors.

## 2026-11-11 Summary Failure Investigation

The original "side summary was not generated completely, please retry" message collapsed three distinct causes -- empty body, `max_tokens` / `length` truncation, and tool calls -- and any single summary chunk failure blocked the final answer. An oversized main snapshot also triggers summarization on the very first question, not only when side history exceeds 20 pairs. A fixed 2048-token cap with no summary recovery meant manual user retries could hit the same failure path again.

`Thinking=disabled` is a request intent and does not guarantee that every compatible endpoint disables reasoning. For example, the current norma v0.4.3 Chat Completions adapter still passes through the profile's `reasoning_effort`, and reasoning can consume the output budget. Raising the recovery budget accommodates this case, while the summary body must still satisfy the existing 2200-token estimated limit. Final errors now distinguish output truncation (including budget and stop reason), empty body, tool calls, and oversized summary.

The failure mechanisms above were confirmed via code paths and mock Provider regressions. The local test database contains no side-question requests or corresponding model call logs, so it cannot determine which specific category occurred in the user's environment or quantify its frequency.

Verification for this fix: `go test -race ./sidequestion -count=1` and the backend build passed; new test cases cover recovery for empty body, thinking-only output, both truncation reasons, and oversized summary, as well as UTF-8 multi-chunking, 32K/200K windows, cancellation, shared call limits, failed-attempt usage, and cache integrity. Running side-question and archive-related db/server/agent tests against an isolated PostgreSQL instance passed 33 tests and subtests with zero skips. `TestSideTaskArchiveVersions` (including three subtests) and `TestSideTaskContextModelUnavailableIsDistinct` failed; rerunning via Go overlay with the starting commit `5860bf8`'s summary code and tests produced identical failures and pass counts, confirming they are pre-existing baseline issues. No real models or deployed services were called.

## Verification Log

- Replay of 19/20/21/50 pairs, retention of older conclusions beyond 20 pairs, and summary cache reuse across restarts: automated tests passed.
- Oversized Chinese answers and code contexts, chunked request budgets, tool pairing, snapshot immutability, and cache invalidation on new snapshots: automated tests passed.
- Summary failure/cancellation/truncation/oversize/tool return, clear race conditions, call limit, single overflow recovery, and no retry after partial streaming: automated tests passed.
- Standalone PostgreSQL pagination, restart recovery, v1/v2/v3 archiving, archiving/restoration of summary cache and budget metadata, older v3 missing new fields, and 20 parent sessions sharing four concurrency slots: passed.
- Go candidate server build, frontend TypeScript check, Biome check on modified components, and Next.js production build in a separate directory: passed.
- Built-in browser verification using a standalone UI fixture at 1280x720 and 390x844 confirmed preparation stages, summary range indicator, draft restoration after failure, no floating error notification, no horizontal overflow, and zero console errors. Temporary fixture removed.
- Read-only replay of local existing Worker snapshots passed the new budget checks; for example, Worker #3's 293085-character snapshot is no longer falsely rejected by local character counting. No external model calls were made.
- A live conversation test sending private Worker snapshots to Grok was rejected by automated approval review, not executed, and is not counted as passing.
- On 2026-09-11 at 00:37, the local backend was restarted as requested by the user, reusing the original database, data directory, and login configuration. The running binary matches the candidate binary's SHA-256; both backend and frontend-proxied `/api/health` returned healthy.

Verification commands (using an isolated test database only):

```sh
go test -race ./sidequestion ./db ./server -run 'TestSide|TestCheckpoint|TestSnapshot|TestBuildRequest|TestService|TestMainSide|TestTaskArchive' -count=1
go build ./cmd/streetz
npx tsc --noEmit
npm run build -- --webpack
```

The frontend production build ran in an isolated copy to avoid overwriting the current preview's `.next`. The candidate server binary was placed at `/private/tmp/streetz-btw-budget-candidate`, copied to `/private/tmp/streetz-btw-preview/streetz`, and started; the previous binary was backed up as `streetz.before-context-budget` in the same directory.
