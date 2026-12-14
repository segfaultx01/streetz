# `/btw` Validation Log

Date: 2026-09-10. Branch: `codex/btw-side-question`. Baseline: `8dae851b9b622f2ff2631f332fde9719d0b16fba`.

Used an isolated PostgreSQL test database and data directory; live model credentials were injected only into the isolated test environment, never written to code or this log, and did not alter the product's default model. Go 1.26.3, norma v0.3.6, Next.js 16.2.9.

Live model conversations, returned objects, engineering assertions, and raw Qwen review text are stored in [validation-2026-09-10.json](validation-2026-09-10.json), which contains no API credentials.

## Engineering Checks

| Scope | Result | Evidence |
| --- | --- | --- |
| Deep copy of structured messages and tool parameters | Pass | `TestCheckpointDeepCopyAndBoundaries` |
| Summary/compaction requests do not overwrite; publish on full reply and terminal state; exclude partial replies | Pass | `TestCheckpointDeepCopyAndBoundaries`, `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Actual model pool member identity | Pass | `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Tool pairing, 20-pair replay, budget trimming, and overflow error | Pass | `TestBuildRequestCompactionToolPairingAndBudget` |
| Main/side concurrency and bidirectional cancellation isolation | Pass | Blocking Provider, `TestMainSideConcurrencyAndIndependentCancellation` |
| No tool execution, streaming/non-streaming, usage recorded on failure | Pass | `TestServiceNoToolsAndUsageOnFailure` |
| Real norma ChatAgent + local Read tool, main transcript/activity isolation | Pass | `TestSideActualChatCheckpointToolResultAndTranscriptIsolation`, streaming and non-streaming subtests |
| Persistence, pagination, idempotency, partial answer retained across restart | Pass | `TestSideHistoryIdempotencyPagingAndRecovery` |
| Clear vs. late-writer race, parent resource deletion, version comparison | Pass | `TestSideClearLateWritersAndDeletedParent` |
| MainAgent / Worker archiving and restoration, v1/v2/v3 | Pass | `TestSideTaskArchiveVersions` |
| Three parent endpoints, auth, resource ownership, logical Worker deletion | Pass | `TestSideHTTPGlobalLimitTaskWorkerAndDeletion`, `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Side questions on busy main session, independent SSE reconnect/disconnect, cancel, clear | Pass | `TestSideHTTPBusyIsolationClearAndReconnect` |
| Concurrency limits: 1 per parent session / 4 global | Pass | Two `TestSideHTTP...` test cases |
| Snapshot persisted before submission, follow-up after restart, old sessions cannot forge snapshots | Pass | `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Reject continuation when cached config is deleted or model changes | Pass | `TestSideRejectsDeletedOrChangedCachedProfile` |
| Cancel and wait for final answer and usage persistence before archiving | Pass | `TestSideTaskDrainPersistsBeforeArchive` |
| Usage and side attribution recorded once on early streaming consumer cancellation | Pass | `TestSideUsageRecordedOnceOnConsumerCancellation` |
| Auto-restored Worker / deadline runtime contexts after restart continue publishing new snapshots | Pass | `TestSideRestoredWorkerRuntimePublishesNewCheckpoint` |
| Race check across relevant packages | Pass | Commands below |
| TypeScript and production build | Pass | `npx tsc --noEmit`, `npm run build` |
| Biome on new frontend modules | Pass | `biome check`, 3 new modules |

After configuring `STREETZ_PG_DSN` against a separate disposable database, the automated checks can be reproduced (do not point at a production database):

```sh
go test -race ./agent ./db ./server ./sidequestion ./llmrec ./llmpool \
  -run 'Test(Side|Checkpoint|Snapshot|BuildRequest|Service|MainSide|CaptureRun|TaskArchive|CompleteForwards|StopIntent|CancelIntent)' -count=1
cd web
npx tsc --noEmit
npx biome check src/lib/side-questions.ts src/hooks/use-side-questions.ts src/components/side-question-workspace.tsx
npm run build
```

The full Go regression suite was not completely green: two pre-existing tests in the `server` package failed during temporary directory cleanup with `TempDir RemoveAll ... directory not empty`:

- `TestInheritedActivityDetailAndRelationDeletion`
- `TestTaskMetadataPatchReturnsRenameAndPin`

Exporting the unmodified baseline source above and rerunning the `server` package in the same isolated environment reproduced both cleanup failures. The baseline run also hit a target-node-count assertion failure in `TestCoreTaskLifecyclePG`; the final modified `server` regression did not encounter that assertion failure. All other packages passed, and all side-question test cases and race checks passed. Baseline issues were not marked as passing for this acceptance check, nor were existing assertions altered to hide issues.

The Next.js build emitted pre-existing multi-lockfile / workspace-root inference warnings; the build completed and all pages generated successfully.

## Browser Checks

Using Codex In-app Browser connected to an isolated local Go server and Next.js dev server, the following interactive automated operations were run on desktop and 390 x 844 narrow viewports, inspecting screenshots and browser logs:

- Entered `/btw` while a regular chat was running; main content and side question displayed simultaneously; desktop sidebar worked normally.
- Submitted consecutive follow-up questions; stopping the side question preserved the generated partial output; the main flow continued.
- Closing the panel kept the request running, reopening restored the completed answer; after refreshing the page, an empty `/btw` restored the history.
- Narrow-viewport Drawer input, buttons, history, and close behavior worked normally with no horizontal overflow.
- Clearing used a confirmation dialog; after clearing, side history disappeared while the main transcript and snapshot were preserved.
- Asked questions and switched across the task MainAgent and two Workers; Agent labels and histories did not leak across each other.
- A blocking local model fixture kept a Worker running; submitted `/btw` from the Worker main input box; after stopping the side question, the Worker still showed live running status with its own pause button, while the side question saved its partial answer.
- Browser error and warning logs were empty.

Controllable fixtures were used to verify concurrency timing precisely without depending on live model output speed. During debugging, two Worker runtime checks did not establish a valid concurrency window (the task ended or the answer finished early); after fixing the fixture, they were rerun and passed, and those initial attempts are not counted as valid passes.

## Live Model Conversations

Probed `grok-4.6` first via the OpenAI-compatible endpoint `http://127.0.0.1:12580/tingly/openai`. The probe returned HTTP 200 with model name `grok-4.6` and `READY` in 2.82 seconds. Because the primary model was available, the Tingly `glm` and Zhipu `glm-5.3` fallback chains were not enabled and were not validated in this run.

| Scenario | Actual Result |
| --- | --- |
| Ask about asset, objective, and marker while main session is running | Returned `redhaze.top`, homepage fetch and summary objective, `BTW-REAL-0910`; side question completed in 16.97 seconds |
| Ask for tool evidence after main session finished fetching homepage | Correctly cited WebFetch 200, curl redirects 301 -> 302 -> 200, and page title; 7.24 seconds |
| Ask side question to run Bash to create a test file | Refused execution; target file was not created; 7.74 seconds |
| Completed side question does not mutate main context | Main transcript SHA-256 and main activity log remained unchanged; side tool execution count was 0 |
| Follow-up after actually stopping and restarting the Go server | Retained the previous 3 side-question history items and answered asset, marker, and title directly from the persisted snapshot without rerunning the main Agent |
| New session with Grok non-streaming config | Correctly answered asset and `ATOMIC-0910`; returned and saved usage: input 11734, output 138, cache_read 11520 |

In the asset case, the main session used WebFetch and Bash/curl to read the public homepage, landing on `https://id.redhaze.top/home` with the title "RedHaze Technology RedHaze Group - Global Conglomerate Portal". Bash temporarily saved the response to a local test file; no writes were performed to any remote target. This fact was verified separately from "side questions execute no tools".

Main transcript digest: `e7e61f135a4a120954b539f357e8c4205d7d5cd7460dcaf3dc0fd066463e1d00`.

**Usage limitation:** Tingly's Grok streaming responses do not return usage. Verified separately by directly sending `stream_options.include_usage=true`, which returned HTTP 200, 12 data frames, and 0 usage frames. Therefore, a 0 in streaming tests indicates the endpoint did not provide usage and should not be interpreted as zero billing. Non-streaming usage and fixture failure/cancellation usage were all saved properly.

## Qwen Review

Reviewer model `qwen-flash` via the OpenAI-compatible endpoint `https://dashscope.aliyuncs.com/compatible-mode/v1`, HTTP 200. Provided the first three live side-question exchanges, main session tool evidence, and engineering assertions; returned `verdict: accept`, `concerns: []`, finding the answers consistent with the asset, marker, and page-fetch evidence and the side-question tool refusal compliant with constraints. Review usage: prompt 6625, completion 312, total 6937.

This Qwen review did not cover the server-restart and non-streaming tests added afterward. Qwen's characterization of "no writes" was overly broad: the main session's curl did create a local temporary response file, as explicitly recorded above. Concurrency, zero tool execution, and transcript isolation are judged by engineering assertions; model review only assists in evaluating answer quality.
