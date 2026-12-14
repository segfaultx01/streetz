import { isActiveRetest, reproPhase, retestLabelKey, retestTone } from "./retest.ts";
import assert from "node:assert/strict";
import test from "node:test";

const run = {
  id: 3,
  finding_id: 12,
  conversation_id: 7,
  status: "running",
  verdict: "",
  mode: "reproduce",
  notes: "",
  summary: "",
  evidence: "",
  script_path: "",
  command: "",
  output: "",
  script: "",
  error: "",
  created_at: "",
  started_at: null,
  finished_at: null,
};

const use = (tool, summary) => ({ seq: 1, worker: "retester", ts: "", kind: "tool_use", tool, summary });

test("the phase follows what the agent has done so far", () => {
  assert.equal(reproPhase([], run), 1);
  assert.equal(reproPhase([use("get_finding_retest_context", "get_finding_retest_context {}")], run), 1);
  assert.equal(reproPhase([use("Bash", 'Bash {"command":"curl -s http://x/api"}')], run), 1);
  assert.equal(
    reproPhase([use("Write", 'Write {"content":"import urllib.request\\nimport sys')], run),
    2,
    "a Write call means the script is being written",
  );
  const written = use(
    "Write",
    'Write {"file_path":"/app/data/sessions/conv-7/repro_finding_12.py","content":"import sys"}',
  );
  assert.equal(reproPhase([written], run), 2);
  assert.equal(
    reproPhase([written, use("Bash", 'Bash {"command":"cd /app/data/sessions/conv-7 && ls -la"}')], run),
    2,
    "an unrelated command does not count as the run",
  );
  assert.equal(
    reproPhase(
      [written, use("Bash", 'Bash {"command":"cd /app/data/sessions/conv-7 && python3 repro_finding_12.py http://x"}')],
      run,
    ),
    3,
  );
  assert.equal(
    reproPhase(
      [
        use(
          "Bash",
          'Bash {"command":"cat > repro_finding_12.sh <<\'EOF\'\\n#!/bin/bash\\nEOF\\nbash repro_finding_12.sh"}',
        ),
      ],
      run,
    ),
    3,
    "a script written and started from the shell is detected",
  );
  assert.equal(
    reproPhase(
      [
        written,
        use("Bash", 'Bash {"command":"python3 repro_12.py"}'),
        use("record_finding_retest_result", 'record_finding_retest_result {"verdict":"reproduced"}'),
      ],
      run,
    ),
    4,
    "a script with another name still counts once a Write was seen",
  );
  assert.equal(reproPhase([use("text", "Done")], { ...run, status: "completed", verdict: "reproduced" }), 0);
});

test("labels and tones follow the mode and the verdict", () => {
  assert.equal(retestLabelKey(run), "repro.status.reproducing");
  assert.equal(retestLabelKey({ ...run, mode: "retest" }), "repro.status.retesting");
  assert.equal(retestLabelKey({ ...run, status: "completed", verdict: "reproduced" }), "repro.status.reproduced");
  assert.equal(
    retestLabelKey({ ...run, mode: "retest", status: "completed", verdict: "reproduced" }),
    "repro.status.stillReproducible",
  );
  assert.equal(retestLabelKey({ ...run, status: "completed", verdict: "fixed" }), "repro.status.notReproduced");
  assert.equal(
    retestLabelKey({ ...run, mode: "retest", status: "completed", verdict: "fixed" }),
    "repro.status.fixConfirmed",
  );
  assert.equal(retestLabelKey({ ...run, status: "completed", verdict: "inconclusive" }), "repro.status.inconclusive");
  assert.equal(retestLabelKey({ ...run, status: "failed" }), "repro.status.failed");
  assert.equal(retestLabelKey({ ...run, status: "stopped" }), "repro.status.stopped");
  assert.equal(retestLabelKey({ ...run, status: "pending" }), "repro.status.pending");
  assert.equal(retestTone(run), "default");
  assert.equal(retestTone({ ...run, status: "completed", verdict: "reproduced" }), "destructive");
  assert.equal(retestTone({ ...run, status: "completed", verdict: "inconclusive" }), "outline");
  assert.equal(isActiveRetest(run), true);
  assert.equal(isActiveRetest({ ...run, status: "stopped" }), false);
});
