import {
  extractTargets,
  goalNeedsTargetLine,
  isLoopbackTarget,
  parseTargetInput,
  splitTargetLine,
  stripTargetPrefix,
  targetHost,
  taskTargets,
  withTargetLine,
} from "./targets.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("the Target line is separated from the text the user reads", () => {
  assert.deepEqual(splitTargetLine("Target: http://a:1, 10.0.0.5:8443.\n\nPortal"), {
    targets: ["http://a:1", "10.0.0.5:8443"],
    body: "Portal",
  });
  assert.deepEqual(splitTargetLine("Target: http://a:1"), { targets: ["http://a:1"], body: "" });
  assert.deepEqual(splitTargetLine("  Portal only  "), { targets: [], body: "Portal only" });
  assert.deepEqual(taskTargets({ targets: ["b.example.com"], description: "Portal", goal: "Prove access" }), [
    "b.example.com",
  ]);
  assert.deepEqual(taskTargets({ description: "Portal", goal: "Prove access" }), []);
  assert.deepEqual(taskTargets({ description: "Target: http://a:1\n\nPortal", goal: "" }), ["http://a:1"]);
});

test("target input splits lines and commas and drops duplicates", () => {
  assert.deepEqual(parseTargetInput(" http://a.internal:4200 \n10.0.0.5:8443, http://a.internal:4200\n\n"), [
    "http://a.internal:4200",
    "10.0.0.5:8443",
  ]);
  assert.deepEqual(parseTargetInput("   \n , "), []);
});

test("targets are read from the Target line of a task", () => {
  assert.deepEqual(extractTargets("Target: http://host.docker.internal:4200, 10.0.0.5:8443\n\nPortal", ""), [
    "http://host.docker.internal:4200",
    "10.0.0.5:8443",
  ]);
  assert.deepEqual(extractTargets("Target: example.com and localhost:3000", ""), ["example.com", "localhost:3000"]);
  assert.deepEqual(
    extractTargets("Target: http://a.internal:4200, an OWASP app. Same as http://127.0.0.1:4200 here.\n\nMore", ""),
    ["http://a.internal:4200"],
  );
  assert.deepEqual(splitTargetLine("Target: http://a:1 and 10.0.0.5\n\nPortal").targets, ["http://a:1", "10.0.0.5"]);
  assert.deepEqual(splitTargetLine("Target: the portal at http://a:1\n\nPortal").targets, []);
});

test("a task without a Target line shows the first address it mentions", () => {
  assert.deepEqual(extractTargets("Portal at https://app.example.com/login.", ""), ["https://app.example.com/login"]);
  assert.deepEqual(extractTargets("", "Test 192.168.1.10:8080 for weaknesses"), ["192.168.1.10:8080"]);
  assert.deepEqual(extractTargets("Assess example.com", ""), []);
  assert.deepEqual(extractTargets("", "solve every challenge"), []);
});

test("loopback addresses are recognised in every spelling", () => {
  for (const address of ["http://127.0.0.1:4200", "localhost:3000", "0.0.0.0:8080", "http://[::1]:80/"]) {
    assert.equal(isLoopbackTarget(address), true, address);
  }
  for (const address of ["http://host.docker.internal:4200", "10.0.0.5", "https://example.com"]) {
    assert.equal(isLoopbackTarget(address), false, address);
  }
  assert.equal(targetHost("http://host.docker.internal:4200/#/login"), "host.docker.internal:4200");
  assert.equal(targetHost("https://example.com"), "example.com");
  assert.equal(targetHost("10.0.0.5:8443"), "10.0.0.5:8443");
});

test("the target line is written once and only when the goal lacks the address", () => {
  assert.equal(withTargetLine(["http://a:1"], "  Find weaknesses. "), "Target: http://a:1\n\nFind weaknesses.");
  assert.equal(withTargetLine(["http://a:1", "http://b:2"], ""), "Target: http://a:1, http://b:2");
  assert.equal(goalNeedsTargetLine(["http://a:1"], "Test http://a:1 for weaknesses"), false);
  assert.equal(goalNeedsTargetLine(["http://a:1"], "Find weaknesses"), true);
  assert.equal(goalNeedsTargetLine([], "Find weaknesses"), false);
});

test("worker titles drop the target they repeat", () => {
  const targets = ["http://host.docker.internal:4200"];
  assert.equal(
    stripTargetPrefix("On http://host.docker.internal:4200 solve the reset password challenge", targets),
    "Solve the reset password challenge",
  );
  assert.equal(stripTargetPrefix("Test host.docker.internal:4200: find XSS", targets), "Find XSS");
  assert.equal(stripTargetPrefix("Read the challenge list", targets), "Read the challenge list");
  assert.equal(stripTargetPrefix("On http://other.internal solve it", targets), "On http://other.internal solve it");
});
