import {
  AgentWorkflowRunner,
  OmegaRuntime,
  ProviderRegistry,
  ToolRegistry,
  approvalStep,
  defineWorkflow,
  inputStep,
  outputStep,
  tool,
  toolStep,
  type AgentWorkflow,
  type AgentWorkflowCheckpoint,
  type AgentWorkflowRunOutput,
  type AgentWorkflowStreamEvent,
  type JsonValue
} from "@future-agi/omega-core";
import { z } from "zod";
import { logger } from "./log.ts";
import { publish } from "./publish.ts";
import { detectCommands, runTests } from "./testRunner.ts";
import { ensureWorkspace } from "./workspace.ts";
import { diffAgainstBase, syncWithBase } from "./workspace.ts";
import type { TaskRow, TaskStatus } from "./store.ts";
import { AgentRegistry } from "./agents/registry.ts";
import { invokeAgent, type AgentDefinition } from "./agents/types.ts";
import type { WorkforceDeps } from "./agents/deps.ts";
import { createInvestigator } from "./agents/investigator.ts";
import { createDeveloper, type Feedback } from "./agents/developer.ts";
import { SONAR_ANALYSIS_CHECK, createReviewer } from "./agents/reviewer.ts";
import {
  DevReportSchema,
  InvestigationSchema,
  PreparedSchema,
  QualityReportSchema,
  ReviewSchema,
  type DevReport,
  type Investigation,
  type Prepared,
  type QualityReport,
  type Review
} from "./agents/schemas.ts";

export const PLAN_GATE = "plan_approval";
export const PUBLISH_GATE = "publish_approval";

/** Thrown for outcomes that retrying cannot change (rejected review, infeasible plan). */
export class FinalError extends Error {
  constructor(message: string) {
    super(`[final] ${message}`);
  }
}

/** The capabilities one contribution task needs; the registry decides which agent fills each. */
export const TASK_CAPABILITIES = ["code.investigate", "code.modify", "code.review"] as const;

/**
 * The contribution workflow as an Omega graph. Every handoff is a schema-validated object passed
 * between tool steps; Omega checkpoints after each superstep, and both gates are Omega approval steps.
 */
export function contributionWorkflow(): AgentWorkflow {
  const args = (extra: Record<string, string>) => ({ arguments: { taskId: "{{input.taskId}}", ...extra } });
  return defineWorkflow({
    id: "nightcrew-contribution",
    name: "NightCrew contribution",
    steps: [
      inputStep(),
      toolStep("prepare", "nc_prepare", args({})),
      toolStep("investigate", "nc_investigate", { ...args({ prepared: "{{nodes.prepare.content}}" }), retry: { maxAttempts: 2, backoffMs: 5_000 } }),
      approvalStep(PLAN_GATE, { reason: "Approve the investigation and plan before any file is modified.", input: "{{nodes.investigate.content}}" }),
      toolStep("implement", "nc_implement", { ...args({ prepared: "{{nodes.prepare.content}}", investigation: "{{nodes.investigate.content}}" }), retry: { maxAttempts: 2, backoffMs: 5_000 } }),
      toolStep("quality", "nc_quality", args({ prepared: "{{nodes.prepare.content}}", investigation: "{{nodes.investigate.content}}" })),
      toolStep("review", "nc_review", args({ prepared: "{{nodes.prepare.content}}", investigation: "{{nodes.investigate.content}}", quality: "{{nodes.quality.content}}" })),
      approvalStep(PUBLISH_GATE, { reason: "Approve pushing the branch and opening a draft pull request.", input: "{{nodes.review.content}}" }),
      toolStep("publish", "nc_publish", args({ prepared: "{{nodes.prepare.content}}", review: "{{nodes.review.content}}" })),
      outputStep("final", { inputFrom: "nodes.publish.content" })
    ]
  }).workflow;
}

export function buildRegistry(deps: WorkforceDeps): AgentRegistry {
  return new AgentRegistry().register(createInvestigator(deps)).register(createDeveloper(deps)).register(createReviewer(deps));
}

/** Runs one agent with its declared wall-clock limit and the task's cancellation signal. */
async function invokeBounded<I, O>(agent: AgentDefinition<I, O>, input: unknown, taskId: string, parent: AbortSignal): Promise<O> {
  const signal = AbortSignal.any([parent, AbortSignal.timeout(agent.constraints.timeoutMs)]);
  logger.info("agent.start", agent.description, { agent: agent.name, taskId });
  const out = await invokeAgent(agent, input, { taskId, signal });
  if (signal.aborted) throw new Error(parent.aborted ? "cancelled" : `${agent.name} exceeded ${agent.constraints.timeoutMs} ms`);
  logger.info("agent.done", "structured output validated", { agent: agent.name, taskId });
  return out;
}

export interface AdvanceResult {
  status: TaskStatus;
  run?: AgentWorkflowRunOutput;
  reason?: string;
}

export class Orchestrator {
  readonly registry: AgentRegistry;
  private readonly workflow = contributionWorkflow();
  private readonly active = new Map<string, AbortController>();

  constructor(private readonly deps: WorkforceDeps) {
    this.registry = buildRegistry(deps);
  }

  /** Cancels the running agent of a task (kills its Tirion or test process tree). */
  cancel(taskId: string): boolean {
    const c = this.active.get(taskId);
    c?.abort();
    return Boolean(c);
  }

  activeTasks(): string[] {
    return [...this.active.keys()];
  }

  /** Records a human decision for a gate. The decision is durable and fed to Omega on the next resume. */
  decide(taskId: string, gate: typeof PLAN_GATE | typeof PUBLISH_GATE, approved: boolean, reason: string, by: string): void {
    const task = this.deps.store.get(taskId);
    if (!task) throw new Error(`no task ${taskId}`);
    const expected = gate === PLAN_GATE ? "awaiting_plan_approval" : "awaiting_publish_approval";
    if (task.status !== expected) throw new Error(`task ${taskId} is ${task.status}, not ${expected}`);
    this.deps.store.recordEffect(`approval:${taskId}:${gate}`, taskId, "approval", { approved, reason, by, at: new Date().toISOString() });
    this.deps.store.update(taskId, { status: "queued" });
    logger.info("approval.recorded", `${gate} ${approved ? "APPROVED" : "REJECTED"} by ${by}: ${reason}`, { taskId });
  }

  private approvals(taskId: string): Record<string, boolean> {
    const out: Record<string, boolean> = {};
    for (const gate of [PLAN_GATE, PUBLISH_GATE]) {
      const d = this.deps.store.effect<{ approved: boolean }>(`approval:${taskId}:${gate}`);
      if (d) out[gate] = d.approved;
    }
    return out;
  }

  private tools(taskId: string, signal: AbortSignal): ToolRegistry {
    const { deps } = this;
    const r = new ToolRegistry();
    const save = <T>(step: string, value: T): T => (deps.store.saveArtifact(taskId, step, value), value);
    const reg = <S extends z.ZodType>(name: string, description: string, schema: S, fn: (input: z.infer<S>) => Promise<unknown>) =>
      r.register(tool({ name, description, schema, execute: async (input: z.infer<S>) => (await fn(input)) as JsonValue }));
    const agent = (cap: (typeof TASK_CAPABILITIES)[number]) => this.registry.forCapability(cap);

    reg("nc_prepare", "Fetch the issue and create the task's isolated worktree.", z.object({ taskId: z.string() }), async () => save("prepare", await this.prepare(taskId)));

    reg("nc_investigate", "Investigation Agent.", z.object({ taskId: z.string(), prepared: PreparedSchema }), async ({ prepared }) => {
      const inv = save("investigate", await invokeBounded<unknown, Investigation>(agent("code.investigate"), { prepared }, taskId, signal));
      if (!inv.feasible) throw new FinalError(`investigation found the issue not feasible: ${inv.rootCause}`);
      return inv;
    });

    reg("nc_implement", "Developer Agent (Tirion).", z.object({ taskId: z.string(), prepared: PreparedSchema, investigation: InvestigationSchema }), async ({ prepared, investigation }) =>
      save("implement", await invokeBounded<unknown, DevReport>(agent("code.modify"), { prepared, investigation, iteration: 1 }, taskId, signal))
    );

    reg("nc_quality", "Tests + SonarQube feedback loop.", z.object({ taskId: z.string(), prepared: PreparedSchema, investigation: InvestigationSchema }), async ({ prepared, investigation }) =>
      save("quality", await this.qualityLoop(taskId, prepared, investigation, signal))
    );

    reg("nc_review", "Reviewer Agent with one revision round.", z.object({ taskId: z.string(), prepared: PreparedSchema, investigation: InvestigationSchema, quality: QualityReportSchema }), async ({ prepared, investigation, quality }) =>
      this.reviewWithRevision(taskId, prepared, investigation, quality, signal)
    );

    reg("nc_publish", "Push the branch and open a draft PR (idempotent).", z.object({ taskId: z.string(), prepared: PreparedSchema, review: ReviewSchema }), async ({ prepared, review }) => {
      // A `recheck` after the gate may have produced a newer review than the checkpoint holds; publish the latest.
      const latest = ReviewSchema.safeParse(deps.store.artifacts(taskId).review?.value);
      return save("publish", await publish(deps, prepared, latest.success && latest.data.approved ? latest.data : review));
    });
    return r;
  }

  /** Reviewer Agent, with one revision round through the Developer Agent when it rejects. */
  private async reviewWithRevision(taskId: string, prepared: Prepared, investigation: Investigation, quality: QualityReport, signal: AbortSignal): Promise<Review> {
    const save = <T>(step: string, value: T): T => (this.deps.store.saveArtifact(taskId, step, value), value);
    const agent = (cap: (typeof TASK_CAPABILITIES)[number]) => this.registry.forCapability(cap);
    let review = save("review", await invokeBounded<unknown, Review>(agent("code.review"), { prepared, investigation, quality }, taskId, signal));
    const failedChecks = review.checks.filter((c) => !c.passed);
    if (!review.approved && failedChecks.length > 0 && failedChecks.every((c) => c.name === SONAR_ANALYSIS_CHECK)) {
      // Not the change's fault and not fixable by the developer: leave the task unverified, never rejected.
      throw new Error(`SonarQube analysis unavailable, so the change is unverified (not a code finding): ${failedChecks[0]!.detail.slice(0, 300)}`);
    }
    if (!review.approved) {
      const actionable = review.findings.filter((f) => f.severity === "blocker" || f.severity === "major").map((f) => `${f.file ? `${f.file}: ` : ""}${f.detail}`);
      const failed = review.checks.filter((c) => !c.passed).map((c) => `${c.name}: ${c.detail}`);
      logger.warn("review.rejected", `round 1 rejected; sending ${actionable.length + failed.length} finding(s) back to the developer`, { taskId, agent: "reviewer-agent" });
      const feedback: Feedback = { failingTests: null, sonarFindings: [], reviewFindings: [...failed, ...actionable] };
      save("revision", await invokeBounded<unknown, DevReport>(agent("code.modify"), { prepared, investigation, iteration: 99, feedback }, taskId, signal));
      const requality = save("quality", await this.qualityLoop(taskId, prepared, investigation, signal));
      review = save("review", await invokeBounded<unknown, Review>(agent("code.review"), { prepared, investigation, quality: requality }, taskId, signal));
    }
    if (!review.approved) throw new FinalError(`review rejected the change: ${review.summary}`);
    return review;
  }

  /**
   * Re-runs quality (tests → SonarQube → findings to the Developer Agent → rescan) and review for a task
   * already waiting at the publish gate, e.g. because SonarQube was configured after it got there. The
   * Omega checkpoint is left at the gate: publishing still needs `approve`, and an interrupted recheck
   * is re-queued by recovery and simply returns to the same gate.
   */
  async recheck(taskId: string): Promise<{ status: TaskStatus; review?: Review; quality?: QualityReport; reason?: string }> {
    const task = this.deps.store.get(taskId);
    if (!task) throw new Error(`no task ${taskId}`);
    if (task.status !== "awaiting_publish_approval") throw new Error(`task ${taskId} is ${task.status}; recheck needs awaiting_publish_approval`);
    const art = this.deps.store.artifacts(taskId);
    const prepared = PreparedSchema.parse(art.prepare?.value);
    const investigation = InvestigationSchema.parse(art.investigate?.value);
    const controller = new AbortController();
    this.active.set(taskId, controller);
    this.deps.store.update(taskId, { status: "running" });
    logger.info("recheck.start", "re-running quality and review at the publish gate; the gate itself is unchanged", { taskId });
    try {
      const synced = await syncWithBase(prepared.workspace);
      if (synced.merged) logger.info("recheck.synced", `merged ${synced.behind} new commit(s) from ${prepared.workspace.baseRef} into ${prepared.workspace.branch}`, { taskId });
      const quality = await this.qualityLoop(taskId, prepared, investigation, controller.signal);
      this.deps.store.saveArtifact(taskId, "quality", quality);
      const review = await this.reviewWithRevision(taskId, prepared, investigation, quality, controller.signal);
      this.deps.store.update(taskId, { status: "awaiting_publish_approval", error: null });
      logger.info("recheck.done", `review approved; back at the publish gate (Sonar gate ${quality.finalSonar.qualityGate ?? quality.finalSonar.status})`, { taskId });
      return { status: "awaiting_publish_approval", review, quality };
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      const status: TaskStatus = /\[final\]/.test(reason) ? "rejected" : "awaiting_publish_approval";
      this.deps.store.update(taskId, { status, error: reason });
      logger.warn("recheck.failed", `${status}: ${reason}`, { taskId });
      return { status, reason };
    } finally {
      if (this.active.get(taskId) === controller) this.active.delete(taskId);
    }
  }

  async prepare(taskId: string): Promise<Prepared> {
    const task = this.deps.store.get(taskId);
    if (!task) throw new Error(`no task ${taskId}`);
    const meta = await this.deps.github.repo(task.repo);
    const issue = await this.deps.github.issue(task.repo, task.issueNumber);
    if (issue.state !== "open") throw new FinalError(`issue #${issue.number} is ${issue.state}`);
    const comments = issue.comments ? await this.deps.github.comments(task.repo, task.issueNumber) : [];
    const ws = await ensureWorkspace(this.deps.workspaceRoot, task.repo, meta.clone_url, meta.default_branch, task.issueNumber);
    const cmds = detectCommands(ws.path);
    return PreparedSchema.parse({
      taskId,
      repo: task.repo,
      defaultBranch: meta.default_branch,
      issue: {
        number: issue.number,
        title: issue.title,
        url: issue.html_url,
        labels: issue.labels,
        body: (issue.body ?? "").slice(0, 20_000),
        discussion: comments.slice(-15).map((c) => `@${c.user?.login ?? "?"} (${c.created_at}):\n${c.body ?? ""}`).join("\n\n").slice(0, 20_000)
      },
      workspace: ws,
      testCommand: cmds.test,
      installCommand: cmds.install
    });
  }

  /** Test → SonarQube → feed findings to the developer → repeat, up to maxIterations. */
  async qualityLoop(taskId: string, prepared: Prepared, investigation: Investigation, signal: AbortSignal): Promise<QualityReport> {
    const iterations: QualityReport["iterations"] = [];
    const max = this.deps.config.maxIterations;
    for (let i = 1; ; i++) {
      if (signal.aborted) throw new Error("cancelled");
      const tests = await runTests(prepared.workspace.path, detectCommands(prepared.workspace.path), this.deps.config.testTimeoutMs, signal);
      logger.info("tests.result", tests.ran ? `${tests.command}: ${tests.passed ? "PASS" : "FAIL"} (exit ${tests.exitCode})` : tests.note ?? "not run", { taskId, agent: "test-runner" });
      const changed = (await diffAgainstBase(prepared.workspace)).files;
      const sonar = await this.deps.sonar({ repo: prepared.repo, dir: prepared.workspace.path, branch: prepared.workspace.branch, changedFiles: changed, signal });
      const actionable = sonar.findingsInChangedFiles.filter((f) => f.severity !== "INFO");
      const gateFailures = sonar.status === "analyzed" && sonar.qualityGate !== "OK" ? (sonar.failedConditions?.length ? sonar.failedConditions : [`quality gate ${sonar.qualityGate}`]) : [];
      const clean = (tests.passed || !tests.ran) && actionable.length === 0 && gateFailures.length === 0;
      if (clean || i >= max) {
        iterations.push({ iteration: i, tests, sonar, fix: null });
        return { iterations, finalTests: tests, finalSonar: sonar, converged: clean };
      }
      logger.info("quality.feedback", `iteration ${i}: ${tests.passed ? "" : "failing tests; "}${actionable.length} SonarQube finding(s)${gateFailures.length ? `; gate: ${gateFailures.join("; ")}` : ""} → developer`, { taskId });
      const feedback: Feedback = { failingTests: tests.passed ? null : tests.outputTail, sonarFindings: actionable, reviewFindings: [], qualityGateFailures: gateFailures };
      const fix = DevReportSchema.parse(await invokeBounded(this.registry.forCapability("code.modify"), { prepared, investigation, iteration: i + 1, feedback }, taskId, signal));
      iterations.push({ iteration: i, tests, sonar, fix });
      this.deps.store.saveArtifact(taskId, `fix-${i + 1}`, fix);
    }
  }

  /**
   * Runs or resumes a task's Omega workflow until it finishes, fails, or stops at an approval gate.
   * A task with a saved checkpoint resumes from it: completed steps are not run again.
   */
  async advance(taskId: string): Promise<AdvanceResult> {
    const { store } = this.deps;
    const task = store.get(taskId);
    if (!task) throw new Error(`no task ${taskId}`);
    const controller = new AbortController();
    this.active.set(taskId, controller);
    store.update(taskId, { status: "running", error: null });
    const input = { input: { taskId }, metadata: { workflowApprovals: this.approvals(taskId) } };
    const onEvent = (e: AgentWorkflowStreamEvent) => this.onEvent(taskId, e);
    const runner = new AgentWorkflowRunner({ runtime: new OmegaRuntime({ tools: this.tools(taskId, controller.signal), providers: new ProviderRegistry() }), onEvent, durability: "sync" });
    let run: AgentWorkflowRunOutput;
    try {
      if (task.checkpoint) {
        const checkpoint = JSON.parse(task.checkpoint) as AgentWorkflowCheckpoint;
        logger.info("workflow.resume", `resuming from ${checkpoint.phase} checkpoint at superstep ${checkpoint.superstep}; completed: ${checkpoint.completedNodeIds.join(", ")}`, { taskId });
        run = await runner.resume(this.workflow, input, { checkpoint });
      } else {
        logger.info("workflow.start", `assembled workforce: ${this.registry.assemble([...TASK_CAPABILITIES]).map((w) => `${w.capability}→${w.agent.name}`).join(", ")}`, { taskId });
        run = await runner.run(this.workflow, input);
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      return this.finish(task, controller, { status: this.retryOrFail(task), reason });
    }
    return this.finish(task, controller, this.classify(task, run, controller.signal.aborted));
  }

  private finish(task: TaskRow, controller: AbortController, r: AdvanceResult): AdvanceResult {
    if (this.active.get(task.id) === controller) this.active.delete(task.id);
    const patch: Parameters<WorkforceDeps["store"]["update"]>[1] = { status: r.status, error: r.reason ?? null };
    if (r.status === "succeeded" && r.run) patch.result = JSON.stringify(r.run.output);
    this.deps.store.update(task.id, patch);
    const level = r.status === "failed" || r.status === "rejected" ? "warn" : "info";
    logger[level]("task.status", `${r.status}${r.reason ? `: ${r.reason}` : ""}`, { taskId: task.id });
    return r;
  }

  private classify(task: TaskRow, run: AgentWorkflowRunOutput, cancelled: boolean): AdvanceResult {
    if (run.status === "succeeded") return { status: "succeeded", run };
    if (run.status === "waiting") {
      const cp = run.checkpoints.at(-1);
      const gate = cp?.nextNodeIds.find((n) => n === PLAN_GATE || n === PUBLISH_GATE);
      return { status: gate === PUBLISH_GATE ? "awaiting_publish_approval" : "awaiting_plan_approval", run, reason: undefined };
    }
    const stepReason = run.steps
      .filter((s) => s.status === "failed")
      .map((s) => s.error ?? s.toolResult?.error ?? s.toolResult?.content ?? s.nodeId)
      .map(String)
      .filter((value) => value.trim().length > 0)
      .join("; ");
    const reason = run.statusReason?.trim() || stepReason || `workflow ${run.status} without a reason`;
    if (cancelled) return { status: "cancelled", run, reason: "cancelled by user" };
    const approvals = this.approvals(task.id);
    if (Object.values(approvals).includes(false)) return { status: "rejected", run, reason: `a human rejected the ${approvals[PLAN_GATE] === false ? "plan" : "publication"}` };
    if (/\[final\]/.test(reason)) return { status: "rejected", run, reason };
    return { status: this.retryOrFail(task), run, reason };
  }

  private retryOrFail(task: TaskRow): TaskStatus {
    const fresh = this.deps.store.get(task.id)!;
    return fresh.attempts <= this.deps.config.maxRetries ? "queued" : "failed";
  }

  private onEvent(taskId: string, e: AgentWorkflowStreamEvent): void {
    if (e.kind === "workflow.checkpointed" && e.checkpoint) {
      // Persisted synchronously before Omega starts the next superstep.
      this.deps.store.update(taskId, { checkpoint: JSON.stringify(e.checkpoint), workflowRunId: e.workflowRunId });
      logger.info("checkpoint.saved", `${e.checkpoint.phase} @${e.checkpoint.superstep}: done [${e.checkpoint.completedNodeIds.join(", ")}] next [${e.checkpoint.nextNodeIds.join(", ")}]`, { taskId, runId: e.workflowRunId });
    } else if (e.kind === "workflow.step.started" && e.nodeId) {
      logger.info("step.started", `${e.nodeId}${e.attempt && e.attempt > 1 ? ` (attempt ${e.attempt})` : ""}`, { taskId, runId: e.workflowRunId });
    } else if (e.kind === "workflow.step.finished" && e.nodeId) {
      logger.info("step.finished", e.nodeId, { taskId, runId: e.workflowRunId });
    } else if (e.kind === "workflow.step.retrying" || e.kind === "workflow.step.failed") {
      logger.warn(e.kind === "workflow.step.failed" ? "step.failed" : "step.retrying", `${e.nodeId ?? "?"}: ${e.error ?? ""}`, { taskId, runId: e.workflowRunId });
    } else if (e.kind === "workflow.waiting") {
      logger.info("workflow.waiting", `waiting for human approval at ${(e.nextNodeIds ?? e.checkpoint?.nextNodeIds ?? ["gate"]).join(", ")}`, { taskId, runId: e.workflowRunId });
    }
  }
}
