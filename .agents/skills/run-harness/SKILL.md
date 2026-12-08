---
name: run-harness
description: Runs or resumes the dbclutch Manager Goal across the eight Codex lifecycle stages, including fresh subagents, verified commits, and evidence updates. Use when starting, resuming, or advancing the dbclutch harness.
---

# Run the dbclutch harness

Only the Manager runs this workflow. Recover from `../AIDLC/STATE.md`, `../AIDLC/PROGRESS.md`, Git and the active plan entry. Keep the Manager's read scope there, in `AGENTS.md`, and in the relevant skill references. Delegate source, full diffs, logs, and broad research. Resume the same Goal in the same chat. In a replacement chat, reconstruct from disk and start a new Goal with the remaining outcome when the user requests it. Read [PHASES.md](PHASES.md) for the commit and restart protocol; read [ROUTING.md](ROUTING.md) for model selection.

## Start or recover

1. Confirm this is the agreed checkout and workspace. Use a single Manager for these state folders. Read `STATE.md`, the relevant `PROGRESS.md` row, and the active phase in `PLANS.md`. Reconcile any in-progress commit or evidence operation first. Preserve all unrelated edits. Ask the user only for input or authority required by the active work.
2. For a new project, take the user's idea and constraints, then spawn a fresh `planner` for Phase 0. It drafts the plan and measurable demo outcome without editing application code. Spawn a `researcher` only if an open question warrants it. Bring material options, tradeoffs, and a recommendation to the user in this chat. Record the decision in `STATE.md`, pass it back to the active planner or spawn a fresh planner if its run ended, and get agreement on the proposed MVP and release objective before implementation. Routine reversible choices can be recorded and handled within scope.
3. If a Goal is already active, use it. Otherwise start one when the user requests Goal mode. Use the agreed release and evidence criteria as the finish line. Checkpoint before asking a question or ending a turn. Honor the user's pause or resume. While a decision or approval is pending, perform independent in-scope work if available, then wait with the checkpoint intact.

## Execute one phase

1. Check only prerequisites that apply to this phase. Have a fresh `planner` write or revise a phase if it lacks usable scope and checks. Use its routing proposal where justified. Persist the scope, base, required checks, dependencies, remaining choices and next action before delegation.
2. Spawn the `executor` for repo changes. Research, read-only, or documentation phases may assign their deliverable to the appropriate role. Spawn from minimal context with the phase ID, acceptance checks, exact checkout, AIDLC and evidence paths, model/effort, and write scope. Use a new agent for each role in each phase and each repair pass. Only the Manager spawns. Close finished agents where supported. Run sequential writers in the agreed checkout. Use a worktree only when isolation helps and record its path and branch before edits.
3. After freezing the candidate, spawn a fresh `verifier` and `security-reviewer` in parallel. They must check the same candidate. Require explicit PASS from both, with evidence. A missing required check is BLOCKED. For FAIL, delegate targeted repairs to a fresh executor and verify the new candidate again with fresh reviewers. Preserve the failure, root cause, fix, and rerun in the phase record. Reassess the plan after two unsuccessful repairs and involve the user if scope or an unresolved material decision requires it.
4. Follow [PHASES.md](PHASES.md) to obtain the user's phase-specific commit approval, commit and verify the candidate, then hand the resulting receipt to a fresh `evidence-scribe`. Pure research or verification phases can finish with a verified artifact when no repo change is needed. Require the same independent checks and record the exact source revision used, when relevant.
5. Match evidence to the phase, validate its links, and mark the phase complete only after both source and evidence are reconciled. Report the outcome, checks, decisions and commit or artifact link concisely. Advance to the next planned phase when no user action is due. Mark a lifecycle stage complete only when every required phase and its exit evidence are complete.

## Finish

- In Review, use actual GitHub `@codex review` if available, useful, and authorized. Review findings against the affected revision. Record the disposition of material findings. A local Codex review of the candidate also satisfies the review workflow when the integration is unavailable.
- In Automate, prove one repeatable workflow against a real manual baseline. Phase 0 may shortlist candidates. Choose and validate the product-specific skill, scheduled task, or CI workflow once the repeated work is understood and the cost is justified.
- Check all eight stage entries and the weighted rubric. Review the redacted evidence and validate access to the public repository, evidence pack, and live project or runnable release. Check links as a judge would see them. Prepare the submission fields from `EVIDENCE_PACK.md`. Publishing and submitting require user authorization. Mark the Goal complete when the agreed outcome is verified.
