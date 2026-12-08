# Phase checkpoints and Git

`STATE.md` holds the one active checkpoint. `PROGRESS.md` records finished phases and stage rollups. Keep detailed phase receipts under `AIDLC/verification/` so a new Manager can reconcile a checkpoint without the old chat. Store redacted proof for judges in `evidence/`. Update files by stable phase ID. When changing the active phase, finish the prior progress row first. Use a single Manager and complete each on-disk state update before starting the next action.

## Prepare and verify the candidate

1. Record the Git worktree, branch, full base `HEAD`, baseline `git status --short`, phase ID, scope, and next action before editing. Preserve user's modified and staged files. If unrelated staged changes prevent isolation, use an agreed isolated worktree or resolve with the user before staging. Keep the current checkout and branch written in `STATE.md`.
2. After the writer finishes, stage explicit phase paths and capture the `git write-tree` ID, full staged path list, and proposed commit subject. This freezes a Git candidate, including new files. Confirm that tested files match the candidate and unrelated working changes cannot affect required checks. Use an isolated candidate checkout or a fresh disposable worktree when needed. For phases with no repo change, freeze the artifact paths and content digests with the exact source revision, when relevant.
3. Reviewers get the base, candidate ID, scoped paths, and acceptance criteria. Git review uses `git diff <base> <candidate-tree>` from the recorded checkout. Record required check results for the same candidate in the phase receipt. Recheck the index tree and relevant working files after review. Change to any reviewed content invalidates the candidate and the corresponding checks.

## Prepare, approve and commit

1. Once both reviewers return PASS, record `awaiting approval` and give the user the phase, base and candidate ID, changed paths or scope, tests and audit results, material tradeoffs, remaining gaps, and exact proposed subject. Wait for explicit approval of this candidate. Artifact-only phases skip this Git approval step.
2. After approval, persist `approved to commit`, the authorized candidate and subject, and a concise record of the user's approval before calling Git. Verify the current checkout/branch, `HEAD`, staged tree and working-file consistency again. If anything that defines the candidate changed, obtain fresh checks and approval. Commit once with `git commit -m '<approved subject>'`. Keep hooks enabled. Confirm that the new commit has the recorded base as its sole parent, has the exact approved tree, and has the exact single-line message. If verification fails, record what happened and stop advancing until reconciled. Do not amend, revert, or rewrite without authorization.
3. Record `evidence pending`, full commit ID or verified artifact ID, the outcome of each required check, and all actual role/model/effort runs and decision references. Give the scribe that receipt. Verify one matching entry in the stage file and index, and record its evidence links before marking the phase complete. Because the live pack sits outside Git, this evidence update needs no Git commit.

## Resume interrupted work

| Checkpoint | Recovery |
| --- | --- |
| Planning, working, or checking | Read the latest plan and status. Reconcile partial edits and surviving reports with the recorded scope and candidate. Restart only the unfinished or stale part with fresh agents. |
| Awaiting a decision or commit approval | Restore the saved question or candidate. Use the user's recorded response if present. Otherwise wait for input and preserve the work. |
| Approved to commit | Inspect history before trying Git. If the saved checkout is at the base and candidate/approval still match, commit once. If the direct child already exists on the branch and its sole parent, tree and message exactly match the recorded transaction, reconcile it as committed. If the branch advanced further, verify that same child is in its history and reconcile before advancing. Stop if history or authorization is ambiguous. |
| Evidence pending | Recheck the source commit or artifact, repair only missing or incomplete evidence entries by phase ID, then finish the progress update. |
| Published or external action pending | Check the external system for the existing PR, release, deployment, or publication and its verified revision before requesting or performing another external action. |

The initial setup files are a distinct bootstrap candidate. When ready to commit the setup, review and verify it before requesting approval. If the setup remains uncommitted, leave those paths out of later candidates and use the scoped verification procedure. An evidence publication commit, if used, gets its own review and approval. Its public index refers to the underlying verified phases.
