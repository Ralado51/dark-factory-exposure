# FACTORY.md

Track: **Exposure** (stages 1 to 4). Result repository: this one.
Status of the submitted run: stage 1 done, stage 2 done, stage 3 done (approved after one rejection), stage 4 done (approved first time). All four stages were delivered.

Final check on a clean clone of the result repository at commit `bb583af` (`harness run --all --mode isolated`, machine idle, 16 December 2026): stage 1, 2, 3 and 4 each pass on the shipped checks, and each stage folder claims its own stage. The harness notes that this is only part of the tests applied at judging.

The same check was repeated on a fresh clone of the public GitHub repository at commit `25e349e`, with the same result; `harness check` also passed there.

Every number below is from the room logs, `usage.json`, `agy usage` or the harness.

## 1. Seats and setup

Three seats, three mandates in `mandates/`, one room per stage (`room-1.json` ... `room-4.json`), one result repository carried across the stages.

| Seat | Harness | Model | Effort | Role |
|---|---|---|---|---|
| coordinator | Claude Code | claude-sonnet-5-5 | high | Plans, hands work over, writes the final report. Never writes product code. |
| builder | Antigravity CLI (ACP) | gemini-4-neon-xhigh | xhigh | Implements the stage, builds and runs it, commits, reports evidence. |
| verifier | Claude Code | claude-sonnet-5-5 | high | Checks each committed revision from a clean copy. Never edits the implementation. |

Machine: Windows 11 host, WSL2 Ubuntu, Docker Desktop with WSL integration. Band Desktop runs the seats natively on Windows with the working folder on a mapped drive (`W:` pointing at the WSL filesystem).

To stand it up:

1. Install Band Desktop, Docker Desktop (WSL integration on), WSL2 Ubuntu, Claude Code and the Antigravity CLI (`agy`).
2. Clone the kickoff kit. Create an empty result repository and commit `mandates/` as its first commit.
3. Create three seats in Band Desktop and set each seat's working folder to the workspace that holds the kit and the result repository.
   - coordinator and verifier: runtime "Claude Code", model and effort as in the table. Both use a small `.cmd` wrapper that sets `CLAUDE_CONFIG_DIR` to a dedicated config folder, so the seats use one Claude account and no global `CLAUDE.md`, hooks or plugins.
   - builder: runtime "ACP agent", custom command `agy`, argument `acp`, model `gemini-4-neon-xhigh`.
4. Paste each mandate into the seat's Instructions. The builder's runtime cannot hold standing instructions, so the coordinator mandate makes the coordinator send `mandates/builder.md` to the builder in its first handoff of every room.
5. Open a new room per stage with the three seats. The only human message is the dispatch for that stage: it names the workspace, the result repository, the spec file and the folder to deliver in.

Claude seats ran with the Claude account's default skills only. No custom skill, hook, `CLAUDE.md` or memory was loaded. The Codex plugin was disabled in that account for the run.

## 2. Design choices and why

- **Different model families for build and check.** The builder is Gemini Neon, the two other seats are Claude. A reviewer from another family is less likely to share the builder's blind spots. It also let us spend the two quotas separately.
- **The coordinator never writes code, and the verifier never edits.** Ownership is clear in the room log: one seat commits, another judges that exact commit.
- **Verification starts only from a committed revision.** The coordinator hands the verifier a full SHA plus the complete requirements. The verifier builds from a clean `git archive` of that SHA, runs its own scripts and the shipped harness, and reports APPROVE or REJECT with evidence and reproduction steps.
- **The coordinator does not spell out the verifier's handle in briefs to the builder.** A mention wakes a seat, so naming the verifier early pulled it into work that was not its own. When the builder must report to the verifier, the brief tells it to look the handle up with `band chat participants`.
- **Every handoff carries the whole task.** The task, requirements, absolute paths and the stage rules are repeated in each handoff, so a seat does not depend on earlier chat.
- **One room per stage, one repository for all stages.** Each stage starts with empty seat memory and builds on the previous stage's folder, which stays unchanged.
- **Mandates are generic.** They say how to work (own one role, build to the requirements, never special-case a test, report real results). They do not name the challenge, an endpoint or a check.
- **Quality bar in the builder mandate.** When the requirements define a baseline, the builder measures against it and reports the real figure before handoff.

## 3. What failed (and what we changed)

These happened in rehearsal runs on 14 and 15 December, outside the submitted rooms.

- **The verifier started implementing.** When the coordinator wrote the verifier's `@handle` in a handoff to the builder (even to say "wait"), the verifier read the task and began to build. Fix: coordinator mandate lines that forbid writing the verifier's handle until a commit exists. After that the verifier stayed silent until the commit.
- **Written Instructions are not enough for one runtime.** Band does not apply Instructions to the ACP runtime, so the builder never held its mandate. Fix: the coordinator sends the builder mandate text in the first handoff of each room.
- **Rejections that changed the work.** Rehearsal stage 1: the verifier rejected a build whose `POST /tokens` did not match its reading of the spec. Rehearsal stage 2: it rejected a planner that was worse than the starting policy on one seed (2.5x).
- **Windows path problem.** A `.cmd` wrapper cannot start in a UNC path, so the Claude seats first ran in `C:\Windows`. Fix: map the WSL filesystem to a drive letter and use that as the working folder.
- **Session drops.** After a seat's Instructions were changed or the seat restarted inside an active room, its host session sometimes stopped reporting. Fix: change Instructions and restart seats only when no room is active.
- **Band Desktop error chip (observed by the author).** The verifier's status showed "Error: Runtime status is available in local diagnostics" right after it posted its verdict, in two rooms. The verdicts and the coordinator's reports are in the room log, and no step was repeated because of it. The author did not see the chip in the web console; we did not investigate the cause.

### Incidents in the submitted run

- **Docker Desktop failed during stage 3 (19:30 to 19:57).** At 19:30 the builder's container tests failed with a read-only filesystem error and I/O errors on the WSL2 disk. It checked host disk space, ran `docker desktop status` at 19:31:22 and `docker desktop restart` at 19:31:33. That command returned only at 19:57:28, after 25m56s. The author also restarted Docker Desktop by hand on the host at about 20:00 (exact time not logged) and sent nothing to the room. That is a human action outside the room. The log does not show whether it unblocked the builder's restart command or whether that command finished on its own. The pause is inside the delivery time. The cause was not confirmed; the system drive had about 6 GB free, which is the likely reason.
- **The builder's shell hung in stage 3 (about 17:36 to 17:45).** Commands returned "terminated by signal or canceled", even `echo ok`. At 17:45:16 the builder marked task #1 blocked and asked for a restart. At 17:45:53 the coordinator ran `band --session builder restart` by itself and at 17:49:39 told the builder to resume. No human acted. The builder's own note at 17:45:38 says the shell was slow (about 20 s PowerShell start-up) rather than dead.
- **The builder ran out of quota at 21:25 in stage 3.** It had committed the fix (`d14b1ee`, 21:24:54) but could not post its report. The coordinator asked the verifier to re-verify that commit and said no builder report existed, so nothing was taken as pre-verified. The verifier approved from a clean copy. The builder kept posting quota notices until 21:40. The quota pause is inside the delivery time.
- **The verifier waited for a commit in all four rooms.** Room 4: the only human message is the dispatch (14:01:21); the builder's commit `bb583af` is at 14:27:16 and the verifier's first action at 14:28:00, 44 seconds later, after about 27 minutes of waiting. Room 3: the only human message is the dispatch (17:12:08); the builder's first commit `ce7288d` is at 20:18:47 and the verifier's first action at 20:20:07, after about 3 hours of waiting. Room 1: the only human message is the dispatch (09:55:48); the verifier's first action was at 10:19:43, right after the builder's handoff. Room 2: the only human message is the dispatch (11:16:34). At 11:22:49 the verifier was woken by the builder's plan, read the shared task, and chose not to reply, because there was no committed revision yet. It started verifying at 11:35:18, after the handoff, and built or edited nothing before that.

## 4. Time and model spend

Time is from the room logs (first to last message of a seat in each room). Tokens for the Claude seats come from `usage.json`. The Neon seat is not in `usage.json`, so we report the percentage of its quota used, measured with `agy usage` before and after each stage.

| Stage | Room | Dispatch to final report | Verifier verdicts | Neon weekly quota | Neon 5-hour quota |
|---|---|---|---|---|---|
| 1 | room-1.json | 09:56 to 10:42 (about 46 min) | APPROVE first time | 62% to 59% (3 points) | 86% to 71% (15 points) |
| 2 | room-2.json | 11:16 to 13:34 (2 h 17 min 37 s) | REJECT at 12:24:10, APPROVE at 13:33:47 | 58% to 42% (16 points) | not measured (the window reset during the run) |
| 3 | room-3.json | Dispatch 17:12:08, last message 21:40:56 (4h28m48s), 1,434 messages | REJECT of `ce7288d` at 21:01:37; APPROVE of `d14b1ee` at 21:40:31 | 44% at 17:11, 17% at 21:53 (27 points) | 100% at 17:11, 0% at 21:53 (whole window; the builder hit its quota at 21:25) |
| 4 | room-4.json | Dispatch 14:01:21, last seat message 15:12:22 (1h11m01s), 509 messages | APPROVE of `bb583af` at 15:11:48, no rejection | 100% at 13:56, 92% at 15:43 (8 points) | 100% at 13:56, 70% at 15:43 (30 points); the window reset moved from 18:56 to 19:02, so it started with the dispatch |

Where the time went in stage 2: the builder took about 19 min for the first revision. The first verification took 47 min and ended in a REJECT. The rework took 27 min. The second verification took 42 min and ended in an APPROVE. Verification took more wall-clock time than building.

Neon quota set the schedule. Stage 1 and stage 2 fit in one 5-hour window each. Stage 3 phases: builder 17:12 to 20:18 (3h06m, including the Docker stop), first verification 20:20 to 21:01 (42 min), rework 21:02 to 21:24 (23 min), second verification 21:25 to 21:40 (15 min). Stage 3 used a whole 5-hour window and 27 points of the weekly quota, so stage 4 waited for the weekly reset (16 December, 10:38).

Claude tokens for stage 1 (claude-sonnet-5-5, coordinator and verifier): input 124, cache write 234,838, cache read 6,363,299, output 67,987.
Claude tokens for stage 2 (difference between cumulative `harness usage` runs): input 246, cache write 340,792, cache read 16,203,373, output 138,738.
Claude tokens for stage 3 (difference between cumulative `harness usage` runs): input 316, cache write 469,212, cache read 19,163,582, output 112,564. Cumulative after stage 3: input 686, cache write 1,044,842, cache read 41,730,254, output 319,289, in 6 sessions.
Stage 4 phases: builder 14:01 to 14:27 (26 min, one commit, `bb583af` at 14:27:16), verification 14:28 to 15:11 (44 min, one APPROVE), final report at 15:12:01. No rejection, no Docker or quota incident in stage 4.
Claude tokens for stage 4 (difference between cumulative `harness usage` runs): input 158, cache write 266,153, cache read 9,499,159, output 83,153.
Claude tokens for the whole run (`usage.json`, `claude-sonnet-5-5`, 8 sessions, 12:55Z on 15 December to 18:12Z on 16 December): input 844, cache write 1,310,995, cache read 51,229,413, output 402,442. These are the coordinator and verifier seats only. The builder's Gemini usage is not in `usage.json`; its cost is the Neon quota in the table above.
Plans: Google AI Pro (Neon), Claude Team seat (Claude).

## 5. How the factory catches and recovers from bad work

- **Independent verification of an exact commit.** Verdicts name the full SHA. A different seat, on a different model family, rebuilds from a clean copy.
- **The verifier tests what the shipped checks do not ask.** Stage 1: about 340 black-box checks, durability under `kill -9`, concurrency, import and export, limits. Stage 2: 340k version-comparison checks against its own reference, a 1,300-seed fuzz of plan rules 3 and 4, a Chromium check of the dashboard, byte-exact replay of a stage-1 export.
- **Real catch in the submitted run.** Stage 2, first revision: `POST /plans` took 1.2 to 2.9 s on a large hot data set, and over 10 s in the worst case, against a 1 s limit. The verifier measured it, found the loop in the planner that caused it, and gave a reproduction script. The coordinator sent the builder back with the report. The new revision took 64 to 231 ms and was approved with 0 violations of rules 3 and 4.
- **Second real catch, stage 3, first revision.** The verifier rejected the revision at 21:01:37 for three defects: `POST /plans` never returned for some inputs and froze the whole service (the verifier supplied a script that reproduces it on a fresh container); a plan broke rule 3 of stage 3 (requirements of an upgraded package not held after the upgrades); and concurrent reads at maximum volume took 1.45 s against a 1 s limit. The coordinator opened a rework task for the builder with the exact repro and the rule restated.
- **Recovery without a human.** The coordinator records the rejection, hands the defect back to the builder, and asks the verifier for a fresh check on the new commit. History is never amended, rebased or squashed.
- **Stage folders are frozen.** Once a stage is approved its folder is not touched again. We checked `git diff` on earlier stage folders at each new stage.

## 6. Known limits of the delivered services

- Stage 1 (Python, `uvicorn==0.34.0` on `python:3.12-slim`): the Dockerfile pins `uvicorn` but not its own dependencies, and the base image tag is not pinned to a full version. A fresh build in the future could pick newer transitive versions. Installed versions in the locally built image (`pip freeze`): `click==8.5.1`, `h11==0.16.0`, `uvicorn==0.34.0`. The two transitive packages are not pinned in the repository, so the versions above are what one build on 15 to 16 December 2026 resolved.
- Planner is a heuristic, not an exact optimum. Against the starting policy in the verifier's 180-day simulator it was better on most seeds, by small amounts in stage 2 (0.68% to 2.63% in total), with one seed slightly worse.
- Export latency grows with the stored idempotency history (0.39 s for a 6.8 MB export in stage 1).
- The dashboard hides the ecosystem select and refresh button until the first successful open (allowed by the stage 2 spec).
- Stage 3: at 1,000 slots on the maximum-volume state, `POST /plans` took 1.10 to 1.23 s in four of four verifier runs, above the 1 s limit (0.74 to 0.95 s at 100 to 300 slots, one 1.58 s outlier at 100). The verifier did not block because it found no failing case at ordinary volumes, and the host (Docker Desktop on Windows) is noisy. It suggested a 0.6 s planner time budget; stage 3 was already final, so it was not applied.
- The builder never reported its own test run for the final stage 3 revision (quota); the evidence is the verifier's.
- Stage 4 (from the coordinator's final report and the verifier's report): after a stage-1 or stage-2 import, `as_of` below the imported highest day (422 in the verifier's data) follows the stage-3 rule; failed-upgrade handling judges a team from only the last 1 to 2 days of plan outcomes; state lives in one SQLite file, so the service is single-node. The builder reported its planner cutting loss by 65% to 78% against the stage-4 starting policy. The verifier's own baseline measured 44% to 66% over 9 simulated quarters and did not reproduce the builder's figure, so we report the verifier's.

## 7. Notes on authorship

Humans wrote `README.md`, `FACTORY.md` and `mandates/`. No product code was written by a human. The mandates and these documents were drafted with help from a Claude chat assistant and then edited by the team.
