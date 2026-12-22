# Dark Factory: Exposure

Team: JJ IA Labs (Airton Justino de Oliveira Junior)
Track: **Exposure**
Event: Dark Factory Hackathon (Starfield Labs x BAND), 14 to 21 December 2026

A three-seat factory in Band Desktop that builds the Exposure service stage by stage: a Claude coordinator, a Gemini Neon builder and a Claude verifier. No human wrote product code.

## How to read this repository

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, setup, design choices, what failed, time and spend, how bad work is caught. Start here. |
| `mandates/` | One file per seat (`coordinator.md`, `builder.md`, `verifier.md`), each starting with its harness, model and effort. |
| `room-1.json` ... `room-4.json` | The Band rooms that built each stage, downloaded unmodified. |
| `usage.json` | Tokens used by the Claude seats, per model. |
| `stage-1/` ... `stage-4/` | One complete, buildable service per stage, each with its own `Dockerfile` and `RUN.md`. |

## Stages reached

All four stages were delivered and approved by the independent verifier seat. The submitted run used one room per stage (`room-1.json` to `room-4.json`).

- Stage 1: done, approved first time.
- Stage 2: done, first revision rejected for slow plans, second approved.
- Stage 3: done, first revision rejected (a planner hang, a rule violation and slow reads), second approved.
- Stage 4: done, approved first time.

## Run a stage

Each stage folder is self-contained. Open its `RUN.md` for the exact command, for example:

```sh
cd stage-2
# follow RUN.md
```

Services read the port from `PORT` and need no network at run time.

## Video and presentation

- Video: https://youtu.be/qhIRV3Hg3Rg
- Presentation: [Dark-Factory-Exposure.pdf](Dark-Factory-Exposure.pdf)
