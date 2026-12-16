---
name: ultramagnus23-repos
description: Index of Chaitanya Tripathi's (ultramagnus23) GitHub repos. What each one does, where it stands, how to run it and where it is headed. Read this before working in any of his repos, before choosing which repo a task belongs to, or when a task touches more than one of them.
---

# ultramagnus23 repo index

Last checked: 16 Dec 2026. Repos move fast, so treat every "state" line as a claim to check against the repo's own README, open PRs and CI before you rely on it.

Each core repo carries its own skill at `.claude/skills/<repo>-guide/SKILL.md` with setup, run and test commands. This file is the map; those files are the street directions.

## How to work in these repos

- Read the repo's README, its own skill and any `CLAUDE.md` first. CollegeOS has a long `CLAUDE.md` that wins over anything here.
- Run the same checks CI runs before you push. Each repo skill lists them.
- Open a pull request unless the repo's skill says changes go straight to the default branch.
- Say what is built and tested, what is only planned, and what was never run on real hardware or real users. Every core repo already writes its README this way; keep it.
- Write prose in plain sentences, without em dashes.
- Never commit secrets. Every repo with a backend has an `.env.example`; copy it and fill it locally.

## Core repos (7)

| Repo | What it is | State on 16 Dec 2026 | Run it |
|---|---|---|---|
| [Apex_F1](https://github.com/ultramagnus23/Apex_F1) | Reproducible F1 performance analysis from public timing and telemetry (OpenF1, FastF1). Every claim tagged OBSERVED, HYPOTHESIS, INCONCLUSIVE or UNKNOWN. Race pace, ERS clipping, a reverse-engineered car model and lap simulator. | Phase 4 of 5 done, Phase 5 (car model, strategy) in progress. PR 5 (race strategy model) and PR 6 (coast-down drag, strategy guard, README figures) are open. | Python 3.12 + uv: `uv sync --locked`, `uv run pytest -m "not network"` |
| [HoloForge](https://github.com/ultramagnus23/HoloForge) | Computational holography research. Part 1: degradation study of phase-only holograms, published as an Optica Open preprint. Part 2: media-in-the-loop holography through a differentiable photopolymer recording model. | Part 2 was declined by JOSA A (Oct) and Applied Optics (Nov). Draft PR 18 prepares a JOSA B revision. PR 17 fixes the README's Part 2 status. | `cd part2/code && pip install -r requirements.txt && python -m pytest -q tests` |
| [Holo-Agent](https://github.com/ultramagnus23/Holo-Agent) | Self-hosted reasoning agent around the HoloForge Part 2 twin: every number in an answer traces to a tool call. Also its own small-model training pipeline and 2D vision tools. | Phase 1 gate met. Training pipeline built; the 1 GB laptop trial (`python -m holoagent.lm trial`) has not been run on his machine yet. Pushes go to `master`. | `pip install -e ".[dev]"`, `pytest` (needs a HoloForge checkout for anything past the fast suite) |
| [FoodSafe](https://github.com/ultramagnus23/FoodSafe) | Open food-safety platform for India on public records: standards comparison, contamination to disease links, a disease-burden engine and a state forecast. Live at foodsafev2.vercel.app. | Daily ingest running. PR 9 and PR 10 (burden engine fixes) are open. Next: state inputs, occurrence review, DALYs. | Python 3.12 + Node 20 + Postgres binaries; `pytest tests/ -q` needs no database |
| Internship_watchdog (private) | Free internship platform for Ashoka students: weekly shortlists, gap reports, tailored CVs from confirmed bullets only, outreach drafts the student approves before anything is sent. | Deployed on Render + Neon, not pilot-tested. PRs 2, 3 and 4 (AI phase 0, scoring matrix and security fixes, LinkedIn export import) are open. | `pip install -r requirements.txt`, `pytest -q`, `python -m watchdog.cli serve` |
| [CollegeOS](https://github.com/ultramagnus23/CollegeOS) | College discovery and admissions intelligence for global applicants: about 8,200 institutions, chancing model, pgvector recommendations. React + Vite frontend, Node/Express backend. | Active. Database moving from Supabase to Neon (PR 193 merged); PR 194 (Supabase root CA for Render) open. 140+ branches, many stale. | `npm install && npm run dev`; backend `cd backend && npm install && npm run dev` |
| [AIRTHRA_ERP](https://github.com/ultramagnus23/AIRTHRA_ERP) | Machine-data platform and ERP for an FGD (flue gas desulfurisation) pilot plant: Raspberry Pi edge (Rust), MQTT ingest, FastAPI, TimescaleDB, Next.js dashboard. | Edge daemon and touchscreen HMI merged in Nov; not yet run on real hardware. README still describes only P0; the code is well past it. | `docker compose up -d`, then migrations, seed and `python tests/p0_gate.py` |

## Other repos worth keeping

- [Portfolio](https://github.com/ultramagnus23/Portfolio): personal site (Next.js) at chaitanyatripathi.me and chaitanyatripathi.vercel.app. Project list lives in `data/projects.ts`. Changes go through PRs; Vercel builds a preview for each.
- [ultramagnus23](https://github.com/ultramagnus23/ultramagnus23): GitHub profile README and this index.
- Smaller or older projects: Drill, Music-Morph, TheGlobal, Before-ASH, MAA, ams_redesign, Experiment_form, imagination-elevator. Check each README before assuming it still runs.

## Retired or proposed for archive

Meza (retired Oct 2026), Restaurant_App, WaveSim-optics, NOVAmart_dashboard, Sound_mani. Do not build on these without asking him.

## Where the work is headed

- Research: HoloForge Part 2 to a journal, Holo-Agent as its grounded assistant, computer vision through Holo-Agent's vision domain.
- Motorsport engineering: Apex is the portfolio for F1 engineering roles (see `docs/ENGINEERING_TRACK.md` in that repo).
- Products: FoodSafe as a research platform and paper, Watchdog as a pilot for Ashoka students, CollegeOS and AIRTHRA as live systems that must not break.
