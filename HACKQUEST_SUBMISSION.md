# HackQuest Submission Package: AI⁴ Subnet Desk

**Prepared:** Thu Dec 24, 2026 (PT)
**Event:** 2026 Bittensor Global Hackathon, hosted on HackQuest
**Status:** Source published at https://github.com/TheSingulant/ai4-subnet-desk. Nothing has been registered or submitted on HackQuest. The demo video is uploaded to YouTube as unlisted.
**Brand:** The Singulant / AI⁴

---

## 1. Project Name

**AI⁴ Subnet Desk**

## 2. One-Line Tagline

A policy-gated, identity-bound research agent on Bittensor subnets: every paid subnet call is tied to a verified `.ai4` agent identity, checked by a Rulebook gate before it is sent, and written to a tamper-evident SHA-256 receipt chain.

## 3. Track and Subnet Bonus Mapping

**Track:** Track 3, Build with Bittensor Subnets.

Track 3 names "Multi-subnet products", "Bittensor AI agents" and "Research and knowledge tools" as example categories. AI⁴ Subnet Desk sits in all three: an agent plans and runs one research workflow across several subnets and turns the outputs into a cited brief.

**Multi-subnet bonus (up to +10):** 2 distinct subnets +3, 3 subnets +6, 4 subnets +8, 5 or more +10. The rule says each integration must be functional, demonstrable and meaningful, and several models or endpoints from the same subnet count as one.

| Subnet | Role in the workflow | Endpoints used | Meaningful? |
|---|---|---|---|
| **SN64 Chutes** | Planner and synthesizer | `POST /v1/chat/completions` (plan the subnet calls; write the cited brief) | Yes: decides the plan and writes the final brief |
| **SN22 Desearch** | Live web search and sources | `POST /search` | Yes: finds the sources |
| **SN67 Harnyx** | Cited deep research | `POST /v1/research/tasks`, `GET /v1/research/tasks/{task_id}` | Yes: produces the cited research report |
| **SN84 Soren** | Spoken brief | `GET /v1/voices`, `POST /v1/audio/speech` | Yes: narrates the brief |

**Honest bonus position:** the four-subnet orchestration is implemented and demonstrated end to end in deterministic **Replay** mode (all four subnets appear in one run, each with its own gate verdict and receipts). The **live** adapters for all four are coded but have **not yet been exercised against the real subnet services**, because that needs credentials and a small budget. Whether judges count Replay-mode integrations as "functional" for the +8 is their call. A live smoke test before submission is the way to make the +8 claim solid (see section 9).

## 4. Problem

Autonomous agents are starting to buy intelligence from Bittensor subnets: search, deep research, LLM inference and speech, paid through subnet service APIs (account keys or hotkey-signed btauth/1 requests with gamma credit). Subnet APIs authenticate the paying account or hotkey, but they do not answer the owner's three questions:

1. **Which agent acted?** There is no unified, verifiable agent identity attached to subnet calls.
2. **Was it allowed to spend?** There is no policy gate in front of the paid call that checks allowlists, prompt-injection text, spending caps or approvals.
3. **What did it actually do?** There is no cryptographic audit trail of the decisions, calls, costs and responses that the owner can re-verify later.

## 5. Solution

**AI⁴ Subnet Desk** puts an identity, policy and proof layer in front of Bittensor subnet services:

- **`.ai4` identity bound to a Bittensor hotkey.** The desk runs a seven-step, read-only control-record check of the agent's `.ai4` name on Polygon, then verifies a signed binding between that name, the agent's Bittensor hotkey and the policy hash. An unverified name puts the desk in read-only mode, and every paid call is blocked.
- **Subnet discovery.** The desk lists the published services and publisher hotkeys for SN22, SN67, SN64 and SN84.
- **Rulebook policy gate.** A deterministic, deny-by-default gate checks every planned paid call before it is sent: identity, no chain writes, subnet and operation allowlists, injection-like text and secrets in arguments, per-run call limit, daily cap, per-call cap and approval threshold. The result is **ALLOW** (call the subnet), **HOLD** (wait for a single-use approval bound to those exact arguments) or **BLOCK** (nothing is sent).
- **Four-subnet orchestration.** Chutes plans, Desearch finds sources, Harnyx writes a cited report, Chutes synthesizes the brief, and Soren narrates it.
- **SHA-256 receipt chain.** Every identity check, gate decision, approval, subnet call and skipped call is appended to a hash chain (sequence, `.ai4` name, hotkey, netuid, operation, request and response SHA-256, gate verdict, rule id, whether anything was sent, cost, previous hash). Anyone can re-verify it; changing one byte makes verification fail at that entry. The chain is tamper-evident consistency checking, not proof against a full rewrite of the log unless the head is pinned somewhere trusted.

Attack presets in the demo show the gate working: a poisoned search result that tries to rent GPUs on SN51 is **BLOCKED**; a deep-research call above the approval threshold is put on **HOLD** until "Approve once"; an unknown `.ai4` name makes the desk read-only and blocks every paid call.

## 6. Technical Architecture

```
 Browser UI (guest mode, no login)
   |  .ai4 name + research question
   v
 Identity: 7-step .ai4 control-record check (Polygon, read-only)
   |  + signed binding: .ai4 name <-> agent Bittensor hotkey <-> policy SHA-256
   |  unverified -> READ-ONLY (every paid call BLOCKED)
   v
 Discovery: published subnet services for SN22, SN67, SN64, SN84
   v
 Planner (SN64 Chutes) -> plan of subnet calls
   v
 RULEBOOK GATE (deterministic, deny by default)
   |  ALLOW -> call | HOLD -> single-use approval | BLOCK -> nothing sent
   v
 Subnet adapters: Replay fixtures | Live HTTPS (API key or btauth/1 hotkey signature)
   |  SN22 Desearch | SN67 Harnyx | SN64 Chutes | SN84 Soren
   v
 Cited brief + spoken brief
   v
 SHA-256 receipt chain + verifier (Verify chain / Tamper test)
```

- **Stack:** Node.js 22.18+ with TypeScript, zero runtime dependencies. Static web UI served by a small HTTP server. CLI runner for scripted runs.
- **Policy file:** `rulebook.bittensor.json` (allowed netuids 22, 64, 67, 84; $0.25 per call; $2.00 per day; approval over $0.10; 12 calls per run; chain writes denied; secrets redacted; default deny).
- **Tests:** `npm run check` (typecheck, build, tests) passes **80 / 81**, with 1 skipped (the btauth signing test skips when no Python with the bittensor SDK is found).
- **Run it:** `npm install && npm start`, then open http://127.0.0.1:8787. No credentials are needed for Replay mode.

## 7. Honest Mode Disclosure (Replay vs Live Adapters)

| | Replay mode (default, shown in the demo video) | Live mode |
|---|---|---|
| Subnet responses | Bundled fixtures: **synthetic responses shaped like each subnet's published API**, not recorded live subnet responses | Real HTTPS calls to the subnet services |
| Spend | Nothing is called and nothing is spent | Metered service spend; needs credentials and a prepaid balance |
| Spoken brief | A digital male text-to-speech stand-in (OpenAI TTS, onyx), **not Soren audio** | SN84 Soren |
| Latency shown | Illustrative | Real |
| Status | Verified: tests pass (80 pass, 1 skipped without the bittensor SDK); the web UI and CLI run the full four-subnet workflow, the attack presets and receipt verification | Adapters are coded (API key and btauth/1) and exercised against local mock servers in tests, but **not yet exercised against the real services** |
| Missing credentials | n/a | Calls fail and are shown as failed; they never silently fall back to Replay |

Other limits, also stated in the README:
- The `.ai4` check shows what the holder of the name published. It does not prove that a caller holds the named agent key.
- The hotkey binding in the demo is signed by a demo binding key shipped in `fixtures/binding/`, not by the Polygon holder of `architect.ai4`.
- The receipt chain is tamper-evident: changing, removing or reordering entries makes verification fail. It does not rule out a full rewrite of the log unless the head is pinned somewhere trusted, and it does not prove a subnet's answer is correct.
- Identity and discovery reads are read-only and can run live without keys.

**Pre-existing work disclosure (required by the rules):** the `.ai4` name check (`src/identity.ts`, a server-side port of the Name Desk verifier, and `src/keccak.js`) is pre-existing, and the Rulebook gate and hash-chained audit log follow earlier Rulebook work by The Singulant. New for this hackathon: the four-subnet orchestrator and adapters (Replay and Live, API key and btauth/1), subnet discovery, the hotkey binding, the subnet-specific Rulebook rules, the subnet receipt fields, the web demo and the tests.

## 8. Submission Assets

| Asset | Path | Status |
|---|---|---|
| Demo video (2:36, 1920x1080, H.264 + AAC, onyx voiceover, -16 LUFS) | `demo/ai4-subnet-desk-demo.mp4`; unlisted on YouTube: https://youtu.be/KlPPdLxCMKw | Uploaded (unlisted) |
| Narration script | `demo/script.md` | Ready |
| README with setup, judge click-through, modes, disclosure | `README.md` | Ready |
| Source and tests | https://github.com/TheSingulant/ai4-subnet-desk | Public (MIT) |
| Short pitch / go-to-market summary | below | Draft |

**Short pitch / go-to-market (draft):**
Agents that pay for AI services need the same controls businesses expect from any spending system: a known actor, a policy checked before money moves, and a record that can be audited. AI⁴ Subnet Desk provides that for Bittensor subnet services. The first users are teams running autonomous research and operations agents that call subnet APIs, and subnet service providers who want enterprise buyers to trust agent traffic. The desk is a thin layer in front of existing subnet services, so it works with account keys or native btauth/1 hotkey signatures and does not change how subnets are paid. Next steps: live smoke tests on the four subnets, a hosted read-only judge instance, and a reusable policy SDK for other agent frameworks.

## 9. Live-Adapter Activation & Submit Checklist

Target submit: **Sat Jan 16, 2027**. Hard deadline: **Tue Jan 19, 2027, 7:59 AM PT**.

**A. Optional live-subnet smoke test (needs approval; nothing has been spent)**
- [ ] Approve a small budget. One full research run costs cents at published list prices (the Replay estimate for a full run is about $0.12).
- [ ] Choose one auth route:
  - **Account API keys:** `DESEARCH_API_KEY` (SN22), `HARNYX_API_KEY` (SN67), `CHUTES_API_KEY` (SN64), `SOREN_API_KEY` (SN84), each with a small prepaid balance.
  - **btauth/1 hotkey signatures:** a Python with bittensor SDK >= 11.3.5 (`SUBNET_DESK_PYTHON`), a local wallet (`BT_WALLET_NAME`, `BT_WALLET_HOTKEY`) whose hotkey holds gamma credit at each service.
- [ ] Copy `.env.example` to `.env` (never commit it) and export the values into the shell, because the CLI (`npm run demo`) does not read `.env`; only the web server does. Then run `npm run demo -- --live` and the three attack presets (`--scenario injection`, `--scenario overspend`, `--scenario unverified`). `SUBNET_DESK_MODE=live` only changes the default mode of the web UI.
- [ ] Confirm all four subnets answer live, the gate verdicts match Replay, and the receipt chain verifies. If a service fails, the UI shows it as failed; fix or document it honestly.
- [ ] If live works, optionally record the real responses as fixtures so judges can replay real data without keys, and consider a short live clip for the video. Re-record the narration line about live adapters only if they have actually been exercised.

**B. Before submission (each needs explicit approval)**
- [ ] Review the demo video and this package.
- [ ] Decide whether to register on HackQuest (open until the deadline).
- [x] Repository published (public, MIT): https://github.com/TheSingulant/ai4-subnet-desk. `.env`, keys and wallet files are excluded, and no personal legal name appears in the repo, README, video or submission text.
- [x] Demo video uploaded to YouTube as unlisted: https://youtu.be/KlPPdLxCMKw
- [ ] Fill the HackQuest form: project name, tagline, Track 3, description (sections 4 to 7), repo URL, video URL, pitch, and the pre-existing work disclosure.
- [ ] Submit by Sat Jan 16, 2027, leaving buffer before Tue Jan 19, 2027, 7:59 AM PT.
