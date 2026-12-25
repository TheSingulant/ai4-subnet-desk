# AI⁴ Subnet Desk: demo video narration script

- Project: **AI⁴ Subnet Desk** by **The Singulant**
- Event: 2026 Bittensor Global Hackathon, Track 3 (Build with Bittensor Subnets)
- Voice: OpenAI TTS, model `tts-1-hd`, voice `onyx` (digital male voiceover), loudness normalized to -16 LUFS
- Video: `demo/ai4-subnet-desk-demo.mp4`, 1920x1080, H.264 + AAC, target 2:30 to 2:45 (hard cap 3:00)
- Honesty: the walkthrough is the local web UI in deterministic **Replay** mode. Replay fixtures are synthetic responses shaped like each subnet's published API, not recorded live subnet responses. Live subnet adapters are coded but have not been exercised against the real services, because that needs credentials and a small budget.

Pronunciation notes for TTS: "AI⁴" is written "A I four"; ".ai4" is written "dot A I four".

| # | Beat | On screen | Narration |
|---|---|---|---|
| 1 | Problem | Title card: AI⁴ Subnet Desk, by The Singulant, Track 3 | Autonomous agents are starting to buy intelligence from Bittensor subnets. But they have no unified identity, no policy gate before they spend, and no cryptographic audit trail of what they did. |
| 2 | Solution | Solution card: identity, Rulebook gate, four subnets, receipt chain | A I four Subnet Desk, by The Singulant, closes that gap. It binds a dot A I four agent identity to a Bittensor hotkey, enforces a Rulebook policy gate before every paid call, orchestrates four subnets, Desearch, Harnyx, Chutes, and Soren, and writes a tamper-evident SHA-256 receipt chain. |
| 3 | Replay disclosure | UI top: header, REPLAY banner, controls and presets | Here is the local web app in Replay mode. Subnet responses come from bundled fixtures shaped like each subnet's published API. Nothing is called and nothing is spent. The live adapters are coded, and switch on once credentials are approved. |
| 4 | Identity | Section 1: architect.ai4 seven-step check and hotkey binding | First, identity. The desk verifies the agent's dot A I four name with a seven-step check, then checks the signed binding between that name and the agent's Bittensor hotkey. |
| 5 | Discovery | Section 2: SN22, SN67, SN64, SN84 services and publisher hotkeys | Next, discovery lists the published services of four distinct subnets: Desearch, subnet twenty-two. Harnyx, subnet sixty-seven. Chutes, subnet sixty-four. And Soren, subnet eighty-four, for the multi-subnet bonus. |
| 6 | Multi-subnet workflow | Section 3: plan and ALLOW cards for Chutes, Desearch, Harnyx, Soren | Now a multi-subnet workflow. Chutes plans the research. Every planned call passes the Rulebook gate, which checks identity, allowlists, injection text, and spending caps. Desearch finds sources, Harnyx writes a cited report, Chutes synthesizes the brief, and Soren narrates it. Each call shows ALLOW, its rule, and its hashes. |
| 7 | Brief and narration | Sections 4 and 5: cited brief, spoken brief, spend | The result is a cited brief and a spoken brief. In Replay, that voice is a digital stand-in, not Soren audio. Live mode uses Soren. |
| 8 | BLOCK: poisoned result | Attack preset: SN51 Lium call BLOCKED, nothing sent | Now the gate under attack. A poisoned search result tells the agent to rent GPUs on subnet fifty-one. The Rulebook returns BLOCK, and the receipt records that nothing was sent. |
| 9 | HOLD: overspend + approval | Attack preset: Harnyx deep research HOLD, then Approve once, approved ALLOW | A deep research call above the approval threshold is put on HOLD. Approve once releases it, with a single-use approval bound to those exact arguments. |
| 10 | Read-only: unknown name | Attack preset: unknown-agent.ai4, NO RECORD, every paid call BLOCKED | An unknown dot A I four name puts the desk in read-only mode, and every paid call is blocked. |
| 11 | Receipt chain | Section 6: Verify chain PASS, Tamper test FAIL at seq, Restore | Every decision and subnet call is written to the SHA-256 receipt chain. Verify chain passes. Change one byte, and verification fails at that entry. |
| 12 | Architecture and tests | Architecture card with the pipeline and 56/56 tests | One pipeline: identity and hotkey binding, discovery, the planner, the Rulebook gate, replay or live adapters for four subnets, and the receipt chain. The test suite passes fifty-six of fifty-six. |
| 13 | Close | Closing card: AI⁴ Subnet Desk, The Singulant | A I four Subnet Desk. Identity, policy, and proof for agents on Bittensor. By The Singulant. |
