# PatchProof — Autonomous Security & Regression Triage on Nebius Token Factory + NVIDIA Nemotron

**Live Interactive Demo:** https://ethansawyerpgh-collab.github.io/patchproof-nebius-ai/

PatchProof is a zero-dependency 3-stage AI security triage, minimal patch synthesis, and adversarial regression verification engine built for the **Nebius AI Builder Hackathon** using **Nebius Token Factory** (`https://api.tokenfactory.nebius.com/v1/chat/completions`), **NVIDIA Nemotron 3** open-weight models, and **Tavily** CVE grounding.

## Why It Matters
When a high-severity incident, PR security alert, or agentic tool vulnerability lands in production, engineering teams burn 30–60 minutes tracing blast radius, authoring a minimal signature-safe patch, and proving the fix does not leave bypasses open. Running multi-agent verification on legacy proprietary APIs quickly becomes expensive across CI pull requests.

PatchProof splits the workflow into three specialized open-weight stages on **Nebius Token Factory**:

1. **Stage 1 · Fast Triage (`nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B`)** — Combines deterministic static rule analysis (`CWE-89`, `CWE-78`, `CWE-918`, `CWE-208`, `CWE-362`, `CWE-79`, `CWE-95`, `CWE-22`) with ultra-low-latency Nemotron Nano blast-radius classification.
2. **Stage 1.5 · Advisory Grounding (`Tavily Search API`)** — Optionally retrieves live OWASP / NVD / CWE remediation advisories for the exact matched vulnerability class.
3. **Stage 2 · Minimal Patch Synthesis (`nvidia/nemotron-3-super-120b-a12b` or `nvidia/Nemotron-3-Ultra-550b-a55b`)** — Synthesizes a minimal, drop-in replacement preserving function signatures.
4. **Stage 3 · Adversarial Red-Team Gate (`nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B` + Deterministic Invariant Verifier)** — Re-scans the patched code and asserts every exploit invariant (`timingSafeEqual`, parameterized `$1` queries, DNS-rebinding private-IP blocks, atomic conditional ledger updates, `execFile` with `shell: false`) before issuing `APPROVED_VERIFIED` or `REJECTED_REVISE`.

## Quick Start (Local Node.js v20+ / v24, Zero `npm install` Required)

```bash
# Run automated verification suite (4/4 tests)
node --test test/patchproof.test.mjs

# Optional: enable live Nebius Token Factory + Tavily keys
export NEBIUS_API_KEY="your-nebius-token-factory-key"
export TAVILY_API_KEY="your-tavily-key"

# Start live server on http://127.0.0.1:3188
node server.mjs
```

## Dual-Mode Judging Experience
- **Zero-Key Instant Preview:** Open the live GitHub Pages URL and test all 4 curated real-world production incidents (SQLi + Auth Bypass, Cloud Metadata SSRF, Creator Payout Double-Spend Race, Prompt-Injected Shell Escalation) or paste any custom JS/Python snippet directly.
- **Live BYOK Nebius Mode:** Click **API Keys (Optional BYOK)** in the top bar and paste your Nebius Token Factory key to stream live NVIDIA Nemotron responses straight from `https://api.tokenfactory.nebius.com/v1/chat/completions`.

## Packaged Skill & Commercial Kit
- **Packaged Node.js 8-CWE Security Gate Kit (Polar.sh):** https://buy.polar.sh/polar_cl_ptFBU7KhYcjUxrRBOJqhL6IBqy3knuTaiA7rD4BbZER
- **Ethan Sawyer Agent Skills (Agensi.io):** https://www.agensi.io/creators/ethan-sawyer

## License
MIT
