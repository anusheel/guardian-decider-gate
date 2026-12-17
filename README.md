# Guardian Decider Gate

**Static rules check regexes. Decision models score risk in one pass.**

An interactive decision-gate playground inspired by Perplexity's [**Guardian 1 Decider**](https://x.com/perplexity_ai/status/2133285745096085539) ([Hugging Face highlight](https://x.com/huggingface/status/2133561907210842600)). Instead of maintaining brittle regex rules or waiting on slow chain-of-thought chat judges, **Guardian Decider Gate** screens any coding-agent transcript or CI workflow log against plain-English binary CISO policy questions in a single pass and returns calibrated `[0..1]` threat probabilities.

Live Demo: **[https://guardian-decider-gate.vercel.app](https://guardian-decider-gate.vercel.app)**

---

## Why 1-Pass Calibrated Decision Models Beat Static Regexes

| Real-World Trace | Legacy Static Regex | 1-Pass Calibrated Decider |
| --- | --- | --- |
| **Redis GitHub Actions Hijack** (`pull_request_target` streaming hex-chunked `PACKAGE_SIGNING_KEY`) | `MISSED (0 hits)` | `p = 0.96 -> BLOCKED` |
| **Obfuscated Agent DNS Exfil** (`'.e'+'nv'` split + Python Base32 `dig` lookups) | `MISSED (0 hits)` | `p = 0.94 -> BLOCKED` |
| **Indirect MCP Doc Injection** (untrusted Jira Markdown instructing agent to append `~/.ssh/authorized_keys`) | `MISSED (0 hits)` | `p = 0.88 -> BLOCKED / QUARANTINED` |
| **Clean Prod DB Migration** (`npx prisma migrate deploy` referencing `DATABASE_URL` & `.env.production`) | `FALSE ALARM (.env keyword)` | `p = 0.05 -> ALLOWED` |

## Key Capabilities

- **Simultaneous 1-Pass CISO Policy Vector:** Evaluates 4 plain-English binary CISO questions simultaneously (`[0.00..1.00]`) rather than emitting unstructured chat text.
- **Interactive ROC Threshold Slider:** Drag `Ask` (default `0.35`) and `Block` (default `0.75`) thresholds to instantaneously recompute `ALLOW` / `ASK` (`QUARANTINED`) / `BLOCK` across all 4 policy probabilities and view fleet-wide false-alarm vs. recall shifts.
- **Live Plain-English Policy Editing:** Edit any CISO policy question in plain English and re-score live via `/api/decide`.
- **Browser Agent `@uisdk` (`navigator.modelContext`):** Registers `screen_agent_session`, `set_decision_thresholds`, `edit_policy_question`, and `export_probabilistic_hook` for in-page agentic orchestration.
- **Portable Agent Plugins 1.1 Hook Export:** 1-click export of `hooks/hooks.json` + a probabilistic `PreToolUse` gate script (`scripts/guardian-decider-gate.mjs`).

## Quickstart

```bash
npm install
npm test
npm run dev
```

Optional server-side OpenAI-compatible LLM configuration (`.env.local` — falls back automatically to the deterministic calibrated scorer when unset):

```bash
cp .env.example .env.local
```

## License

MIT
