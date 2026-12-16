# LLM options and prices

The LLM is optional. With `AITM_LLM_PROVIDER=none` (the default) every report comes from the rule engine at no cost.
The LLM only adds suggested threats (tagged `llm`) and turns prose into a draft model.

Prices were read from each provider's own pricing page on 2026-12-16, in USD per 1M tokens. They change often:
check again before you sign up.

**Estimate per 1,000 LLM-assisted analyses** assumes about 3,000 input and 1,500 output tokens each
(3M input + 1.5M output tokens in total).

| Option | Input / output per 1M | ~Cost per 1,000 analyses | Free tier | Data use | Notes |
|---|---|---|---|---|---|
| **Ollama, local** (e.g. `qwen2.5:3b`, `llama3.2:3b`) | $0 | $0 | Always | Stays on your machine | Needs ~4 GB RAM; slower and weaker than hosted models. Profile `llm` in docker-compose |
| **Gemini 2.5 Flash-Lite** (Google AI Studio) | $0.10 / $0.40 | ~$0.90 (paid) | Yes, rate limited | Free-tier prompts **are used to improve Google products**; paid tier is not | OpenAI-compatible endpoint |
| **Claude Haiku 5.5** (Anthropic) | $0.10 / $0.50 (prompts under 100k tokens) | ~$1.05 | No ($5 minimum credit purchase) | Not used for training by default | Best quality in this price band; may need a small adapter, which I'd confirm before connecting |
| **Groq, GPT-OSS 20B** | $0.17 / $0.36 | ~$1.05 | Yes: about 100 requests/day for this model | See Groq terms | OpenAI-compatible, very fast |
| **DeepSeek Flash** | $0.15 / $0.60 off-peak, double at peak | ~$1.35 off-peak, ~$2.70 peak | No | Servers in China; check your data rules | OpenAI-compatible |
| **OpenRouter `:free` models** | $0 | $0 | 50 requests/day (1,000/day after buying $10 credits) | Depends on the model's host | Models come and go; quality varies |
| **OpenAI GPT-5.4 nano** | $0.20 / $1.25 | ~$2.48 | No | Not used for training by default (API) | Marked deprecated by OpenAI |

## Recommendation

1. **Start with local Ollama**: zero cost and your designs never leave your machine. `docker compose --profile llm up -d`,
   then `docker exec aitm-ollama-1 ollama pull qwen2.5:3b` and set `AITM_LLM_PROVIDER=openai-compatible`.
2. If you want better suggestions from a hosted model, **Claude Haiku 5.5** or **Gemini 2.5 Flash-Lite (paid tier)**
   cost about $1 per 1,000 analyses. Use the Gemini free tier only for designs you'd be fine sharing with Google.

The app's hourly call budget (`AITM_LLM_MAX_CALLS_PER_HOUR`) and the `AitmLLMTokenSpike` alert cap spend either way.

## Sources

- Gemini: https://ai.google.dev/gemini-api/docs/pricing
- Claude: https://platform.claude.com/docs/en/about-claude/pricing
- Groq: https://console.groq.com/docs/models and https://console.groq.com/docs/rate-limits
- DeepSeek: https://api-docs.deepseek.com/quick_start/pricing/
- OpenRouter: https://openrouter.ai/docs/faq
- OpenAI: https://developers.openai.com/api/docs/models/gpt-5.4-nano
