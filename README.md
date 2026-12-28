# AI Context Guard — pack your codebase for ChatGPT / Claude without leaking secrets

**One command turns a project folder into a single LLM-ready Markdown bundle — with API keys, tokens and passwords redacted *inside* the files, not just `.env` skipped by name.**

Most "repo to prompt" tools skip `.env` and call it safe. But secrets also hide in `mcp.json`, `docker-compose.yml`, config files, logs and source code — exactly the files you paste into an AI chat while debugging. AI Context Guard scans the content, masks what it recognises, and tells you what it found (counts only, never the values).

Runs 100% locally. Zero dependencies. Nothing is uploaded anywhere.

## Quick start

```bash
python context_guard.py ./my-project -o context.md
# paste context.md into ChatGPT, Claude, Gemini, or your coding agent
```

Scan only (CI / pre-commit friendly — exits `2` if anything is found):

```bash
python context_guard.py ./my-project --check
```

Stay inside a context window:

```bash
python context_guard.py ./my-project --max-tokens 120000 --report report.json
```

## What it does

- Bundles source files into one Markdown file: file tree first, then each file under a `## File: path` heading so the model knows where code lives.
- Redacts secrets found inside files: OpenAI / Anthropic / GitHub / AWS / Stripe / Slack / Google keys, JWTs, bearer tokens, private-key blocks, passwords inside database URLs, and `api_key = "..."` style assignments (including MCP config tokens).
- Never bundles secret-bearing files (`.env*`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`) — it lists them as excluded instead.
- Skips noise: `.git`, `node_modules`, virtualenvs, lockfiles, binaries, oversized files, and anything in your `.gitignore`.
- Estimates token count (~4 chars/token) and warns when you exceed a budget.
- Optional JSON report with per-file finding types and counts — safe to share, contains no secret values.

## Honest limits

Redaction is best-effort pattern matching, not a guarantee. A secret with no recognisable format and no key-like context can be missed, and the remaining code can still reveal your architecture. Always skim the bundle before sharing, and rotate any key you have already pasted into a chat — deleting the chat does not revoke the key.

## Use as an AI skill

`SKILL.md` in this repo lets Claude Code / Codex / compatible agents run the guard before sharing project context. Point your agent at this folder or copy `SKILL.md` into your skills directory.

## Keywords

llm context, codebase to prompt, repo to markdown, secret scanner, api key redaction, mcp.json security, chatgpt code upload safety, claude code skill, ai coding security, prompt engineering tools, developer tools, python cli

## License

MIT — see `LICENSE`.
