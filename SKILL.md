---
name: ai-context-guard
description: Pack a codebase into one LLM-ready Markdown bundle with secrets redacted inside files. Use before sharing project code, configs, logs or MCP settings with any AI tool, or when asked to scan a project for leaked API keys, tokens or passwords.
---

# AI Context Guard

## When to use
- The user wants to paste/share a whole project with ChatGPT, Claude, Gemini or another agent.
- The user asks whether a repo, config file or `mcp.json` contains leaked secrets.
- Before committing or publishing a project that was built with AI tools.

## Steps
1. Run the scan first and report findings by file and type (never print secret values):
   `python context_guard.py <project-folder> --check`
2. If the user wants a shareable bundle, generate it:
   `python context_guard.py <project-folder> -o context.md --report report.json`
3. Tell the user the estimated token count, which secret files were excluded, and how many secrets were redacted.
4. Remind them redaction is best-effort and to skim the bundle before sharing. If a real key was found in a file that may already have been shared or committed, advise rotating it at the provider.

## Rules
- Never echo a discovered secret value back to the user or into any file.
- Never bundle `.env*`, `*.pem`, `*.key` or credential files, even if asked to include everything — explain why and offer the redacted bundle instead.
