# Secret Sweeper

**Most secret scanners stop at "found a key." Secret Sweeper finishes the job.**

You find a leaked API key in a config you are about to share. Now what? Which key do you rotate first, where, how do you clean the file, and how do you stop it happening again? Secret Sweeper answers all four, 100% locally:

1. **Rotate-first list** — every finding ranked (live production keys first, test keys last), with a direct provider console link and the exact rotation step.
2. **Cleaned copy** — a downloadable redacted version of each affected file, secrets replaced by environment placeholders (`process.env.X`, `${X}`, emptied `.env` values), ready to commit or share immediately.
3. **Prevention pack** — generated, ready to commit: `.gitignore` additions for the exact files that leaked, a `.env.example` built from the found key names, a pre-commit hook config, and a GitHub Actions workflow that runs gitleaks on every push.
4. **Ignored, with reasons** — placeholders, UUIDs, SHA hashes, lockfile integrity hashes and test fixtures are listed as checked-and-deliberately-not-flagged, so you can trust the silence.

**Live demo:** https://noctsaku.github.io/secret-sweeper/ — paste a file, pick files, or drop a ZIP. Everything runs in your browser tab.

## Why not just use a normal scanner?

Normal scanners are great at detection. Secret Sweeper is built for the gap after detection, aimed at solo developers and AI-built apps at the pre-share / pre-publish moment (a ZIP about to be sent, a repo about to go public, a config about to be pasted into a chat):

- **AI-built-app context rules.** A Firebase web `apiKey` is public by design → reported as *info* with the reason, not a false alarm. A Supabase `anon` key vs `service_role` key → different severities (service_role = critical, anon = info with a Row Level Security note). A secret sitting in `wrangler.toml` `[vars]` → flagged with the exact fix: `wrangler secret put`. Stripe `sk_live_` vs `sk_test_`, GitHub classic vs fine-grained tokens → severity splits.
- **Entropy alone never fires.** Detection is provider signatures + contextual assignment rules + entropy gated by context. A finding that cannot be classified is reported as *review*, not *critical*.
- **No live key verification, ever.** Sending a found key to its provider to test it is itself a leak. Secret Sweeper makes zero network calls with your content.

## Use it

### Browser (no install)

Open the [live demo](https://noctsaku.github.io/secret-sweeper/), paste a file or pick files/ZIP, hit **Sweep**. Download cleaned copies, the prevention pack, and a masked JSON report. Works offline once loaded — the whole scanner is one self-contained HTML file.

### CLI (Node ≥ 18, zero dependencies)

```bash
node secret-sweeper.mjs <file-or-dir...> [--json] [--clean <dir>] [--pack <dir>]
```

```bash
node secret-sweeper.mjs .                      # sweep the current project
node secret-sweeper.mjs src .env wrangler.toml # specific files
node secret-sweeper.mjs . --clean cleaned/     # also write cleaned copies
node secret-sweeper.mjs . --pack .             # also write the prevention pack
node secret-sweeper.mjs . --json               # machine-readable report (masked values only)
```

Exit code is `1` when a critical or high finding exists (CI-friendly), `0` otherwise, `2` on usage error. Directories are walked recursively; `node_modules`, `.git`, build output and binary files are skipped. Full secret values are never printed — previews show at most the first 4 and last 2 characters.

## What it detects

Provider signatures: GitHub classic + fine-grained tokens, AWS access keys (long-lived and temporary) and secret access keys, Stripe live/test/publishable keys, OpenAI and Anthropic keys, Google API keys (with Firebase context), Supabase JWTs classified by their `role` claim, Cloudflare API tokens (context-gated), Slack tokens/webhooks, Discord webhooks, private key blocks, and database connection strings with embedded passwords.

Context rules: hard-coded values in secret-named fields, secrets in `.env` files, secret-looking `wrangler.toml` `[vars]` entries, and split string concatenations that join into a known secret prefix (reported as *review*).

Deliberately not flagged (listed under "Ignored, with reasons"): placeholders (`your_api_key_here`, `changeme`, `xxxx`), UUIDs, hex hashes in hash/checksum fields, lockfile integrity hashes, plain URLs without credentials, environment-variable references, and anything under `test/`, `fixtures/` or `examples/` paths (assumed fake — verify).

## Honest limits

- Secret Sweeper scans the files you give it, **not git history**. For history and CI enforcement, use [gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog), or GitHub secret scanning — the prevention pack wires gitleaks into pre-commit and GitHub Actions for you.
- It cannot tell whether a key is still live (by design — see above). Treat every critical/high finding as live until you rotate it.
- Obfuscated secrets (base64 chunks, runtime assembly) can evade any pattern scanner. The split-concatenation rule catches the common shape; it is not a guarantee.
- Cleaning a file does not un-leak a value. Rotate first, then clean.

## Tests

```bash
node --test
```

The suite seeds realistic leaks (committed `.env`, `wrangler.toml` var, workflow-style config, split concatenation, Supabase `service_role` in client code, a Cloudflare token in a chat log) and a false-positive trap set (UUID, SHA-256, Firebase public apiKey, placeholders, lockfile hashes, test fixtures). Fake secrets are assembled at runtime so no valid-shaped credential ever sits in the repo. One test dogfoods the scanner on this repository itself. The browser demo embeds the exact same core as the CLI (`node scripts/build-demo.mjs` regenerates `index.html`), so both are covered by the same tests.

## Privacy

100% local: no network calls with file content, no storage, no telemetry, no key verification. In the browser, ZIPs are unpacked in-tab with file-count and size caps, and path traversal entries are refused.

## License

MIT — see [LICENSE](LICENSE).
