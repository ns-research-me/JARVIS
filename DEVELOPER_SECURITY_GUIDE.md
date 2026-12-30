# Developer Security Guide

This guide describes the secure patterns for extending JARVIS. The threat model
and audit evidence live in `SECURITY.md` and the repository's audit artefacts.
When in doubt: **validate at the boundary, treat all external content as
untrusted data, gate every side effect, redact secrets, log metadata only, and
fail closed.**

## 1. Adding a new tool / action

1. **Register the verb explicitly in `modules/safety_gate.py`** in exactly one
   of `HIGH_RISK_VERBS`, `MEDIUM_RISK_VERBS`, or `LOW_RISK_VERBS`. Unknown verbs
   classify as **high** risk and require approval. Never rely on the fallback for
   a new tool.
2. **Declare all argument aliases** accepted by the executor in
   `classify_action`'s target-candidate list (`path`, `file`, `filename`, `dest`,
   `destination`, `dest_path`, or add the new alias there and in `_merged_step_fields`).
   The gate must inspect every alias the executor might prefer; a benign key must
   not shadow a hostile one.
3. **Validate arguments in the executor** regardless of gate classification:
   - paths: canonicalize (`expandvars`/`expanduser`/`resolve`), check sandbox
     roots (`_file_op_path_allowed`), reject NUL/control chars; mutating file ops
     must stay inside the file-op sandbox unless the operator explicitly opts out;
   - URLs: `http(s)` only, public DNS/IP validation + pinned resolution for
     server-side fetches, redirect revalidation, body/timeout/size caps;
   - commands: never build a shell string from untrusted values. Use argv lists,
     `_system_exe()` for Windows built-ins, `_ps_quote()` for PowerShell literals,
     `_batch_cmdline_args()` for `.bat`/`.cmd`, or stdin delivery;
   - numbers: clamp with `_coerce_int`/min/max; reject NaN/inf/absurd values;
     cap reads, sleeps, wait loops, downloads, archive members and plan steps;
   - archives: validate member names (no absolute/drive/`..`), reject links,
     cap member count and uncompressed bytes; never call `extractall` without
     `filter="data"` and member checks.
4. **Add a timeout and cancellation checks** (`_should_stop()`,
   `_wait_if_paused()`) around long operations and loops.
5. **Return a sanitized dict** (`success`, bounded `message`/`output`, safe
   `error`). Never return raw exception text with secrets or internal paths to
   the UI/LLM. `_execute_action_safely` sanitizes, but do not rely on it alone.
6. **Audit**: `_execute_action` records metadata-only attempts/results. Do not
   put free text, arguments, or secrets in audit records or log lines.
7. **Tests**: add a regression test that fails without your validation and a
   harder variant (encoded/alternate alias/approval path). Add the verb to the
   gate tests and `SECURITY.md` defaults if it changes risk posture.

## 2. Adding or changing an input channel (chat, phone, OCR, file attachment, webhook, new integration)

1. **Bound and normalize at entry**: type-check, truncate/limit size, strip
   control characters (C0/DEL), bidi override controls, and Unicode `Cf` format
   characters where rendering or XML/HTML is involved.
2. **Never promote external text to trusted history.** Phone caller speech,
   support transcripts, OCR/screen text, web content, file content and tool
   results are untrusted **data**. Pass them through `_prompt_untrusted()` and
   wrap in `<untrusted_*>` tags with a SECURITY instruction; keep them out of
   `_recent_chat_history` (`track_history=False` for phone/support).
3. **Webhooks**: validate provider signatures by default (fail closed if the
   token is missing), maintain an explicit caller allowlist, cap fields, rate
   limit after authentication, and replay-protect signed deliveries. Escape
   XML/TwiML with `_twiml_text()` (strips bidi/C0/Cf and escapes markup).
4. **Rendering**: Tk `Text` is literal, but still strip bidi/C0 and redact
   secrets via `sanitize_display_text()`. Never introduce an HTML/JS renderer
   without an allowlist sanitizer.
5. **New prompt sites**: prepend the central security system policy through
   `_chat_completion()`; never call the provider HTTP endpoint directly without
   equivalent SECURITY instructions, TLS/HTTPS base URL checks, and bounded
   responses. Mark every untrusted field with `_prompt_untrusted()`.

## 3. Adding a memory store / persistence sink

1. **Parameterized SQL only** — never interpolate values; fixed fragment lists
   only, placeholders `?` for every value.
2. **Cap writes** (fact/text length, row counts, JSON depth/size) and validate
   imported JSON shapes/types; malformed imports must not crash or poison the DB.
3. **Secrets**: store values only through `_store_secret()` (DPAPI-encrypted);
   never in plaintext columns, logs, audit, prompts or exports. Use
   `_redact_secret_values()`/`_redact_conversation_text()` for persisted
   artefacts. Redaction must fail closed to `[REDACTED]`.
4. **File/database paths** stay beside `config.json` or an explicit sandbox
   root; reject `..`, absolute/drive paths and `~`; open audit/state files as
   regular files with `O_NOFOLLOW` where available and private permissions.
5. **Corruption/failure paths**: never delete data before a verified quarantine
   copy; close SQLite connections in `finally`; surface errors without internals.
6. **Concurrency**: use the existing locks (`_cache_lock`, `_settings_lock`,
   `_PHONEBOT_RATE_LOCK`, DB transactions) and test interleaved calls.

## 4. Prompt-injection-resistant design checklist

- The model is **untrusted**; its plans are untrusted until the deterministic
  safety gate validates them and approvals are satisfied.
- High/medium actions always cross `gate_plan_for_execution`; recovery, repair,
  task-runner stages and live-UI steps are re-gated.
- Keep `require_approval=true` (default) and `file_op_sandbox=true`; document any
  operator opt-out in `SECURITY.md`.
- Data cannot close tags: escape `&`, `<`, `>` and strip bidi/C0/Cf before
  wrapping in `<untrusted_*>`.
- Keep secrets out of prompts; redact memory and tool outputs before they enter
  a prompt.
- Add **defense in depth** for every fix: validation + escaping/tagging + gate +
  approval + audit + rate limit, as applicable.

## 5. Review and CI expectations

- Every security fix needs a regression test that fails on pre-fix code and a
  re-test with a harder variant.
- `tests/run_all_tests.py` must stay green. The `Security` GitHub Actions
  workflow runs the suite plus Bandit (HIGH), Semgrep (`p/python`,
  `p/security-audit`), pip-audit (with the documented Pillow advisory), and
  Gitleaks (history + tree).
- CI actions are pinned to full commit SHAs; runtime dependencies are pinned
  with SHA-256 hashes in `requirements.txt` (`--require-hashes --no-deps`).
  Keep `permissions: contents: read` unless a job genuinely needs more.
- Never commit real credentials; use env vars/DPAPI. Gitleaks history scan must
  stay clean.
- For any dismissal of a SAST hit, add a narrow inline suppression with a
  written justification (e.g. `# nosemgrep` on the exact expression) and record
  the reason in the audit reconciliation.

## 6. Release / build changes

- Keep `jarvis.spec` windowed (`console=False`), UPX off unless verified.
- Keep `windows_release.py` package output deterministic (sorted members, fixed
  ZIP epoch, fixed permissions); `test_windows_package_is_reproducible` guards it.
- `windows_release.py --smoke-only` requires a valid Authenticode signature
  unless the caller explicitly passes `--allow-unsigned` for its own freshly
  built artifact; preserve member allowlist checks and isolated smoke env.
- Optional Authenticode signing: `python windows_release.py --sign-cert <.pfx>`
  with `JARVIS_SIGN_PASSWORD` set; never commit certificates or passwords.
- Build workflow targets **SLSA Build Level 2**: GitHub-hosted build + pinned
  `actions/attest-build-provenance` attestation for the reproducible archive.
- Do not add workflow expressions that interpolate untrusted PR/issue text into
  `run:` blocks; pass values through `env:` and quote them.
- Security tools live in the hash-locked `requirements-security.txt`; update it
  with `pip-compile --generate-hashes` and re-run `pip-audit`/reconciliation when
  bumping Bandit/Semgrep/pip-audit.
