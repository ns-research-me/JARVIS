# Security Policy

## Supported versions

Security fixes are maintained on the `main` branch. The audit baseline for this
policy is commit `81e945ca65146f9cad38aedc757844aa85b30904` plus the hardening
series delivered with this file.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through the repository's
**Security -> Report a vulnerability** (GitHub private security advisory) on
`ns-research-me/JARVIS`. Do not open a public issue with exploit details until
a fix or mitigation has been agreed. Include:

- affected commit/version and configuration flags,
- reproduction steps or a minimal proof of concept,
- impact and whether a real LLM endpoint, phone webhook, or local file access
  is required.

No live secrets, API keys, Twilio tokens, or personal data should be included in
reports.

## Security model and safe defaults

JARVIS is a local Windows desktop automation assistant that sends prompts to a
configured AI provider and can execute tools (files, shell, browsers, phone,
UI automation). The default configuration is fail-closed:

- **Approvals:** `autonomy.require_approval` defaults to `true`; medium- and
  high-risk actions (file writes/deletes, shell, installer, process control,
  keyboard/mouse synthesis, screen upload, URL opens, scheduling, calls
  requiring approval) are blocked pending explicit approval. Unknown action
  verbs classify as high risk.
- **Files:** `autonomy.file_op_sandbox` defaults to `true`; mutating `file_op`
  actions are confined to safe user folders, the config directory, and
  `autonomy.allowed_file_roots` (max 50 roots). Reads are capped (20k default,
  200k maximum). `config.json`, `.env`, key files, and `.ssh`-style paths are
  treated as sensitive.
- **Phone channel:** `telephony.validate_signatures` defaults to `true`; a
  missing Twilio auth token fails closed (403). `telephony.allowed_callers`
  must be a non-empty allowlist; empty/denied callers get 403. Webhook fields
  are truncated and rate-limited (30/minute, transactional across processes on
  the same DB). TwiML is XML-escaped and stripped of illegal controls.
- **Secrets:** stored with Windows DPAPI; secret values are redacted from
  prompts, UI, conversation storage, exports, job/recovery artefacts, and
  summaries. Redaction fails closed to `[REDACTED]`.
- **Web/research:** only `http(s)` URLs whose DNS answers are public are
  fetched; redirects are re-validated (max 6); bodies are capped (2 MB);
  fetched text is tagged as untrusted in prompts.
- **Prompt boundaries:** untrusted data (memory, web, phone/support
  transcripts, OCR/UI text, attachment/tool output) is stripped of bidi/C0/Cf
  controls, escaped, and wrapped in `<untrusted_*>` tags; a central SECURITY
  system policy is prepended to every chat completion. Phone/support turns are
  excluded from trusted chat history.
- **Audit / kill switch:** metadata-only audit log (atomic-locked, private
  permissions, symlink-safe), KILL/PAUSE files, and stop-on-cancel checks across
  execution paths. Startup fails closed if required gate/stop/audit controls
  are unavailable.
- **AI transport:** `ai_engine.base_url` must be `https://` with no embedded
  credentials, query, or fragment.
- **UI / TwiML:** Tk `Text` renders literally; bidi/C0 are stripped from every
  rendered message; TwiML escapes and strips XML-illegal controls.
- **Build / release:** GitHub Actions pinned to full commit SHAs; 39-package
  dependency closure pinned with 115 SHA-256 hashes (`--require-hashes`);
  `windows_release.py --smoke-only` requires a valid Authenticode signature
  unless `--allow-unsigned` is explicitly passed. Release archives are
  byte-reproducible (sorted fixed-epoch ZIP); maintainers can sign
  `dist/JARVIS.exe` before packaging with `--sign-cert <pfx>` (password via
  `JARVIS_SIGN_PASSWORD`, never committed); build workflow emits SLSA Build
  Level 2 provenance attestation via pinned `actions/attest-build-provenance`.
  Target level is **SLSA L2**; L3 hardening/builder isolation is future work.
- **Security tooling:** CI security tools are hash-locked in
  `requirements-security.txt` (87 transitive packages), installed with
  `--require-hashes --no-deps`; Semgrep's current pinned `mcp==1.29.0` and
  `wcmatch==8.5.2` advisories are accepted for the isolated read-only scanner
  because upstream pins those exact versions (see SAST reconciliation).

## Explicitly risky opt-outs

Changing any of these is an operator decision that widens trust:

- `autonomy.require_approval=false` — full autonomy: medium/high actions run
  without prompts (the deterministic gate still classifies and audits).
- `telephony.validate_signatures=false` — accepts unsigned webhooks.
- `telephony.allowed_callers` empty — denied by default; populate it.
- `autonomy.file_op_sandbox=false` or broad `allowed_file_roots` — allows writes
  outside safe directories.
- `--sign-cert`/`JARVIS_SIGN_PASSWORD` (optional release signing) uses a
  maintainer-supplied Authenticode certificate; no certificate is bundled.
- `ocr.use_cloud=true`, `execution.auto_elevate=true`,
  `live_navigation.enabled=true`, `telephony.enabled=true`,
  `phase4.autonomy.enabled=true` — opt-in to cloud upload, elevation, live UI,
  telephony, and autonomous recipes respectively.
- Running with a broad user account/Administrator token: JARVIS has no OS-level
  sandbox; use least privilege and keep approvals enabled.

## Known limitations (residual risk)

- **LLM prompt injection cannot be eliminated.** Untrusted data is delimited
  and escaped, but a sufficiently creative semantic injection may still steer
  model text/plans. Deterministic fail-closed gate + approval + audit are the
  compensating controls. Validate models with `audit/live_validation/` when a
  provider credential is available.
- **No OS filesystem sandbox.** File-op sandboxing and approval gates are
  application-level; full autonomy is an explicit trust boundary.
- **Local shared-folder / user-account trust.** Phase 5 mesh exchange folders
  and local temp files are within the local user/administrator trust boundary.
- **Pillow advisory CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9.** No fixed release at
  audit time; `modules/pillow_guard.py` wraps ImageMath entry points and JARVIS
  does not parse untrusted TIFFs. Monitor for an upstream fix.
- **Unicode confusables beyond bidi/C0/Cf** are not normalized in UI output.
- **Audit writes are best-effort mid-run** (startup still fails closed if
  required controls are unavailable).
- **Secrets redaction cache** is refreshed on local secret writes immediately
  and picks up other-process writes within 1 second; 1–3 character secrets are
  redacted only at token boundaries.

## Verification

Run the regression suite from the repository root:

```powershell
python tests\run_all_tests.py
```

The hardened audit tree also carries runnable PoCs, a seeded fuzzer, Hypothesis
property tests, persona and chaos harnesses, and SAST/dependency audit artefacts
under `audit/`.
