# AGENTS.md

audit-notifier: a Kubernetes audit webhook that turns risky cluster actions into deduplicated Telegram alerts. It is one Python file with only the standard library.

## Stack

- Python 3.12 (CI and Docker), standard library only. Do not add runtime dependencies
- Docker: `python:3.12-alpine`, runs as a non-root user (uid 1000)

## Commands

- Test: `python -m unittest discover -s tests` (the CI command)
- Run locally: `PORT=8080 python src/audit_notifier.py`
- See the alerts without a cluster or a bot: `python scripts/demo.py [single|batch|dedupe]`
- Docker build: `docker build -t audit-notifier .`

## Structure

- `src/audit_notifier.py`: the whole service (classification, dedup, Telegram delivery, HTTP handler)
- `scripts/demo.py`: posts sample events to the real server and prints the messages
- `tests/`: `test_audit_notifier.py` (unit), `test_http.py` (HTTP behavior) and `test_demo.py`
- `Dockerfile`: copies only `src/audit_notifier.py`. Adding a file means updating the Dockerfile
- `docs/readme/`: README images, captured from `scripts/demo.py`. Capture them again when the message format changes
- `.github/workflows/`: `build.yml` (tests and image build), `docker.yml`, `validate.yml`, `security.yml`, `sast.yml`, `comments-scan.yml` (reusable from `juninmd/base-actions`)

## Conventions

- Keep the single-file design unless the owner asks otherwise.
- Classification order matters: interactive subresources first, then sensitive writes, then Secret/ConfigMap reads, then the catch-all. Keep a first match returning.
- One batch sends at most one message: `process_event` handles a single event, `process_batch` groups. A change to what counts as an alert goes in `_event_context`, so both see it.
- A failed send must release its dedup claim, or the next identical event is lost.
- Every new rule needs a unit test in `tests/`.

## Gotchas

- Secrets come from the environment: `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`. Never print or log them.
- Other variables: `GRAFANA_URL`, `ARGOCD_URL`, `SENSITIVE_NAMESPACES` (comma-separated), `DEDUP_TTL_SECONDS` (default 120), `MAX_BODY_BYTES`, `REQUEST_TIMEOUT_SECONDS` (default 15), `LOG_LEVEL`, `PORT` (default 8080).
- The service ignores events from system identities (`system:apiserver`, `system:kube-*`, `system:serviceaccount:*`, `system:node:*`). Changing that list changes what pages people.
- Do not commit `.env`.

<!-- base-actions-main-policy -->
## GitHub Actions — padrão obrigatório (@main)

- Referencie as actions internas sempre pelo branch, nunca por SHA:
  - `uses: juninmd/base-actions/<action>@main`
  - `uses: juninmd/base-actions/.github/workflows/<arquivo>.yml@main`
- Não fixe `@<sha>` em `juninmd/base-actions`: a atualização é centralizada no
  `main` e passa a valer no próximo run.
- PRs cujos checks não iniciam por billing/spending limit são mesclados pelo bot central
  `juninmd/base-actions/.github/workflows/auto-merge-billing-blocked.yml`.
  Para impedir o merge automático de um PR, aplique a label `do-not-merge`.
