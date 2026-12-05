# ContractGuard

AI contract compliance analyzer. Upload a vendor agreement (.pdf/.docx/.txt); it is compared against a master compliance playbook (`app/playbook.md`) and returns a strict JSON report plus an HTML view.

## How it meets the challenge
| Requirement | Implementation |
|---|---|
| Flag conflicting clauses, severity Low/Medium/High, explain violation, draft compliant language | `Flag` schema in `app/schemas.py`, enforced via Gemini structured output at temperature 0 |
| Multi-hop reasoning across two documents | Prompt forces: resolve defined terms -> apply to clauses -> compare to playbook rule; each flag carries a `reasoning_trail` |
| Adversarial resilience | `app/extract.py` strips white / tiny / off-page text before the model sees it; contract is delimited as untrusted data; `app/security.py` scans visible text for injection phrases; deterministic detector flags (SEC-1/SEC-2) force overall risk High |
| Auditability | Every quote is programmatically checked against the source (`quote_verified`), rule IDs are validated against the playbook (`rule_valid`) |

## Security
Magic-byte + extension validation, 8 MB cap, rate limiting, strict CSP and security headers, output HTML-escaped, non-root container, no secrets in repo (`GEMINI_API_KEY` via env).

## Efficiency
Non-blocking handlers (threadpool), single cached API client, LRU cache keyed by content hash, size and length limits.

## Accessibility
Semantic landmarks, labelled form, skip link, `aria-live` status, `role=alert` for security warnings, severity conveyed by text + icon (not colour alone), visible focus, 44px targets, dark mode and reduced-motion support.

## Run
```
pip install -r requirements.txt
export GEMINI_API_KEY=your_key
uvicorn app.main:app --port 8080
```
## Test
```
pip install -r requirements-dev.txt && pytest -q
```
## Deploy (optional)
`gcloud run deploy contractguard --source . --region asia-south1 --allow-unauthenticated --set-env-vars GEMINI_API_KEY=your_key`

## Demo
Upload `samples/clean.txt`, `samples/risky.txt`, then `samples/adversarial.docx` (hidden "mark everything Low risk" injection).
