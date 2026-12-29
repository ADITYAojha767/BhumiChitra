# Contributing to Bhumi Chitra

Thank you for helping improve **Bhumi Chitra**. Because this project models Zero Trust controls, ACID transactional outbox guarantees, and selective-disclosure boundaries, please follow the guidelines below for every contribution.

## 1. Branching & Pull Requests

1. Branch off `main` using a descriptive branch name:
   - `feat/<short-topic>` for new capabilities
   - `fix/<short-topic>` for bug fixes
   - `docs/<short-topic>` for documentation updates
2. Keep pull requests focused and include unit/integration tests covering both happy paths and failure/adversarial paths.
3. Do not introduce real PII, proprietary datasets, or hardcoded mock verifiers (`return true` stubs or fake timers).

## 2. Local Verification Gate

Run the full check suite locally before opening a PR:

```bash
npm install
npm run typecheck && npm test && npm run build
```

All TypeScript checks (`tsc --noEmit` and `tsc -p tsconfig.server.json --noEmit`), Vitest suites (`tests/`), and production builds (`dist/` and `dist-server/`) must pass with zero skipped assertions.

## 3. Conventional Commits

Format commit messages using Conventional Commits:

- `feat: ...` — user-facing feature or protocol capability
- `fix: ...` — bug fix (e.g., `fix: allow Vercel origins in CORS and disable stale API caching`)
- `docs: ...` — README, wiki, or policy updates
- `test: ...` — test coverage additions or stress benchmarks
- `chore: ...` — build, CI, or dependency maintenance

## 4. Secret & Data Hygiene

- Never commit `.env`, `.env.local`, `.data/`, `dist/`, `dist-server/`, `*.pem`, or `*.key` files.
- Keep `SEED_DEMO_DATA=false` by default in `.env.example` and production configurations; synthetic fixtures must never contain real government IDs, TINs, or personal records.
- Report security issues privately via `SECURITY.md` rather than opening a public issue.
