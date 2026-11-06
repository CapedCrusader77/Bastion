# Evaluation: `dsh-superagent-prototype` — install result and recommendation

**Date:** 2026-11-05
**Requested by:** project owner ("install it and use it to upgrade our project")
**Verdict: NOT integrated. Installed and evaluated in isolation only, then removed.**

This document records exactly what was tried, what worked, what failed, and why the tool is
not part of this project.

---

## 1. What the repository actually is

Cloned `https://github.com/deepseek-ai/dsh-superagent-prototype.git` (commit
`8c32a9d`, 2026-10-31, MIT, DeepSeek Harness Team). Verified against the GitHub API
before touching it.

It is **not** a code-review, linting or security tool. It is a *proactive coding agent for one
GitHub repository*, packaged as a plugin bundle for a host platform called **DeepSeek Harness
(DSH)**. Its own README says:

> "Research prototype for reference only, not an official DeepSeek product… Treat it as
> research code, not production-ready software."

Its function: watch GitHub (and optionally Feishu) for `@agent` mentions from an allow-list of
people, open "Tickets", and run a coding agent in its own session/directory per Ticket, then
answer with a pull request.

There is therefore **no "upgrade our project" capability in it**. It does not read a Python/React
codebase and improve it. Applying it to our project would mean giving a research-grade agent
write access to the repo — not upgrading anything.

## 2. Install attempt (what actually happened)

All work was done in `/tmp` and `~/.local`, never inside `Code security reviewer/`.

| Step | Result |
|---|---|
| `git clone` | OK (216 files, 3 MB) |
| Node 22+/24 required (sandbox had 20) | Installed Node 24.9.0 locally ✔ |
| `npm i -g @deepseek-ai/dsh@0.2.1-rc.3` (the version pinned in its docs) | ✔ after 3 failures — 686 packages, **820 MB**, valid only with `--ignore-scripts` |
| Same install at `0.2.2-rc.1`, scripts enabled | ✘ **OOM-killed twice** (exit 137) in this 2 GB sandbox |
| `dsh --version` | ✔ `0.2.1-rc.3` |
| `dsh superagent --from-default-profile web` (create profile) | ✔ |
| `dsh plugin --profile superagent add link:…` | ✘ needs `pnpm` |
| `pnpm@11.7.0` + `pnpm install` of the bundle | ✔ |
| `pnpm typecheck` (`tsc --noEmit`) | ✘ **killed — OOM** in this environment |
| `pnpm test` (1197 specs) | 1196 ✅ / 1 ✘ (Feishu health detail, environment-dependent; passes in isolation) |
| Actual agent operation | **Never reached.** Needs a DSH profile running with a model API key, a GitHub *agent* account with repo write access + a GitHub CLI login for it, `tmux`, and settings saved through a management API. |

Bottom line: the tool is installable in principle, but this environment cannot run it
(OOM on the heavier steps), and even a full install would not "upgrade" our codebase.

## 3. Security findings — why I will not put it near this project

These come from the repository's own documentation, not from speculation:

1. **Unsupervised shell execution as the OS user.** `docs/003-execution.md`:
   > "Executor Sessions run commands without approval as the operator's OS user."
2. **Arbitrary repository write + PR creation.** By design the agent clones the repo, edits it,
   commits and opens pull requests, and can be configured to auto-merge.
3. **Two more credentials to own.** It requires a dedicated GitHub agent account with write
   access and a signed-in GitHub CLI, plus optionally a Feishu bot secret. That is a standing
   write credential to our repository held by research software.
4. **It patches its host runtime.** It ships `cordis.patch.yml` which injects plugins and agent
   presets into DSH — including shell plugins — i.e. it changes the permissions model of the
   process it runs under.
5. **Supply-chain weight.** 686 transitive packages including a full AWS SDK, OpenAI and
   Anthropic SDKs, `node-pty` (native build), and a LibreOffice WASM bundle (~820 MB). None of
   that is needed to review Terraform/YAML.
6. **Unmaintained alpha surface.** Everything is pinned to `0.2.1-alpha.2` / `rc` versions of a
   brand-new platform whose npm namespace is easy to confuse (note: the plain npm package
   `dsh` is an unrelated "shell written in JavaScript").

## 4. Decision

**Not installed into the project, not added to any dependency file, not wired into CI.**

Rationale: it does not do what the request assumed (it is a repo-automation agent, not an
upgrader or security scanner); our environment cannot run it reliably; and adopting it would
mean handing an alpha-stage research agent unsupervised shell access, repository write access
and a new set of long-lived credentials — directly against the security posture this project is
built to demonstrate.

If you still want it, the safe path is a **separate, disposable machine or container** with a
throwaway GitHub account, its own repo fork, no production secrets, and a human reviewing every
PR it opens. It should never run inside the workspace that holds the reviewer's own `.env`.

## 5. What was done instead

The request also said: *"make sure there are no security flaws too."* That part was actioned
directly on our own code, with tests:

* dependency audits — `pip-audit` and `npm audit`: 0 known vulnerabilities;
* added a sliding-window **rate limit** on `POST /api/scans` (429 + `Retry-After`);
* added a **cumulative request-size cap** enforced while reading (memory-exhaustion guard);
* **database-outage handling** — SQLAlchemy connection errors now return a clean
  `503 DATABASE_UNAVAILABLE` envelope instead of a 500, with no driver detail leaked;
* **`/docs` disabled in production** (`ENVIRONMENT=production`);
* fixed an **environment-dependent bug** in `HttpScanner` where an explicitly empty URL silently
  fell back to the configured endpoint;
* added `PyYAML` to `requirements.txt` (it was used but unpinned) and verified a clean
  `pip install -r requirements.txt` in a fresh venv passes the whole suite;
* new regression tests: `tests/test_security.py` and `tests/test_resilience.py`
  (upload sanitisation, CORS, headers, rate limiting, prompt-injection guard, no
  `dangerouslySetInnerHTML`, ANSI stripping, DB outage, scanner contract abuse).

Test count is now **108 backend tests, all passing**.
