<p align="center">
  <img src="docs/social-preview.png" alt="DepGate — do I need to update, and will it break my code?" width="820">
</p>

<h1 align="center">DepGate</h1>

<p align="center">
  <b>Your npm dependencies in one screen: what to update now, whether it breaks your code — and exactly where.</b><br>
  Linux · macOS · Windows · Docker or a single binary · zero dependencies · English &amp; Azerbaijani
</p>

<p align="center">
  <a href="https://github.com/Ali7Zeynalli/depgate/actions/workflows/ci.yml"><img src="https://github.com/Ali7Zeynalli/depgate/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <a href="https://github.com/Ali7Zeynalli/depgate/releases"><img src="https://img.shields.io/github/v/release/Ali7Zeynalli/depgate?include_prereleases&amp;sort=semver" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT"></a>
  <img src="https://img.shields.io/badge/third--party%20deps-0-brightgreen" alt="zero dependencies">
  · <a href="README.az.md">Azərbaycan dilində</a>
</p>

---

`npm audit` tells you *something* is vulnerable. DepGate tells you **what to do** — for every package:

- ① **Do I need to update?** now · soon · plan · optional · not needed — malware and exploited CVEs first
- ② **Will it affect my code?** no · maybe · yes — and if yes, **every place to change** (`file:line`) plus the codemod
- 🎯 **To which version?** the *safest minimum*, not "latest"
- 🤖 **Can my AI agent do it?** a ready prompt, version rules and an MCP server — Claude Code, Cursor, VS Code, Windsurf, Codex, Gemini
- 📈 **What changed?** projects are rescanned on their own and every scan is compared with the one before

It also checks Dockerfiles, docker-compose, nginx, Caddy and your Node.js runtime. It runs on your computer and **never changes your files** — it only shows and suggests.

![DepGate](docs/screenshot.png)

## Install

**Docker** — Linux, macOS, Windows; nothing to configure:

```bash
git clone https://github.com/Ali7Zeynalli/depgate.git && cd depgate
docker compose up -d
```

**One line** (downloads the release for your system and checks its SHA-256):

```bash
curl -fsSL https://raw.githubusercontent.com/Ali7Zeynalli/depgate/main/install.sh | sh          # Linux, macOS
irm https://raw.githubusercontent.com/Ali7Zeynalli/depgate/main/install.ps1 | iex               # Windows PowerShell
```

**Single binary** — from [Releases](https://github.com/Ali7Zeynalli/depgate/releases), run `./depgate` (Windows: `depgate.exe`). **Go** — `go install github.com/Ali7Zeynalli/depgate@latest`.

Then open `http://127.0.0.1:7777`, choose a password and **+ Add project** (a project or a whole folder).

<details>
<summary>Docker on Windows, updates, binary notes</summary>

| Docker started from | DepGate sees |
|---|---|
| Linux / macOS terminal | your home at its real path |
| Windows PowerShell or cmd | `C:\Users\you` as `/host` |
| Windows Git Bash | `C:\Users\you` as `/c/Users/you` |
| Windows WSL | your WSL home — projects on the Windows side? start it from PowerShell |

- Your home is mounted read-only; the container runs as its owner and drops root. Data lives in the `depgate-data` volume.
- Update: `git pull && docker compose up -d` (it always fetches the newest image). DepGate shows a notice at the top when a new version is out, with the command (it checks at start and every hour; **⋯ → Check for updates** checks now and shows when it last asked, or why GitHub could not be reached). *Later* hides the notice for a day.
- Windows: double-click `depgate.exe` — no terminal stays open; DepGate runs in the background and opens in your browser (messages go to `depgate.log` in the data folder). Opening it again shows the running one. Stop it with **⋯ → Stop DepGate**. From cmd or PowerShell it runs in that terminal as before.
- macOS binary, first run: `xattr -d com.apple.quarantine ./depgate`. Windows SmartScreen: *More info → Run anyway*. If Microsoft Defender flags the unsigned exe (a `…!ml` detection is a guess, common for Go programs), check `checksums.txt` and allow it under *Windows Security → Protection history*.
- Verify downloads: `checksums.txt` and `gh attestation verify <file> -R Ali7Zeynalli/depgate`.
</details>

## What you get

| Section | What it shows |
|---|---|
| **Dashboard** | every project on one page — the start page once you have more than one: totals (malware, do now, code changes, Docker & server, Node.js), how each project is doing, **the 10 most important things to do** anywhere, **updates needed in several projects** with all their commands, indicators, weekly chart, AI work, and a sortable table of every project with its trend, oldest open finding and time to fix |
| **News** | security and tech news, refreshed every hour and after scans. **In your stack**: images that reached end of life, new patch releases, nginx/Caddy versions with known vulnerabilities, fresh advisories of the OS packages inside your images (Debian, Ubuntu, Alpine via OSV, plus what your Dockerfiles `apt-get install` / `apk add`; when the tag does not name the OS, as in `node:22`, its release is read from the image's config on Docker Hub, nothing is pulled), each with where it is, the fixed version and a suggested command; when the list is empty it says why. **General news** by topic: zero-days and exploited holes (CISA KEV, oss-security, ZDI, Project Zero, CISA advisories), security news sites (The Hacker News, BleepingComputer, SecurityWeek, The Record, Dark Reading, Krebs), critical CVEs (NVD, GitHub Advisory Database), Linux (Ubuntu USN, the Ubuntu CVE tracker for holes not fixed yet, Debian DSA, LWN, Phoronix), containers and Kubernetes (official K8s CVE feed, Kubernetes, Docker, CNCF blogs), DevOps (GitHub Changelog, HashiCorp, GitLab), programming (Go, Node.js, Python), AI (OpenAI, Google AI, DeepMind, Hugging Face, Simon Willison, TechCrunch, The Verge), cloud (AWS security bulletins) and trending (Hacker News 300+). The same story from several sources becomes one card with the other sources listed. Sort by importance (in your stack, exploited, zero-day, severity, how many sources tell it, age) or by date; filter by topic, severity, KEV, zero-day, source, unread; search. **Sources**: switch any source or topic off, add your own RSS/Atom feeds, and watch GitHub repositories of the tools you use for new releases. **Stack** shows what is watched. A red strip when something in your stack is exploited |
| **Overview** | the state at a glance (malware, do now, code changes, Docker & server, last change) and the first steps in order, with the command where there is one; indicators: time to fix, oldest open finding, this week |
| **Packages** | one row per package, risk first: what it is, what was found, the weakness in plain words (CWE), the safest version, **which version fixes what**, the command and numbered steps; filters for exploited (KEV), EPSS, no fix, direct / transitive; malware, removed versions, packages that must update together; **accept a risk** with a reason until a date (it comes back by itself); **Commands** gives every `package.json` / lockfile command of a project or folder as one script to review (malware first, then do now, overrides written with `npm pkg set`, plan and optional commented out) |
| **Code changes** | `file:line` places for Next.js, React, Express, NestJS, Prisma, Zod, Tailwind, ESLint, TanStack Query, React Router; codemods; breaking changes from release notes |
| **Docker** | Dockerfiles and compose files anywhere in the project or repository (`docker/`, `deploy/`, `infra/`…, and the files a compose file builds from or includes): 37 rules for security mistakes and Compose Specification errors, end-of-life and outdated images; **Kubernetes manifests and Helm `values.yaml`** too: their images get the same end-of-life, patch, nginx/Caddy and news checks, plus pod security rules (privileged, host network/PID/IPC, root user, privilege escalation, sensitive hostPath, unpinned images); no cluster is contacted; grouped by folder; **dev or production** guessed from the file name, Dockerfile stage or compose profile — and you can mark a file yourself |
| **Web server** | nginx / Caddy: known vulnerabilities of your version, TLS, headers, path traversal, exposed admin API |
| **Node.js & setup** | runtime security releases and end of life; lockfile, install scripts, release cooldown, the same Node.js version everywhere |
| **AI & MCP** | a ready prompt, `AGENTS.md` version rules, the setup for your agent, which agents are connected, and **AI work**: the tasks an agent took on and what DepGate verified |
| **History** | while DepGate runs, projects are scanned again automatically (every 12 h by default, changeable in the ⋯ menu); indicators (open important findings, mean time to fix, oldest open finding, new and fixed per week); every scan compared with the one before: what is new, what is gone, whether the lockfile changed or a new advisory appeared, and **which package versions changed** (updated, back to an older version, added, removed — direct ones first); **git commits** that changed `package.json` or the lockfile in the last 90 days on the same timeline, with what each one changed, plus lockfile changes not committed yet (read straight from `.git`, git itself is not needed); who ran it (UI, command line, automatic scan or an AI agent) and what each agent checked over MCP |

**Accept a risk** on any finding, one by one: packages, Docker, web server, Node.js and setup. It asks for a reason and a period (30–365 days). The finding leaves the counts, the AI prompt and the agent tasks, stays in a list of its own with **Undo**, and opens again by itself when the period ends or when it changes: another package or Node.js version, another statement in the file (the image tag, for example, or any line of a `RUN`), another severity, or a new vulnerability of the package or of the Node.js, nginx or Caddy version. The same problem in another file stays open; a file shared by several projects of a repository is accepted for all of them. The history and `complete_task` say *accepted*, never *fixed*. Malware can never be accepted.

**Production / Dev** at the top of every page: see only what reaches production (dependencies, Docker and server files that are not dev) or only development (devDependencies, dev Dockerfiles, compose files and stages); "All" shows how many of each are dev. Malware stays in every view — in devDependencies it runs on your machine and in CI.

Folders and monorepos get one merged page with a table of their projects (trend, oldest open finding, time to fix); a finding in several projects is shown once. The page updates by itself (every 20 s and when you come back to it; ⟳ refreshes at once). On a phone it stacks into one column.

| Packages | Code changes |
|---|---|
| <img src="docs/packages.png" alt="A package row opened: what was found and what to do" width="420"> | <img src="docs/code-changes.png" alt="Places in the code to change for an upgrade" width="420"> |
| **History** | **AI & MCP** |
| <img src="docs/history.png" alt="Scans and git commits on one timeline, AI work and indicators" width="420"> | <img src="docs/mcp.png" alt="AI work: the tasks an agent took on and what DepGate verified" width="420"> |

<p align="center"><img src="docs/dashboard.png" alt="Dashboard: every project on one page" width="860"></p>
<p align="center"><img src="docs/news.png" alt="News: what changed for the systems in your Docker files" width="860"></p>

## AI agents (MCP)

The agent asks DepGate itself — and checks every package **before** it installs it (`check_package`). The **AI & MCP → Connection command** button shows the setup for your agent — Claude Code, Cursor, VS Code, Windsurf, Codex CLI, Gemini CLI or any stdio client — with path and token filled in:

```bash
# once, for every project (Claude Code tells DepGate which folder it is in)
claude mcp add --transport http depgate -s user http://127.0.0.1:7777/mcp \
  --header "Authorization: Bearer $(depgate --print-token)"
```

To let agents only read (no scans, no task changes), start DepGate with `--mcp-read-only` (or `DEPGATE_MCP_READ_ONLY=1`; for stdio: `depgate mcp --read-only`).

Then ask it, or use the ready commands: `/mcp__depgate__fix` (fix the dependencies), `/mcp__depgate__status`, `/mcp__depgate__check` (a package before installing), `/mcp__depgate__docker`, `/mcp__depgate__changes`.

**Step by step, not everything at once.** To fix dependencies the agent first shows you a checklist by category — malware, npm without code change, Node.js, npm with code change, Docker, web server, setup, plan — and asks which to do. Then it does the chosen tasks one at a time. After each task DepGate scans again and says itself whether it is *verified*, *partly done* or *not done*; the agent can't just claim it. You follow it live under **AI & MCP → AI work** and in **History**.

<details>
<summary>Tools, Windows, stdio</summary>

| Tool | What the agent gets |
|---|---|
| `get_overview` → `start_tasks` → `get_task` → `complete_task` | the checklist to show you · the tasks you chose · the steps of one task · DepGate's own check after it |
| `check_package` | is `name@version` safe to install, and which version to use instead |
| `get_fix_plan` | everything at once, to read (also for every project of a monorepo) |
| `get_findings` · `get_code_changes` | findings with target and command · `file:line` places for one package |
| `get_docker_issues` | Docker, compose, image, nginx and Caddy findings |
| `get_ai_rules` · `project_status` · `scan_project` · `list_projects` | version rules · summary · rescan · all projects |
| `get_history` | what changed between recent scans — to confirm a fix worked |
| `get_news` | security news for the user's stack and general news by topic (zero-day, CVE, Linux, containers, DevOps, programming, AI, cloud), most important first |

- Windows PowerShell: `claude mcp add --transport http depgate -s user http://127.0.0.1:7777/mcp --header "Authorization: Bearer $(depgate --print-token)"` — Docker on Windows: Windows paths (`C:\Users\you\…`) are understood.
- Only this project: add `?project=<its path>` to the URL and use `-s local` in the project folder.
- Token in Docker: `docker exec depgate depgate --print-token`.
- Without a running server (stdio), also once for every project: `claude mcp add depgate -s user -- depgate mcp` (it uses the folder Claude Code runs in).
- `/mcp` needs the token, rejects foreign origins and reads only allowed folders; advisory text is passed as data, not instructions.
</details>

## Data sources

Public and free: [OSV.dev](https://osv.dev), [npm advisories](https://docs.npmjs.com/cli/commands/npm-audit), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/), [deps.dev](https://deps.dev), [npm registry](https://www.npmjs.com), [GitHub releases](https://docs.github.com/en/rest/releases/releases), [nginx advisories](https://nginx.org/en/security_advisories.html), [CVE records](https://www.cve.org), [endoflife.date](https://endoflife.date), [Node.js releases](https://nodejs.org/en/about/previous-releases), [Ubuntu Security Notices](https://ubuntu.com/security/notices), [Debian Security Advisories](https://www.debian.org/security/). **⋯ → Sources** (or the line at the bottom of a project page) shows how each one answered in the last scan.

A weekly test checks that every advisory `npm audit` reports is also in DepGate's report (71 of 71 at the time of writing).

## Command line

```bash
depgate ~/projects            # open the UI and add every project below ~/projects
depgate --ci --fail-on high   # exit 1 on malware, or a high/critical vulnerability in a production dependency
depgate --json > report.json  # scan once, print JSON
depgate --view report.json    # open a saved report
depgate --reset-password      # Docker: docker exec depgate depgate --reset-password
```

`--ci` exits with **0** when nothing fails, **1** when a finding does, and **2** when the packages could not be checked: OSV.dev or the npm advisories did not answer, or the lockfile could not be read. A scan that saw nothing is never reported as clean — the UI shows **Not fully checked**, the history keeps the earlier findings open, and AI agents are told which part was not checked.

Risks you accept in the UI also count for `--ci`. For CI on another machine, download `depgate-accept.json` (the button is under every list of accepted risks) and commit it to the repository root: the UI, `--ci` and your whole team then accept the same risks, each with its reason and end date. For a package, `vulns` lists the vulnerabilities you accepted; a new one opens the finding again. In an entry without `vulns`, one published after `at` does; without both, the entry stays in force until its end date. Malware can never be accepted.

<details>
<summary>Flags and environment variables</summary>

| Flag · env | What it does | Default |
|---|---|---|
| `--port` | UI port | 7777 |
| `--root` · `DEPGATE_ROOTS` | folders the UI may browse | your home |
| `--data` · `DEPGATE_DATA` | project list, reports, scan history, password hash | `~/.config/depgate` · macOS `~/Library/Application Support/depgate` · Windows `%AppData%\depgate` |
| `--offline` | no network, cache only | off |
| `--cooldown` | skip target versions younger than N days | 3 |
| `--depth` | how deep to look for projects below a folder | 6 |
| `--addr` · `DEPGATE_ADDR` | listen address | `127.0.0.1` (`0.0.0.0` in the container) |
| `--push URL` · `--token` / `DEPGATE_PUSH_TOKEN` | scan once and POST the JSON report to a URL | — |
| `--rescan` · `DEPGATE_RESCAN_HOURS` | scan projects again when the last scan is older than N hours (0 = off; also in the UI) | 12 |
| `DEPGATE_NO_UPDATE_CHECK=1` | don't check GitHub for a newer DepGate (at start and every hour) | — |
| `--print-token` · `DEPGATE_TOKEN` | API / MCP token | generated |
| `--mcp-read-only` · `DEPGATE_MCP_READ_ONLY=1` | AI agents get only the MCP tools that read | off |
| `DEPGATE_PASSWORD` | set the password up front | — |
| `DEPGATE_GITHUB_TOKEN` | more GitHub requests for release notes | — |
| `DEPGATE_LANG=az` | terminal messages in Azerbaijani | English |

More: `depgate --help`.
</details>

## Security and privacy

- Only package names, versions, CVE ids, image names and GitHub repository names (for release notes) leave your computer — never code, paths or `.env` files. Reports, history and accepted risks stay in the data folder. At start and every hour DepGate asks GitHub for the newest release number and shows a notice if there is one. For the news it reads the config of the Docker Hub images you use (to know their OS release), downloads the public feeds whole (straight from your machine, no server of ours in between) and asks OSV about the OS packages in your images by name; nothing else about your stack is sent.
- Git history is read from the project's `.git` folder on your computer (commit message, date and the lockfile at each commit); git is never run and nothing is sent.
- Read-only: nothing is written into your projects; in Docker your home is mounted read-only and DepGate runs without root.
- The UI listens on `127.0.0.1` (in Docker the port is published on `127.0.0.1` only) and is password-protected (PBKDF2-SHA256); API calls need a custom header, the `Host` header is checked, a strict CSP is sent.

**Limits:** npm only (npm, pnpm, yarn, bun) · code places are found by text patterns, so they are approximate — analyse your own code · no CVE scan inside container images (use Trivy) · it reads the folders of the computer it runs on.

## Development

`go test ./... && go vet ./...` — standard library only. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

**More from the author:** [DockGate](https://github.com/Ali7Zeynalli/dockgate) — a self-hosted Docker control panel for your local daemon and remote hosts over SSH · [NovusGate](https://github.com/Ali7Zeynalli/NovusGate) — your own private VPN network on WireGuard, managed from one dashboard.

If DepGate saves you a bad afternoon, a ⭐ helps others find it. — [MIT](LICENSE)
