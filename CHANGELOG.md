# Changelog

Releases up to 0.23.0 are described on the [releases page](https://github.com/Ali7Zeynalli/depgate/releases).

## [Unreleased]

## [0.25.0] - 2026-12-31

### Added

- **Accept the risk of every finding**, one by one: until now only packages had the button, now Docker, web server (nginx / Caddy), Node.js and setup findings have it too, with a reason, a period and **Undo**.
  - An accepted finding leaves the counts, the AI prompt, the agent tasks, `get_fix_plan` and the news about your images. The UI lists it apart, `project_status` and `get_docker_issues` tell agents to leave it alone, and the history says *accepted*, not *fixed*.
  - It opens again when the period ends, or when what was accepted changes: the statement in the file (the image tag, for example, or any line of a `RUN`) and the blocks it is in, the severity, the Node.js version. A new vulnerability of the Node.js, nginx or Caddy version opens it too. The same problem in another file stays open.
  - `complete_task` lists accepted findings as **ACCEPTED, not fixed**, with who or which file accepted them: an agent that writes `depgate-accept.json` itself does not get its task verified.
  - A file shared by several projects of a repository is accepted for all of them at once.
  - `depgate-accept.json` and `depgate --ci` take these too. The downloaded file now always holds every accepted risk (with the Production / Dev switch on, it left out the hidden ones).
- The JSON report has new fields: `key` and `accepted` in `docker[]`, `server[]`, `node` and `hygiene[]`. Reports saved by an older version have no keys; the buttons appear after the next scan (it starts by itself unless automatic scans are off).
- `depgate-accept.json` can list the accepted vulnerabilities of a package (`vulns`), and the JSON report says when an advisory came out (`advisories[].published`).

### Fixed

- **A new vulnerability of a package opens an accepted risk again.** It stayed hidden behind the old acceptance as long as the version was the same. DepGate now keeps the list of the vulnerabilities that were accepted.
  - Risks accepted with 0.24.0 or older, and file entries without `vulns`, have no such list: they end with a vulnerability published after the day they were accepted (`at`). **`depgate --ci` can turn red for that reason.** An entry with neither `vulns` nor `at` stays in force until its end date, as before.
  - A vulnerability that a scan in the background finds while the dialog is open is not accepted unseen: the page says so and asks to look again.

### Security

- Names and code from a project's files reach AI agents only as a usual name, marked as data («…») or as code that nothing in it can end. In a cloned project, a line break or a backtick in a compose service, an image tag, the name in `package.json`, a package of the lockfile, a file or a folder could add a heading or a sentence to what the agent reads. The UI's AI prompt follows the same rule.
- The commands suggested in the news quote such names, so a service called `db; …` runs nothing when the command is copied. There is no command, and no suggested image, when the name or the tag is not a valid one.

## [0.24.0] - 2026-12-31

### Fixed

- A data source that does not answer, or a lockfile that cannot be read, no longer looks like "nothing found":
  - `depgate --ci` exits with **2** when the packages could not be checked (it was 0). **This can turn a CI job red that was green before.**
  - `check_package` answers **UNKNOWN** (it was OK, "No known vulnerabilities or malware").
  - `complete_task` answers **NOT VERIFIED** and leaves the task open (it was "VERIFIED by a new scan").
  - The history keeps the earlier findings open (they were counted as fixed).
  - The UI shows **Not fully checked** with the area and the reason (it was "All good"); the other MCP tools say it too.
- The JSON report has a new field `projects[].unchecked` (`area`, `why`).
- Known vulnerabilities of nginx images are found again: nginx.org dropped the "Severity" lines from its advisory page, and DepGate then read no entry at all. The severity comes from the CVE record (cve.org, a new source) and the worst ones are listed first; a record without a score counts as **medium**.
- When npm gives no answer for a locked version, the packages count as not fully checked: a version npm took down could be missed (it was skipped without a word).
- A scan that could not check everything is tried again after 15 minutes, then after twice as long each time, instead of after the whole interval. A report made by another DepGate version is scanned again at once (new field `projects[].tool`).
- On a phone a long source error no longer makes the page wider than the screen.

### Security

- AI agents get every text a package author or an advisory writer chose marked as data («…»). These came unmarked: the npm deprecation message, `engines.node` in `check_package`, a changed repository link or npm account, and the advisory titles of nginx and Caddy images. A line break in the repository link could even add a heading to the agent's plan.
- The UI's AI prompt marks the advisory title, the package description, the release notes and the Node.js advisory title the same way, and a new rule 7 says what the marks mean. Before, a line break in them could add a heading or a task to the prompt.
- Built with Go 1.27 (was 1.24, which gets no more security fixes). `go install` needs Go 1.26 or newer.
