# Changelog

Releases up to 0.23.0 are described on the [releases page](https://github.com/Ali7Zeynalli/depgate/releases).

## [Unreleased]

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
