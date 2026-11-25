# What we found scanning 2,550 Home Assistant integrations and HACS cards

This is the research behind `hacs-audit`: a real scan of the HACS default store with this exact
engine. As with [mcp-audit](https://github.com/eltociear/mcp-audit/blob/main/FINDINGS.md) and the
rest of this family, it is calibrated so that "clean" means clean before any number is reported.

## Method

1. Took HACS' default store lists (`hacs/default`: `integration` and `plugin`) on 2026-11-26:
   **5,712 integrations and 1,260 frontend plugins** (6,972 repositories; 1 no longer exists).
2. Ranked each category by GitHub stars.
   - **Calibration set (1,700):** the top 1,200 integrations (24+ stars) and the top 500 plugins
     (13+ stars). The rules were tuned on these.
   - **Held-out set (850):** a random 600 integrations and 250 plugins from the rest (fixed seed
     `20261126`), scanned **once**, after the rule set was frozen and committed (`a582c96`).
3. For every repository: the default-branch tarball (text sources only), plus the latest
   release's assets that HACS actually installs: the card's `.js` asset, or the `zip_release`
   archive of an integration. 702 calibration and 286 held-out repositories shipped such an
   asset. 2,550 of 2,550 fetched; 577 MB of compressed text.
4. Each repository was scanned in its own process with a hard time limit. None timed out.
   Nothing was imported, installed or executed.
5. 6 calibration cards had **nothing scannable**: TypeScript sources only and no JavaScript
   release asset. They are excluded from the counts below (the tool now reports such targets as
   `INCOMPLETE` instead of `SAFE`).

## Headline

| Set | Scanned | CRITICAL | HIGH | MEDIUM | Context-blind HIGH+ |
| --- | --- | --- | --- | --- | --- |
| Calibration (top 1,700) | 1,694 | 0 | 0 | 4 | 48 (2.8%) |
| Held-out (random 850, blind) | 850 | 1 | 0 | 0 | 14 (1.6%) |

"Context-blind" runs the same final signatures at their raw severity over every source file in
the repository (tests, demos, dev scripts, bundled libraries), with no scope rules, no
combinations and no demotion. Because the signatures themselves are already the tightened ones,
this understates how noisy a naive scanner would be; the drivers were `curl … | sh` install
hints (19), `secrets.yaml` / `.storage` mentions (16), SSH-key paths (7), `rm -rf` in dev scripts
and docs (5) and cron / systemd strings (5).

**No malicious integrations or cards were found in either set.** No collector endpoints, no
secret or token exfiltration, no download-and-execute, no reverse shells, no miners, no
persistence, no shadow wheels or typosquats.

- The **held-out CRITICAL** is an accurate pattern match with benign intent: an integration
  builds a `python3 -c "import base64;exec(base64.b64decode(...))"` one-liner *as a string* and
  runs it **over SSH on the host it manages**, to install a restricted, metrics-only
  `authorized_keys` entry there. Encoded exec is exactly what the rule is for; here it is a
  remote enrolment step, documented in the code. It was not tuned away after the fact, so the
  blind held-out number is 1 / 850 (0.12%), and 0 after human review.
- The **4 calibration MEDIUMs** are capabilities, reported for review and never scored as
  attacks: two integrations read `secrets.yaml` (to resolve `!secret` values / offer them in a
  config flow) with no collector in the file, and two reference SSH private keys to log in to a
  device they manage.

## The noise: what looks dangerous in Home Assistant but isn't

The first draft of the rules, on the first 988 calibration repositories, flagged 2 at HIGH+ and
several at MEDIUM. Every one was a false positive:

| Signal | What it really was | Fix |
| --- | --- | --- |
| `self._js.eval(base64.b64decode(...))` | a map renderer evaluating bundled JavaScript in an embedded JS engine | `exec`/`eval` only count as the builtin, never as a method |
| `systemctl enable` | a command sent over SSH to a NAS the integration manages | persistence needs a **local** shell sink |
| a class method named `setup()` | not Home Assistant's `async_setup*` entry point | only module-level setup functions count as load-time |
| `"secrets.yaml"` in a YAML `!secret` loader | a filename comparison, not a read | secret access needs an open / path-building call |
| `.storage/onboarding` in `e2e/`, `import('http://…')` in `demo/` | test and demo tooling Home Assistant never runs | `e2e/`, `demo/`, `fixtures/`, … are out of scope below the domain |
| `"Login Data"`, `"Cookies"` in a card | UI strings; browser JavaScript cannot open browser profile files | credential-path rule does not apply to front-end code |
| `scapy`, `Authlib` | real packages one edit away from `scipy` / `oauthlib` | added to the popular-package list |

Two more classes never reached the score at all, by design:

| Capability | Integrations | Plugins | Why it's not an attack |
| --- | --- | --- | --- |
| Direct network calls in the integration's own code | 67.7% | 18.4% | talking to the device or its cloud is the job |
| TLS verification disabled for a request (`verify_ssl=False`) | 8.6% | — | self-signed certificates on LAN devices |
| Front-end reads `localStorage` / cookies | 8.6% (bundled panels) | 25.5% | remembering a collapsed panel or a theme |
| Uses the `hass.auth` token in front-end code | 1.9% (bundled panels) | 1.1% | calling Home Assistant's own API from the browser |
| Spawns processes | 3.9% | 1.2% | `ffmpeg`, `ping`, `arp-scan` |
| Enumerates every config entry on the instance | 2.1% | — | dashboards and diagnostics listing devices |
| Mints users / refresh / access tokens | 0.8% | — | integrations that create a service user for an add-on or a remote bridge |

None of the token-minting integrations, and none of the `secrets.yaml` readers, had a collector
endpoint in the same file. That combination is what `hacs-audit` scores as CRITICAL.

## Requirements

- 925 of 1,800 integrations (51%) declare `manifest.json` `requirements`: 1,461 lines in total.
- Only **35.2%** pin an exact version with `==`. The rest install whatever is newest when the
  user installs or upgrades: a standing instruction to trust the next release of every dependency.
- 5 lines install from a git URL (forks of device libraries). 0 shadow wheels of pure-Python
  packages, 0 custom package indexes, 0 typosquats, 0 known-bad pins.

## What HACS actually installs

- **61%** of sampled plugins, and **30%** of integrations (`zip_release`), are installed from a
  **release asset**, not from the repository source. A review of the repository is not a review
  of what lands in `www/community/` or `custom_components/`. `hacs-audit --github` scans both.
- Being listed is a one-time event; every later release is new code. Re-scan on update.

## Takeaways

1. **Treat a custom integration as code running inside Home Assistant**, next to every other
   integration's credentials, not as a plugin in a sandbox. There is no sandbox.
2. **Score combinations, not capabilities.** Network, `verify_ssl=False`, subprocesses and even
   `secrets.yaml` reads are everyday integration behaviour. A secret store read *plus* a
   hard-coded collector is not.
3. **Scan the release asset**, because that is what HACS installs.
4. **Pin requirements.** Two-thirds of declared dependencies float.

---

Run it yourself: `python hacs_audit.py --ha-config /config` or `python hacs_audit.py --github owner/repo`.

*Findings are pattern matches warranting human review, not verdicts. No integration or card in
the scanned corpus is accused of anything. A suspected malicious repository should be reported
to its maintainer and to the HACS team, not published as an unverified accusation.*
