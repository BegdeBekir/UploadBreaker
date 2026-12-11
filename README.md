<div align="center">

# UploadExposure

**Audits what happens after a file is uploaded: where it is stored, who can fetch it, and how it is served.**

[![build](https://github.com/BegdeBekir/UploadExposure/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/UploadExposure/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/UploadExposure?label=release&color=orange)](https://github.com/BegdeBekir/UploadExposure/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

UploadExposure audits the part of file upload security that starts **after** the server has accepted the file.
From one multipart upload request it uploads a **harmless test file** as the owner, finds where the file is stored
and then checks who can fetch it, whether its location can be guessed, how it is served, whether image metadata
survives, and whether signed download URLs really enforce their signature and expiry. Every verdict is backed by the
owner's own fetch of the same file as the control, and by a unique content marker, so a login page or a soft 404
that answers 200 is never reported as access.

## Features

- **Locates the stored file** from the upload response (`Location`, URL-like JSON values including nested objects, links carrying the file name) or a user-supplied URL pattern with `{filename}`, `{stem}` and `{id}` placeholders. A candidate is accepted only when the owner's fetch actually serves the test file.
- **Access control**: fetches the file as each configured identity (header overrides, `[name]` blocks, regex rewrite rules — the same format as WriteProof) and with no credentials → **ACCESSIBLE** / **DENIED**, decided by the unique content marker.
- **Predictable location**: uploads a second file and compares the two locations → **SEQUENTIAL**, **FILENAME DERIVED**, **RANDOM**. For sequential ids it probes the neighbouring ids (±N) and reports only how many answered — other users' content is never stored, only status and length.
- **Serving headers**: Content-Type versus the uploaded type (active types such as text/html or SVG), `X-Content-Type-Options: nosniff`, `Content-Disposition`, CSP sandbox, and whether the file is served from the application's own origin or a separate sandbox domain.
- **Metadata retention**: uploads a 1×1 JPEG whose EXIF Artist tag carries a marker and checks whether the tag is still served.
- **Signed URLs**: re-fetches the file with the signature parameters removed, and again just after the URL's declared expiry (`expires`/`exp`, S3/GCS `X-Amz-Date`+`X-Amz-Expires`, Azure `se`).
- **Safe by default**: runs only from an explicit context-menu action, uploads only text / PNG / JPEG test files (never executable content), optional cleanup request for its own test files, in-scope filter, request delay. Results table with full evidence, HTML / Markdown report export, results saved in the project, Burp issues for findings.

## Compared with similar extensions

Upload Scanner and file-upload fuzzers concentrate on getting a dangerous file **accepted** (extension, Content-Type and magic-byte bypasses, polyglots, server-side execution). Autorize, Auth Analyzer and AuthMatrix replay requests they see in Proxy with another session and compare the responses. None of them audits the stored file itself. UploadExposure does only that:

- It **uploads its own harmless test file, finds where it is stored** and confirms the location with the owner's fetch, so the file URLs no one browsed to are still tested.
- It decides access from a **unique content marker**, not from status codes or response similarity.
- It checks **storage naming** (two uploads compared, neighbouring ids probed without keeping other users' data), **serving headers and origin**, **EXIF retention**, and **signed-URL signature and expiry enforcement** — none of which the rivals test.
- It carries **no bypass payloads**: content-type / extension fuzzing is left to Upload Scanner.

## How it works

1. Right-click a multipart upload → **UploadExposure: audit this upload**. The original file part is replaced by a test file of the closest type (text, PNG or JPEG) and uploaded with the owner's own request.
2. The stored location is found and confirmed by the owner's fetch (the control).
3. Each check runs and adds a row with its evidence:

| Check | Finding | Severity |
|---|---|---|
| Access control | **ACCESSIBLE** to another identity or without credentials | High |
| Predictable location | **SEQUENTIAL** / **FILENAME DERIVED** and the files are accessible (or neighbouring ids answer) | Medium |
| Serving headers | **UNSAFE HEADERS** — active Content-Type for a non-active upload, or no nosniff | Low |
| Metadata (EXIF) | **EXIF RETAINED** | Low |
| Signed URL signature | **SIGNATURE NOT ENFORCED** | High |
| Signed URL expiry | **EXPIRED URL STILL VALID** | Medium |

Signed URLs are capabilities: access by whoever holds the full URL is expected, so for them the access-control check is replaced by the signature and expiry checks.

## Installation

### Prebuilt JAR (recommended)

1. Download **`UploadExposure.jar`** from the [latest release](https://github.com/BegdeBekir/UploadExposure/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **UploadExposure** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Log in as the **owner** in your browser (proxied through Burp) and upload a file once, so the upload request is in Proxy history.
2. In another session, obtain another user's `Cookie` / `Authorization` header. Open the **UploadExposure** tab, paste it into *Other users' identities* (start each block with `[name]` to test several) and **Save settings**.
3. Right-click the upload request → **UploadExposure: audit this upload**.
4. Read the rows: red = High, orange = Medium, yellow = Low. Open the evidence tabs to see the owner's control fetch next to each other fetch.
5. If the response does not reveal where the file went, set **File URL pattern** (for example `https://cdn.example.com/uploads/{filename}` or `/files/{id}`) and run it again. To test signed-URL expiry, set **Signed URL expiry wait** above 0. Tick **Delete my test files afterwards** to send the cleanup request for every test file.

## Settings

- **Other users' identities** — header overrides that replace the owner's, one block per identity; a `[name]` line starts a new identity; a `regex => replacement` line rewrites the raw request.
- **File URL pattern** — used when the upload response does not reveal the location; `{filename}`, `{stem}`, `{id}` placeholders.
- **Headers removed for the no-credentials fetch** and **Also fetch with no credentials**.
- **Uploads should be private to the uploader** — untick for public uploads (avatars): access by others is then shown but not reported.
- **Neighbouring ids to probe (±N)** — 0 disables neighbour probing.
- **Signed URL expiry wait (s)** — maximum wait before re-fetching a signed URL; 0 skips the expiry test. When the URL declares an earlier expiry, the wait ends just after it.
- **Check EXIF retention** (one extra JPEG upload), **Delete my test files afterwards** with the **Cleanup request** template (`DELETE {url}` by default), **Report findings as Burp issues**, **Only fetch in-scope URLs**, **Delay (ms)**.

Scanner issues need Burp Suite Professional; everything else works in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

- Uploaded file readable by other users (High) — another identity or an unauthenticated request received the owner's test file.
- Signed upload URL works without its signature (High).
- Predictable upload location with accessible files (Medium) — sequential or file-name-derived storage names combined with access by others or reachable neighbouring ids.
- Signed upload URL still valid after expiry (Medium).
- Uploaded file served with unsafe headers (Low) — active Content-Type for a non-active upload, or missing nosniff.
- Upload metadata (EXIF) not stripped (Low).

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| UploadExposure tab and context-menu actions | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/UploadExposure.jar`.

```bash
git clone https://github.com/BegdeBekir/UploadExposure.git
cd UploadExposure
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/UploadExposure.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.uploadexposure` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/UploadExposure/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/uploadexposure/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map the content behind a 401/403 and find children where access control is not enforced |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Map where an input resurfaces across the app: stored XSS and CSV injection sinks |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Find over-exposed and mass-assignable JSON object properties (OWASP API3:2023) |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| **UploadExposure** (this one) | Audit stored uploads: access control, predictable names, headers, EXIF, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
