<div align="center">

# UploadBreaker

**File upload bypass tester: 60+ extension, Content-Type, magic-byte, config-file and XSS variants with execution confirmation, plus XXE / SSRF parser probes.**

[![build](https://github.com/BegdeBekir/UploadBreaker/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/UploadBreaker/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/UploadBreaker?label=release&color=orange)](https://github.com/BegdeBekir/UploadBreaker/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

UploadBreaker replays a legitimate multipart upload with **60+ bypass variants** and — unlike blind fuzzers —
**confirms** the result: every file carries a unique marker that only appears in the output when the server **executes** it, and
stored HTML/SVG is checked for inline rendering (stored XSS). Upload locations are discovered automatically from the response or from a
`{filename}` URL template.

## Features

- **Multipart-aware**: parses the boundary and file part, preserves all other fields and binary bytes, fixes Content-Length.
- **Variant families** (toggle each):
  - **Extension**: `php3/4/5/7`, `pht`, `phtml`, `phar`, `phps`, `pgif`, `inc`, mixed case, `.php.jpg`, `.jpg.php`, trailing dot / space / slash, `%00` and raw null byte, `;.jpg` (IIS), `::$DATA` (NTFS ADS), `%2Ephp`, `.p.phphp`, `#`, newline, unicode dot.
  - **Content-Type** spoofing: `image/jpeg|png|gif`, `application/octet-stream`, `text/plain`, empty, header removed.
  - **Magic bytes**: GIF89a, PNG and JPEG headers + PHP, image-extension polyglots.
  - **Config files**: `.htaccess` (`AddType … .ubx`), `.user.ini` (`auto_prepend_file`), IIS `web.config`.
  - **Other languages**: JSP, JSPX, ASP, ASPX, `.cer`.
  - **Client-side**: SVG with script, HTML, HTML as `image/png`, XHTML-in-XML, SHTML (SSI).
  - **Path traversal** in `filename`: `../`, `..%2F`, `....//`, `..\`, absolute.
- **Execution confirmation**: PHP marker `<?php echo "UB"."X<id>"; ?>` → the output `UBX<id>` cannot exist unless the code ran.
- **Upload location discovery**: `Location` header, paths in HTML/JSON responses, or your template `https://target/uploads/{filename}`.
- Results: *EXECUTED*, *Stored XSS*, *stored, served without execution*, *accepted*, *rejected* — colour-coded, with upload **and** retrieval messages.
- Active scan check with a small, high-signal subset; context menu; stop button; delay.
- **Server-side parser probes** (new in 1.4): SVG, XML, DOCX and XLSX files with an external entity (**XXE**), and an SVG with an external image (**SSRF** through image processing), each pointing at its own Burp Collaborator host. Thumbnailers, document previews and import jobs that parse the file call back — the issue names the parser family. Runs after the bypass attack, in the active scan and from *Test server-side parsing only*.
- **XSS via the file name** (new in 1.2): uploads a file whose *name* is an HTML payload and reports it when the confirmation page renders it unencoded.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

Upload Scanner embeds payloads in file metadata; File Upload Traverser tests path traversal. UploadBreaker tests the upload restriction itself and proves impact:

- **Extension, content-type, magic-byte, config-file (`.htaccess`, `.user.ini`, `web.config`) and path-traversal variants**, generated from the original request.
- **Execution confirmation**: the uploaded file is located (response, `Location` or your URL template) and requested; a marker proves code execution.
- **Stored XSS** via file content and via the file name.
- **XXE / SSRF parser probes** (SVG, XML, DOCX, XLSX) confirmed with Burp Collaborator.

## How it works

1. The original upload is sent once as a baseline (status, error wording).
2. Each variant rewrites only the file part (filename, Content-Type, content) and is uploaded.
3. The response is classified (accepted / rejected / unclear) and searched for the stored filename to find its URL.
4. Every candidate URL is requested with your session cookies. The marker tells apart **executed** code from **raw** stored files; `Content-Type` and `Content-Disposition` decide whether SVG/HTML renders inline (XSS).

## Installation

### Prebuilt JAR (recommended)

1. Download **`UploadBreaker.jar`** from the [latest release](https://github.com/BegdeBekir/UploadBreaker/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **UploadBreaker** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Upload a normal image through the application with Burp proxying.
2. Right-click the upload request → **UploadBreaker → Send to UploadBreaker** (or **Run all bypasses now**).
3. If uploads are stored at a predictable place, enter the template, e.g. `https://target.tld/uploads/{filename}`.
4. Choose families, press **Start attack** and watch for red (**EXECUTED**) and orange (**Stored XSS**) rows. With *parser probes* ticked, rows of the *parser (oob)* family show XXE / SSRF callbacks from Burp Collaborator.

> ⚠️ Uploaded test files remain on the target. They only print a marker string, but clean them up (or ask the owner to) after testing.

## Settings

| Setting | Description |
|---|---|
| Upload location template | e.g. `https://cdn.target.tld/u/{filename}` |
| Families | Extension, Content-Type, Magic bytes, Config, Client-side, Traversal, Other languages |
| Parser probes | XXE / SSRF files checked with Burp Collaborator (default on) |
| Delay (ms) | Throttle between variants |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| File upload leads to code execution (*technique*) | High (Certain) |
| File upload allows stored XSS (*technique*) | Medium (Firm) |
| Cross-site scripting via uploaded file name | Medium |
| XML external entity injection via uploaded file (*SVG / XML / DOCX / XLSX*) | High |
| Server-side request forgery via uploaded SVG | Medium |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| UploadBreaker tab and context-menu actions | ✅ | ✅ |
| Active scan check (small high-signal bypass set plus parser probes on multipart uploads) | ✅ | — |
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
compiles, runs the self-tests and writes `build/UploadBreaker.jar`.

```bash
git clone https://github.com/BegdeBekir/UploadBreaker.git
cd UploadBreaker
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/UploadBreaker.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.uploadbreaker` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/UploadBreaker/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/uploadbreaker/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| **UploadBreaker** (this one) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
