package io.github.begdebekir.burp.uploadexposure;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * UploadExposure — audits what happens to a file <b>after</b> it is uploaded.
 *
 * <p>From one multipart upload request it uploads a harmless test file as the owner, finds where the file is stored
 * and then checks who can fetch it (other identities, no credentials), whether its location is predictable and
 * whether neighbouring files are reachable, how it is served (Content-Type, nosniff, disposition, origin), whether
 * image metadata survives, and — for signed URLs — whether the signature and the expiry are enforced. Every verdict
 * is backed by the owner's own fetch of the same file as the control.</p>
 */
public class UploadExposureExtension implements BurpExtension {
    static final String NAME = "UploadExposure";
    static final String MENU = "UploadExposure: audit this upload";

    static final String ISSUE_ACCESS = "Uploaded file readable by other users (UploadExposure)";
    static final String ISSUE_PREDICT = "Predictable upload location with accessible files (UploadExposure)";
    static final String ISSUE_HEADERS = "Uploaded file served with unsafe headers (UploadExposure)";
    static final String ISSUE_EXIF = "Upload metadata (EXIF) not stripped (UploadExposure)";
    static final String ISSUE_SIG = "Signed upload URL works without its signature (UploadExposure)";
    static final String ISSUE_EXPIRY = "Signed upload URL still valid after expiry (UploadExposure)";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger audited = new AtomicInteger();
    private final AtomicInteger findings = new AtomicInteger();

    private JTextArea identities;
    private JTextField unauthStrip;
    private JTextField locationPattern;
    private JTextField cleanupTemplate;
    private JCheckBox testUnauth;
    private JCheckBox expectPrivate;
    private JCheckBox checkMetadata;
    private JCheckBox cleanup;
    private JCheckBox reportIssues;
    private JCheckBox inScopeOnly;
    private JSpinner neighbours;
    private JSpinner signedWait;
    private JSpinner delayMs;
    private JLabel stats;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "uploadexposure", 3);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            if (pool != null) pool.shutdownNow();
            if (table != null) table.saveNow();
        });
        api.logging().logToOutput(NAME + " loaded — right-click a multipart file upload and choose \"" + MENU
                + "\". Configure other users' identities in the " + NAME + " tab first.");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        Font mono = Ui.mono(api);
        identities = Ui.area(6, Ui.pref(api, "ux.ids",
                "# Headers of ANOTHER user that replace the owner's (one block per identity).\n"
                        + "# Cookie: session=OTHER_USER_SESSION\n"
                        + "# Several users? start each with a [name] line; regex => replacement lines rewrite the request:\n"
                        + "# [other-tenant]\n# Authorization: Bearer TENANT_B_TOKEN\n"), mono);
        unauthStrip = new JTextField(Ui.pref(api, "ux.strip", "Cookie, Authorization, X-Api-Key, X-Auth-Token, X-Access-Token"), 36);
        locationPattern = new JTextField(Ui.pref(api, "ux.pattern", ""), 36);
        locationPattern.setToolTipText("Used when the upload response does not reveal the file location, e.g. "
                + "https://cdn.example.com/uploads/{filename} or /files/{id}. Placeholders: {filename}, {stem}, {id} (id-like JSON values of the upload response).");
        cleanupTemplate = new JTextField(Ui.pref(api, "ux.cleanupTpl", "DELETE {url}"), 20);
        cleanupTemplate.setToolTipText("Request sent as the owner for every test file UploadExposure created: METHOD and a URL "
                + "template with {url} (the file URL) or {path} (its path and query).");
        testUnauth = new JCheckBox("Also fetch with no credentials", Ui.prefBool(api, "ux.unauth", true));
        expectPrivate = new JCheckBox("Uploads should be private to the uploader", Ui.prefBool(api, "ux.private", true));
        expectPrivate.setToolTipText("Untick for public uploads (avatars, public attachments): access by others is then shown but not reported.");
        checkMetadata = new JCheckBox("Check EXIF retention (extra JPEG upload)", Ui.prefBool(api, "ux.meta", true));
        cleanup = new JCheckBox("Delete my test files afterwards", Ui.prefBool(api, "ux.cleanup", false));
        reportIssues = new JCheckBox("Report findings as Burp issues", Ui.prefBool(api, "ux.issues", true));
        inScopeOnly = new JCheckBox("Only fetch in-scope URLs", Ui.prefBool(api, "ux.scope", true));
        neighbours = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ux.neighbours", "3"), 3), 0, 20, 1));
        signedWait = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ux.wait", "0"), 0), 0, 3600, 5));
        signedWait.setToolTipText("Maximum seconds to wait before re-fetching a signed URL to test its expiry (0 = skip). "
                + "When the URL declares an earlier expiry, UploadExposure waits only until just after it.");
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ux.delay", "0"), 0), 0, 10000, 50));
        stats = new JLabel("Uploads audited: 0 | Findings: 0");

        JButton save = Ui.button("Save settings", e -> saveSettings());

        JPanel left = Ui.stack(Ui.titled("Other users' identities (headers; [name] lines for several)", Ui.scroll(identities)));
        JPanel right = Ui.stack(
                Ui.field("File URL pattern (if not in the response): ", locationPattern),
                Ui.field("Headers removed for the no-credentials fetch: ", unauthStrip),
                Ui.row(new JLabel("Neighbouring ids to probe (±N):"), neighbours,
                        new JLabel("Signed URL expiry wait (s):"), signedWait,
                        new JLabel("Delay (ms):"), delayMs),
                Ui.row(testUnauth, expectPrivate, checkMetadata),
                Ui.row(cleanup, new JLabel("Cleanup request:"), cleanupTemplate),
                Ui.row(reportIssues, inScopeOnly),
                Ui.row(save, stats));
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        table = new ResultsTable(api,
                new String[]{"#", "Upload", "File URL", "Check", "Identity", "Status / length", "Verdict"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("UploadExposure — stored file exposure audit");
        table.setColumnWidths(45, 260, 300, 150, 110, 100, 420);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("UploadExposure — who can fetch an uploaded file, and how it is served",
                "Uploads a harmless test file as the owner, locates it, then checks access by other identities, "
                        + "predictable names and neighbouring ids, serving headers, EXIF retention and signed-URL enforcement. "
                        + "Red = High, orange = Medium, yellow = Low."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        return root;
    }

    private void saveSettings() {
        Ui.savePref(api, "ux.ids", identities.getText());
        Ui.savePref(api, "ux.strip", unauthStrip.getText());
        Ui.savePref(api, "ux.pattern", locationPattern.getText());
        Ui.savePref(api, "ux.cleanupTpl", cleanupTemplate.getText());
        Ui.savePrefBool(api, "ux.unauth", testUnauth.isSelected());
        Ui.savePrefBool(api, "ux.private", expectPrivate.isSelected());
        Ui.savePrefBool(api, "ux.meta", checkMetadata.isSelected());
        Ui.savePrefBool(api, "ux.cleanup", cleanup.isSelected());
        Ui.savePrefBool(api, "ux.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "ux.scope", inScopeOnly.isSelected());
        Ui.savePref(api, "ux.neighbours", String.valueOf(neighbours.getValue()));
        Ui.savePref(api, "ux.wait", String.valueOf(signedWait.getValue()));
        Ui.savePref(api, "ux.delay", String.valueOf(delayMs.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    /** Settings read once on the EDT when an audit starts, so workers never touch Swing components. */
    record Settings(List<Identity> ids, String strip, boolean expectPrivate, String pattern, int neighbours,
                    boolean metadata, int signedWait, boolean cleanup, String cleanupTemplate, boolean issues,
                    boolean scopeOnly, int delay) {}

    Settings snapshot() {
        List<Identity> ids = new ArrayList<>(Identity.parse(identities.getText()));
        if (testUnauth.isSelected()) ids.add(Identity.anonymous());
        return new Settings(ids, unauthStrip.getText(), expectPrivate.isSelected(), locationPattern.getText(),
                (Integer) neighbours.getValue(), checkMetadata.isSelected(), (Integer) signedWait.getValue(),
                cleanup.isSelected(), cleanupTemplate.getText(), reportIssues.isSelected(), inScopeOnly.isSelected(),
                (Integer) delayMs.getValue());
    }

    // ------------------------------------------------------------------ engine

    /** The upload's file part, or null when the request is not a multipart file upload. */
    static Multipart.FilePart filePart(HttpRequest req) {
        if (req == null) return null;
        String m = req.method();
        if (!"POST".equalsIgnoreCase(m) && !"PUT".equalsIgnoreCase(m) && !"PATCH".equalsIgnoreCase(m)) return null;
        String ct = req.headerValue("Content-Type");
        if (ct == null || !ct.toLowerCase(Locale.ROOT).contains("multipart/")) return null;
        return Multipart.findFilePart(ct, latin1(req.body()));
    }

    static String latin1(ByteArray b) {
        return b == null ? "" : new String(b.getBytes(), StandardCharsets.ISO_8859_1);
    }

    static String latin1(HttpRequestResponse rr) {
        return Net.ok(rr) ? latin1(rr.response().body()) : "";
    }

    /** One located upload: the test file, the owner's upload exchange, the file URL and the owner's fetch of it. */
    record Located(TestFiles.TestFile file, HttpRequestResponse upload, String url, HttpRequestResponse fetch, String why) {
        boolean found() { return url != null; }
    }

    /** One audit of one upload request. Runs on the worker pool. */
    final class Audit {
        final HttpRequest owner;
        final Settings s;
        final String body;
        final Multipart.FilePart part;
        final List<String> created = new ArrayList<>();

        Audit(HttpRequest owner, Settings s) {
            this.owner = owner;
            this.s = s;
            this.body = latin1(owner.body());
            this.part = Multipart.findFilePart(owner.headerValue("Content-Type"), body);
        }

        void run() {
            try {
                audited.incrementAndGet();
                if (part == null) { row("Upload", "—", null, null, "SKIPPED · not a multipart file upload", null, null); return; }
                if (s.scopeOnly() && !owner.isInScope()) {
                    row("Upload", "—", null, null, "SKIPPED · the upload URL is not in Burp's scope", null, null);
                    return;
                }
                TestFiles.Kind kind = TestFiles.kindFor(part.filename(), part.contentType());
                Located l1 = uploadAndLocate(TestFiles.make(kind));
                if (!l1.found()) {
                    row("Locate file", "owner", null, l1.upload(), "NOT LOCATED · " + l1.why(), ResultsTable.YELLOW, msgs("Owner upload", l1.upload()));
                    return;
                }
                row("Locate file", "owner", l1.url(), l1.fetch(), "LOCATED · " + l1.file().filename() + " (" + l1.file().contentType() + ")",
                        null, msgs("Owner upload", l1.upload(), "Owner fetch", l1.fetch()));
                boolean signed = Analysis.isSigned(l1.url());
                boolean othersRead = checkAccess(l1, signed);
                checkHeaders(l1);
                if (signed) checkSignature(l1);
                checkPredictable(l1, othersRead);
                if (s.metadata()) checkMetadata();
                if (signed) checkExpiry(l1);
                if (s.cleanup()) cleanUp();
            } catch (Throwable t) {
                log("error auditing " + owner.url() + ": " + t);
                api.logging().logToError(stack(t));
            } finally {
                Ui.later(() -> stats.setText("Uploads audited: " + audited.get() + " | Findings: " + findings.get()));
            }
        }

        // -------------------------------------------------------------- upload + locate

        Located uploadAndLocate(TestFiles.TestFile f) {
            String nb = Multipart.rebuild(body, part, f.filename(), f.contentType(), f.latin1());
            HttpRequest r = owner.withBody(ByteArray.byteArray(nb.getBytes(StandardCharsets.ISO_8859_1)));
            HttpRequestResponse up = send(r);
            if (!Net.ok(up)) return new Located(f, up, null, null, "no response to the test upload");
            int st = Net.status(up);
            if (st >= 400) return new Located(f, up, null, null, "the test upload was rejected (status " + st + ")");
            HttpResponse resp = up.response();
            List<String> cands = Locator.candidates(owner.url(), resp.headerValue("Location"), resp.headerValue("Content-Location"),
                    resp.bodyToString(), f.filename(), f.stem(), s.pattern());
            int tried = 0;
            for (String c : cands) {
                if (tried >= 12) break;
                if (s.scopeOnly() && !api.scope().isInScope(c)) continue;
                tried++;
                HttpRequestResponse g = send(fileGet(c));
                if (Analysis.servesTestFile(f, Net.status(g), latin1(g))) {
                    created.add(c);
                    return new Located(f, up, c, g, null);
                }
            }
            String why = cands.isEmpty()
                    ? "the upload response does not reveal the file location; set a File URL pattern"
                    : "none of " + tried + " candidate location(s) served the test file to the owner; set a File URL pattern";
            return new Located(f, up, null, null, why);
        }

        /** A GET for the file as the owner: the upload's headers on the same origin, a bare request elsewhere. */
        HttpRequest fileGet(String url) {
            if (Analysis.sameOrigin(url, owner.url())) {
                HttpRequest r = owner.withMethod("GET").withPath(Analysis.pathAndQuery(url)).withBody("");
                for (String h : new String[]{"Content-Type", "Content-Length", "Transfer-Encoding", "Origin"}) r = Net.removeHeaderAll(r, h);
                return r;
            }
            return HttpRequest.httpRequestFromUrl(url);
        }

        // -------------------------------------------------------------- checks

        boolean checkAccess(Located l, boolean signed) {
            if (signed) {
                row("Access control", "—", l.url(), null, "SIGNED URL · anyone holding the full URL may fetch it by design; "
                        + "signature and expiry enforcement are checked separately", null, null);
                return false;
            }
            if (s.ids().isEmpty()) {
                row("Access control", "—", l.url(), null, "NOT TESTED · no other identity configured and the no-credentials fetch is off", null, null);
                return false;
            }
            String ownerBody = latin1(l.fetch());
            List<String> who = new ArrayList<>();
            List<HttpRequestResponse> ev = new ArrayList<>();
            for (Identity id : s.ids()) {
                HttpRequestResponse rr = send(id.request(fileGet(l.url()), s.strip()));
                Analysis.Access a = Analysis.access(ownerBody, Net.status(rr), latin1(rr), l.file().marker());
                boolean hit = a == Analysis.Access.ACCESSIBLE;
                String verdict = a.name() + (hit && !s.expectPrivate() ? " · uploads are marked public, not reported" : "");
                row("Access control", id.name, l.url(), rr, verdict, hit && s.expectPrivate() ? ResultsTable.RED : null,
                        msgs("Owner fetch (control)", l.fetch(), "Fetch as " + id.name, rr));
                if (hit) { who.add(id.name); ev.add(rr); }
            }
            if (!who.isEmpty() && s.expectPrivate()) {
                List<String> names = new ArrayList<>();
                for (String w : who) names.add(Text.html(w));
                List<HttpRequestResponse> all = new ArrayList<>();
                all.add(l.upload());
                all.add(l.fetch());
                all.addAll(ev);
                issue(l.upload(), ISSUE_ACCESS,
                        "A test file uploaded as the owner through <b>" + Text.html(owner.method() + " " + owner.url()) + "</b> is stored at "
                                + Issues.code(l.url()) + ". Fetching it as these identities returned the owner's file (its unique content marker "
                                + Issues.code(l.file().marker()) + " was in the response):" + Issues.ul(names)
                                + "The owner's own fetch is attached as the control.",
                        "Authorize every download of an uploaded file against the user (or share) it belongs to, or serve private files "
                                + "only through short-lived signed URLs. Do not rely on the file URL being unknown.",
                        "Uploaded files often hold personal data (documents, invoices, ID scans). When the storage location does not "
                                + "enforce access control, any user — or anyone on the internet — who learns or guesses the URL can read them.",
                        AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, all.toArray(new HttpRequestResponse[0]));
            }
            return !who.isEmpty();
        }

        void checkHeaders(Located l) {
            HttpResponse r = l.fetch().response();
            String ct = r.headerValue("Content-Type");
            List<String> problems = Analysis.headerProblems(l.file().contentType(), ct, r.headerValue("X-Content-Type-Options"),
                    r.headerValue("Content-Security-Policy"));
            boolean same = Analysis.sameOrigin(l.url(), owner.url());
            String ctx = (same ? "same origin as the application" : "separate origin " + Analysis.origin(l.url()))
                    + ", " + (Analysis.isAttachment(r.headerValue("Content-Disposition")) ? "attachment" : "inline")
                    + ", Content-Type " + (ct == null ? "(none)" : ct);
            if (problems.isEmpty()) {
                row("Serving headers", "owner", l.url(), l.fetch(), "HEADERS OK · " + ctx, null, msgs("Owner fetch", l.fetch()));
                return;
            }
            row("Serving headers", "owner", l.url(), l.fetch(), "UNSAFE HEADERS · " + String.join("; ", problems) + " · " + ctx,
                    ResultsTable.YELLOW, msgs("Owner upload", l.upload(), "Owner fetch", l.fetch()));
            List<String> items = new ArrayList<>();
            for (String p : problems) items.add(Text.html(p));
            issue(l.upload(), ISSUE_HEADERS,
                    "The uploaded test file (" + Issues.code(l.file().contentType()) + ") is served from " + Issues.code(l.url())
                            + " with these problems:" + Issues.ul(items) + "Context: " + Text.html(ctx) + ".",
                    "Serve uploaded files with the Content-Type they were validated as (or application/octet-stream), add "
                            + "<code>X-Content-Type-Options: nosniff</code> and <code>Content-Disposition: attachment</code>, and preferably "
                            + "serve them from a separate, cookieless sandbox domain.",
                    "A file served with an active Content-Type, or without nosniff, can be rendered as HTML or script by the browser. "
                            + "On the application's own origin that turns a file upload into stored cross-site scripting.",
                    AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN, l.upload(), l.fetch());
        }

        void checkSignature(Located l) {
            String u = Analysis.withoutSignature(l.url());
            HttpRequestResponse rr = send(Identity.stripAuth(fileGet(u), s.strip()));
            Analysis.Access a = Analysis.access(latin1(l.fetch()), Net.status(rr), latin1(rr), l.file().marker());
            LinkedHashMap<String, HttpRequestResponse> m = msgs("Owner fetch (signed)", l.fetch(), "Fetch without signature", rr);
            if (a != Analysis.Access.ACCESSIBLE) {
                row("Signed URL signature", "unauthenticated", u, rr, "SIGNATURE ENFORCED · the URL without its signature was refused", null, m);
                return;
            }
            row("Signed URL signature", "unauthenticated", u, rr, "SIGNATURE NOT ENFORCED · the file is served without the signature",
                    ResultsTable.RED, m);
            issue(l.upload(), ISSUE_SIG,
                    "The upload is served through the signed URL " + Issues.code(l.url()) + ", but the same URL with the signature "
                            + "parameters removed (" + Issues.code(u) + ") returned the file without any credentials.",
                    "Verify the signature (HMAC over the path, expiry and any other constraints) on every request to the storage "
                            + "endpoint and refuse requests without a valid one.",
                    "A signed URL is only a capability if the signature is checked. Without it the file is effectively public to "
                            + "anyone who can form the unsigned URL.",
                    AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, l.upload(), l.fetch(), rr);
        }

        void checkPredictable(Located l1, boolean othersRead) {
            Located l2 = uploadAndLocate(TestFiles.make(l1.file().kind()));
            if (!l2.found()) {
                row("Predictable location", "owner", l1.url(), l2.upload(), "INCONCLUSIVE · second upload: " + l2.why(), null,
                        msgs("Second upload", l2.upload()));
                return;
            }
            Analysis.Prediction p = Analysis.predict(l1.url(), l2.url(), l1.file().stem(), l2.file().stem());
            boolean predictable = p.naming() == Analysis.Naming.SEQUENTIAL || p.naming() == Analysis.Naming.FILENAME_DERIVED;
            int reachable = 0, probed = 0;
            List<String> summary = new ArrayList<>();
            if (p.naming() == Analysis.Naming.SEQUENTIAL && s.neighbours() > 0) {
                // Baseline: an id that cannot exist, to recognise a "soft 404" that answers 200.
                HttpRequestResponse none = send(fileGet(Analysis.withNumber(l1.url(), p, p.n2() + 1_000_000_007L)));
                int noneStatus = Net.status(none), noneLen = Net.length(none);
                List<Long> own = List.of(p.n1(), p.n2());
                for (String n : Analysis.neighbours(l1.url(), p, s.neighbours(), own)) {
                    if (s.scopeOnly() && !api.scope().isInScope(n)) continue;
                    // Only the status and length are kept: other users' content is never stored.
                    HttpRequestResponse rr = send(fileGet(n));
                    int st = Net.status(rr), len = Net.length(rr);
                    probed++;
                    boolean soft404 = noneStatus >= 200 && noneStatus < 300 && len == noneLen;
                    if (st >= 200 && st < 300 && len > 0 && !soft404) {
                        reachable++;
                        summary.add(Analysis.pathAndQuery(n) + " → " + st + "/" + len);
                    }
                }
            }
            boolean exposed = s.expectPrivate() && (othersRead || reachable > 0);
            String verdict = p.naming().name().replace('_', ' ') + " · " + p.detail()
                    + (probed > 0 ? " · neighbouring ids reachable by the owner: " + reachable + "/" + probed
                    + (summary.isEmpty() ? "" : " (" + String.join(", ", summary) + ")") : "");
            Color c = predictable && exposed ? ResultsTable.ORANGE : predictable ? ResultsTable.YELLOW : null;
            row("Predictable location", "owner", l2.url(), l2.fetch(), verdict, c,
                    msgs("First upload", l1.upload(), "Second upload", l2.upload(), "Owner fetch of the second file", l2.fetch()));
            if (predictable && exposed) {
                String why = (othersRead ? "the test file was readable by another identity" : "")
                        + (othersRead && reachable > 0 ? " and " : "")
                        + (reachable > 0 ? reachable + " of " + probed + " neighbouring ids returned a file to the owner (only status and length were recorded)" : "");
                issue(l1.upload(), ISSUE_PREDICT,
                        "Two consecutive test uploads were stored at " + Issues.code(l1.url()) + " and " + Issues.code(l2.url())
                                + ": the location is <b>" + Text.html(p.naming().name().toLowerCase(Locale.ROOT).replace('_', ' ')) + "</b> ("
                                + Text.html(p.detail()) + "). The files are also accessible: " + Text.html(why) + ".",
                        "Store uploads under random, unguessable identifiers (at least 128 bits) and enforce access control on every "
                                + "download; never derive the storage name from the user-supplied file name or a counter.",
                        "Predictable storage names let an attacker enumerate every uploaded file. Combined with missing access control "
                                + "this exposes all users' uploads.",
                        AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, l1.upload(), l2.upload(), l2.fetch());
            }
        }

        void checkMetadata() {
            TestFiles.TestFile f = TestFiles.jpegWithExif();
            Located l = uploadAndLocate(f);
            if (!l.found()) {
                row("Metadata (EXIF)", "owner", null, l.upload(), "INCONCLUSIVE · JPEG test file: " + l.why(), null, msgs("JPEG upload", l.upload()));
                return;
            }
            boolean kept = latin1(l.fetch()).contains(f.exifMarker());
            LinkedHashMap<String, HttpRequestResponse> m = msgs("JPEG upload", l.upload(), "Owner fetch", l.fetch());
            if (!kept) {
                row("Metadata (EXIF)", "owner", l.url(), l.fetch(), "EXIF STRIPPED · the EXIF Artist tag was removed", null, m);
                return;
            }
            row("Metadata (EXIF)", "owner", l.url(), l.fetch(), "EXIF RETAINED · the EXIF Artist tag " + f.exifMarker() + " is still served",
                    ResultsTable.YELLOW, m);
            issue(l.upload(), ISSUE_EXIF,
                    "A JPEG uploaded with the EXIF Artist tag " + Issues.code(f.exifMarker()) + " is served from " + Issues.code(l.url())
                            + " with the tag still present.",
                    "Strip metadata (EXIF, XMP, IPTC) from uploaded images, for example by re-encoding them, before storing or serving them.",
                    "Photos carry EXIF metadata such as GPS coordinates, device serial numbers, names and timestamps. Serving it "
                            + "unchanged leaks users' personal data to everyone who can view the image.",
                    AuditIssueSeverity.LOW, AuditIssueConfidence.CERTAIN,
                    Issues.markRequest(l.upload(), f.exifMarker()), Issues.markResponse(l.fetch(), f.exifMarker()));
        }

        void checkExpiry(Located l) {
            if (s.signedWait() <= 0) {
                row("Signed URL expiry", "unauthenticated", l.url(), null,
                        "NOT TESTED · set \"Signed URL expiry wait\" above 0 s to re-fetch the URL later", null, null);
                return;
            }
            OptionalLong exp = Analysis.declaredExpiry(l.url());
            long now = System.currentTimeMillis() / 1000;
            long wait = s.signedWait();
            String note = exp.isPresent() ? "declared expiry " + (exp.getAsLong() - now) + " s ahead at the time of the test" : "no declared expiry";
            if (exp.isPresent() && exp.getAsLong() - now + 2 <= s.signedWait()) wait = Math.max(0, exp.getAsLong() - now + 2);
            else if (exp.isPresent()) note += ", beyond the configured wait";
            if (!sleepSeconds(wait)) return;
            HttpRequestResponse rr = send(Identity.stripAuth(fileGet(l.url()), s.strip()));
            Analysis.Access a = Analysis.access(latin1(l.fetch()), Net.status(rr), latin1(rr), l.file().marker());
            long after = System.currentTimeMillis() / 1000;
            boolean expired = exp.isPresent() && after > exp.getAsLong();
            LinkedHashMap<String, HttpRequestResponse> m = msgs("Owner fetch (signed)", l.fetch(), "Re-fetch after " + wait + " s", rr);
            if (a != Analysis.Access.ACCESSIBLE) {
                row("Signed URL expiry", "unauthenticated", l.url(), rr,
                        (expired ? "EXPIRY ENFORCED" : "NO LONGER VALID") + " after " + wait + " s · " + note, null, m);
                return;
            }
            if (!expired) {
                row("Signed URL expiry", "unauthenticated", l.url(), rr, "STILL VALID after " + wait + " s · " + note, null, m);
                return;
            }
            row("Signed URL expiry", "unauthenticated", l.url(), rr, "EXPIRED URL STILL VALID · fetched " + (after - exp.getAsLong())
                    + " s after its declared expiry", ResultsTable.ORANGE, m);
            issue(l.upload(), ISSUE_EXPIRY,
                    "The signed URL " + Issues.code(l.url()) + " declares an expiry. Fetching it without credentials "
                            + (after - exp.getAsLong()) + " s <b>after</b> that expiry still returned the file.",
                    "Include the expiry in the signed data and refuse requests after it on the server side. Keep lifetimes short.",
                    "A signed URL that never expires is a permanent public link: once it leaks (logs, Referer headers, shared "
                            + "messages, browser history) the file stays readable forever.",
                    AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, l.upload(), l.fetch(), rr);
        }

        void cleanUp() {
            String tpl = s.cleanupTemplate() == null ? "" : s.cleanupTemplate().trim();
            if (tpl.isEmpty()) tpl = "DELETE {url}";
            String[] mt = tpl.split("\\s+", 2);
            String method = mt.length == 2 ? mt[0] : "DELETE";
            String target = mt.length == 2 ? mt[1] : mt[0];
            for (String u : created) {
                String t = target.replace("{url}", u).replace("{path}", Analysis.pathAndQuery(u));
                try {
                    t = Locator.resolve(owner.url(), t);
                } catch (RuntimeException e) {
                    row("Cleanup", "owner", u, null, "CLEANUP SKIPPED · bad cleanup template", null, null);
                    continue;
                }
                if (s.scopeOnly() && !api.scope().isInScope(t)) continue;
                HttpRequestResponse rr = send(fileGet(t).withMethod(method));
                int st = Net.status(rr);
                row("Cleanup", "owner", t, rr, (st >= 200 && st < 300 ? "DELETED" : "CLEANUP FAILED") + " · " + method + " → " + st, null,
                        msgs("Cleanup request", rr));
            }
        }

        // -------------------------------------------------------------- plumbing

        HttpRequestResponse send(HttpRequest r) {
            HttpRequestResponse rr = Net.send(api, r);
            if (s.delay() > 0) Workers.sleep(s.delay());
            return rr;
        }

        boolean sleepSeconds(long secs) {
            long end = System.currentTimeMillis() + secs * 1000;
            while (System.currentTimeMillis() < end) {
                if (Thread.currentThread().isInterrupted()) return false;
                Workers.sleep(Math.min(250, Math.max(1, end - System.currentTimeMillis())));
            }
            return !Thread.currentThread().isInterrupted();
        }

        void row(String check, String who, String fileUrl, HttpRequestResponse shown, String verdict, Color color,
                 LinkedHashMap<String, HttpRequestResponse> m) {
            table.add(new Object[]{counter.incrementAndGet(), owner.url(), fileUrl == null ? "—" : fileUrl, check, who,
                    shown == null || !Net.ok(shown) ? "—" : Net.status(shown) + " / " + Net.length(shown), verdict}, color, m);
        }

        void issue(HttpRequestResponse base, String name, String detail, String remediation, String background,
                   AuditIssueSeverity sev, AuditIssueConfidence conf, HttpRequestResponse... evidence) {
            findings.incrementAndGet();
            if (!s.issues()) return;
            try {
                api.siteMap().add(Issues.issue(name, detail, remediation, background, base, sev, conf, evidence));
            } catch (Exception e) {
                // Community edition: issues are unavailable; the table still shows the result.
            }
        }
    }

    static LinkedHashMap<String, HttpRequestResponse> msgs(Object... labelAndRr) {
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < labelAndRr.length; i += 2) {
            if (labelAndRr[i + 1] instanceof HttpRequestResponse rr) m.put(String.valueOf(labelAndRr[i]), rr);
        }
        return m;
    }

    private void log(String s) { api.logging().logToOutput(NAME + ": " + s); }

    private static String stack(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequest> uploads = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr != null && filePart(rr.request()) != null) uploads.add(rr.request());
            if (uploads.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem(MENU + " (" + uploads.size() + ")");
            item.addActionListener(e -> {
                Settings s = snapshot();
                for (HttpRequest r : uploads) Workers.run(api, pool, () -> new Audit(r, s).run());
            });
            return List.of(item);
        }
    }
}
