package io.github.begdebekir.burp.uploadbreaker;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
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
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

/** UploadBreaker — file upload restriction bypass and execution confirmation. */
public class UploadBreakerExtension implements BurpExtension {
    static final String NAME = "UploadBreaker";
    static final String BG = "File upload functions that rely on blacklists, client-supplied Content-Types or magic-byte checks can often be tricked into storing "
            + "server-side scripts (remote code execution) or active client-side content such as HTML/SVG (stored XSS on the application's origin).";
    static final String FIX = "Allow-list extensions after normalisation, generate server-side file names, store uploads outside the web root or on a separate "
            + "cookieless domain, serve them with Content-Disposition: attachment and X-Content-Type-Options: nosniff, and never let the web server execute the upload directory.";

    /** The set used by the active scanner: small, high-signal, and leaves few files behind. */
    static final Set<String> SCANNER_LABELS = Set.of("extension .php", "extension .phtml", "extension .php5", "extension .phar",
            "reverse double extension", "trailing dot", "Content-Type: image/jpeg", "GIF89a header + .php", "SVG with script (stored XSS)", "HTML (stored XSS)");

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private HttpRequestEditor editor;
    private JTextField template;
    private JSpinner delay;
    private JLabel status;
    private final Map<UploadLogic.Kind, JCheckBox> kindBoxes = new EnumMap<>(UploadLogic.Kind.class);
    private volatile HttpRequestResponse loaded;
    private JCheckBox oobBox;
    private volatile burp.api.montoya.collaborator.CollaboratorClient collab;
    private volatile boolean stop;
    private final AtomicInteger n = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "uploadbreaker", 1);
        api.scanner().registerActiveScanCheck(new Active(), ScanCheckType.PER_REQUEST);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(NAME, ui);
        });
        api.logging().logToOutput(NAME + " loaded — right-click a multipart upload request → UploadBreaker.");
    }

    private JComponent buildUi() {
        editor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        template = new JTextField(Ui.pref(api, "ub.template", ""), 36);
        template.setToolTipText("Where uploads end up, e.g. https://target/uploads/{filename} — used in addition to paths found in the upload response");
        delay = new JSpinner(new SpinnerNumberModel(Integer.parseInt(Ui.pref(api, "ub.delay", "0")), 0, 10000, 100));
        status = new JLabel("No request loaded. Right-click a multipart upload request → UploadBreaker → Send to UploadBreaker.");
        JPanel kinds = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        for (UploadLogic.Kind k : UploadLogic.Kind.values()) {
            JCheckBox cb = new JCheckBox(k.name().replace('_', ' ').toLowerCase(), Ui.prefBool(api, "ub.kind." + k, true));
            cb.addActionListener(e -> Ui.savePrefBool(api, "ub.kind." + k, cb.isSelected()));
            kindBoxes.put(k, cb);
            kinds.add(cb);
        }
        oobBox = new JCheckBox("parser probes: XXE / SSRF via SVG, XML, DOCX, XLSX (Collaborator)", Ui.prefBool(api, "ub.oob", true));
        oobBox.setToolTipText("Uploads files that only call back when the server parses them (external entities, external images). Needs Burp Collaborator.");
        oobBox.addActionListener(e -> Ui.savePrefBool(api, "ub.oob", oobBox.isSelected()));
        kinds.add(oobBox);
        JButton start = Ui.button("Start attack", e -> {
            HttpRequestResponse rr = loaded;
            if (rr == null) { status.setText("Load a multipart upload request first."); return; }
            saveSettings();
            Workers.run(api, pool, () -> attack(rr, selectedKinds(), template.getText(), (Integer) delay.getValue()));
        });
        JButton stopB = Ui.button("Stop", e -> stop = true);
        table = new ResultsTable(api, new String[]{"#", "Family", "Technique", "Filename", "Status", "Upload", "Stored at", "Result"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, Integer.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setColumnWidths(40, 110, 260, 200, 60, 90, 300, 220);

        JPanel settings = Ui.stack(
                Ui.row(new JLabel("Upload location template:"), template, new JLabel("Delay (ms):"), delay),
                Ui.row(new JLabel("Families:"), kinds),
                Ui.row(start, stopB, status));
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("UploadBreaker — file upload bypass tester",
                "Replays a legitimate upload with " + UploadLogic.variants("a.jpg", "image/jpeg", "x", UploadLogic.ALL).size()
                        + " variants (extension tricks, Content-Type spoofing, magic bytes, .htaccess/.user.ini/web.config, JSP/ASP, SVG/HTML XSS, path traversal). "
                        + "Each file carries a unique marker that only appears when the server <b>executes</b> it, so findings are confirmed, not guessed."), BorderLayout.NORTH);
        top.add(settings, BorderLayout.CENTER);
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, Ui.titled("Upload request (base)", editor.uiComponent()), table);
        split.setResizeWeight(0.3);
        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
        return root;
    }

    private void saveSettings() {
        Ui.savePref(api, "ub.template", template.getText());
        Ui.savePref(api, "ub.delay", String.valueOf(delay.getValue()));
    }

    private Set<UploadLogic.Kind> selectedKinds() {
        Set<UploadLogic.Kind> s = EnumSet.noneOf(UploadLogic.Kind.class);
        kindBoxes.forEach((k, cb) -> { if (cb.isSelected()) s.add(k); });
        return s;
    }

    static String latin1(ByteArray b) {
        return new String(b.getBytes(), StandardCharsets.ISO_8859_1);
    }

    static UploadLogic.FilePart filePart(HttpRequest req) {
        return UploadLogic.findFilePart(req.headerValue("Content-Type"), latin1(req.body()));
    }

    static HttpRequest variantRequest(HttpRequest req, UploadLogic.FilePart part, UploadLogic.Variant v) {
        String body = UploadLogic.rebuild(latin1(req.body()), part, v.filename(), v.contentType(), v.content());
        return req.withBody(ByteArray.byteArray(body.getBytes(StandardCharsets.ISO_8859_1)));
    }

    /** GET request for a stored file that keeps the user's session (cookies / Authorization). */
    static HttpRequest fetch(HttpRequest upload, String url) {
        HttpRequest r = HttpRequest.httpRequestFromUrl(url);
        for (HttpHeader h : upload.headers()) {
            String nm = h.name().toLowerCase();
            if (nm.equals("cookie") || nm.equals("authorization") || nm.equals("user-agent")) r = r.withHeader(h);
        }
        return r;
    }

    /** Outcome of one variant. */
    record Attempt(UploadLogic.Variant variant, HttpRequestResponse upload, UploadLogic.Outcome outcome,
                   String location, HttpRequestResponse retrieval, UploadLogic.Exec exec, boolean activeContent) {
        boolean rce() { return exec == UploadLogic.Exec.EXECUTED && variant.executable(); }
        boolean xss() { return exec == UploadLogic.Exec.EXECUTED && !variant.executable() && activeContent; }
    }

    /** Runs one variant: upload, locate, retrieve. */
    static Attempt attempt(HttpRequest base, UploadLogic.FilePart part, UploadLogic.Variant v, int baseStatus, String baseBody,
                           String tmpl, Function<HttpRequest, HttpRequestResponse> send) {
        HttpRequestResponse up = send.apply(variantRequest(base, part, v));
        if (up == null || !up.hasResponse()) return new Attempt(v, up, UploadLogic.Outcome.UNCERTAIN, null, null, UploadLogic.Exec.NOT_FOUND, false);
        UploadLogic.Outcome o = UploadLogic.classify(baseStatus, baseBody, up.response().statusCode(), up.response().bodyToString());
        if (UploadLogic.isFilenameXss(v)) {
            // The payload lives in the file name: look for it, unencoded, in the page that confirms the upload.
            boolean reflected = up.response().bodyToString().contains(v.expect());
            boolean active = UploadLogic.rendersActive(up.response().headerValue("Content-Type"));
            if (reflected && up.response().statusCode() < 300) o = UploadLogic.Outcome.ACCEPTED; // the page echoes our file name: it took the upload
            return new Attempt(v, up, o, null, up, reflected ? UploadLogic.Exec.EXECUTED : UploadLogic.Exec.NOT_FOUND, reflected && active);
        }
        String stored = UploadLogic.storedName(v.filename());
        Set<String> urls = new LinkedHashSet<>();
        String t = UploadLogic.fromTemplate(tmpl, stored);
        if (t != null) urls.add(t);
        String loc = up.response().headerValue("Location");
        if (loc != null && loc.contains(stored)) urls.add(UploadLogic.resolve(base.url(), loc));
        for (String p : UploadLogic.locate(up.response().bodyToString(), stored)) {
            try { urls.add(UploadLogic.resolve(base.url(), p)); } catch (Exception ignored) { /* malformed path */ }
            if (urls.size() >= 4) break;
        }
        Attempt best = new Attempt(v, up, o, urls.isEmpty() ? null : urls.iterator().next(), null, UploadLogic.Exec.NOT_FOUND, false);
        if (o == UploadLogic.Outcome.REJECTED && t == null) return best;
        for (String u : urls) {
            HttpRequestResponse g;
            try { g = send.apply(fetch(base, u)); } catch (Exception e) { continue; }
            if (g == null || !g.hasResponse()) continue;
            UploadLogic.Exec ex = UploadLogic.execution(v, g.response().statusCode(), g.response().bodyToString());
            if (ex == UploadLogic.Exec.NOT_FOUND) continue;
            boolean active = UploadLogic.rendersActive(g.response().headerValue("Content-Type"))
                    && !"attachment".regionMatches(true, 0, String.valueOf(g.response().headerValue("Content-Disposition")), 0, 10);
            Attempt a = new Attempt(v, up, o, u, g, ex, active);
            if (ex == UploadLogic.Exec.EXECUTED) return a;
            best = a;
        }
        return best;
    }

    void attack(HttpRequestResponse original, Set<UploadLogic.Kind> kinds, String tmpl, int delayMs) {
        stop = false;
        HttpRequest req = original.request();
        UploadLogic.FilePart part = filePart(req);
        if (part == null) { Ui.later(() -> status.setText("No file part found in this request.")); return; }
        HttpRequestResponse base = Net.send(api, req);
        int bs = Net.status(base);
        String bb = Net.body(base);
        String token = Text.rand(6).toLowerCase();
        List<UploadLogic.Variant> vs = UploadLogic.variants(part.filename(), part.contentType(), token, kinds);
        int done = 0, rce = 0, xss = 0, accepted = 0;
        for (UploadLogic.Variant v : vs) {
            if (stop) break;
            Attempt a = attempt(req, part, v, bs, bb, tmpl, r -> Net.send(api, r));
            done++;
            if (a.outcome() == UploadLogic.Outcome.ACCEPTED) accepted++;
            if (a.rce()) rce++;
            if (a.xss()) xss++;
            addRow(a);
            if (a.rce() || a.xss()) report(a);
            int d = done, r = rce, x = xss, acc = accepted;
            Ui.later(() -> status.setText("Sent " + d + "/" + vs.size() + " — accepted " + acc + ", executed " + r + ", stored XSS " + x + (stop ? " (stopped)" : "")));
            if (delayMs > 0) Workers.sleep(delayMs);
        }
        api.logging().logToOutput("UploadBreaker: " + done + " variants against " + req.url() + " — " + rce + " executed, " + xss + " stored XSS. Marker token: " + token);
        if (!stop && oobBox != null && oobBox.isSelected()) {
            Ui.later(() -> status.setText("Running out-of-band parser probes (Collaborator)…"));
            List<AuditIssue> found = oob(req, part, r -> Net.send(api, r));
            for (AuditIssue i : found) try { api.siteMap().add(i); } catch (Exception ignored) { /* Community edition */ }
            int f = found.size();
            Ui.later(() -> status.setText("Done — " + f + " parser callback(s) (XXE / SSRF) on top of the bypass results."));
        }
    }

    private burp.api.montoya.collaborator.CollaboratorClient collab() {
        if (collab == null) {
            synchronized (this) {
                if (collab == null) {
                    try {
                        collab = api.collaborator().createClient();
                    } catch (Exception e) {
                        api.logging().logToOutput("UploadBreaker: Burp Collaborator not available (" + e.getMessage() + "); parser probes skipped.");
                    }
                }
            }
        }
        return collab;
    }

    /**
     * Uploads files that call a Collaborator host only when the server parses them (XXE in SVG / XML / DOCX / XLSX,
     * external images in SVG), then polls for interactions. Each probe has its own payload, so a callback names the parser.
     */
    List<AuditIssue> oob(HttpRequest req, UploadLogic.FilePart part, Function<HttpRequest, HttpRequestResponse> send) {
        List<AuditIssue> issues = new ArrayList<>();
        var client = collab();
        if (client == null) return issues;
        List<UploadLogic.OobVariant> vs;
        try {
            vs = UploadLogic.oobVariants(() -> client.generatePayload().toString());
        } catch (Exception e) {
            return issues;
        }
        Map<UploadLogic.OobVariant, HttpRequestResponse> sent = new LinkedHashMap<>();
        for (UploadLogic.OobVariant v : vs) {
            if (stop) break;
            HttpRequest r = req.withBody(ByteArray.byteArray(UploadLogic.rebuild(latin1(req.body()), part, v.filename(), v.contentType(), v.content()).getBytes(StandardCharsets.ISO_8859_1)));
            HttpRequestResponse up = send.apply(r);
            sent.put(v, up != null ? up : HttpRequestResponse.httpRequestResponse(r, null));
        }
        Map<UploadLogic.OobVariant, burp.api.montoya.collaborator.Interaction> seen = new LinkedHashMap<>();
        for (int attempt = 0; attempt < 4 && seen.size() < sent.size(); attempt++) {
            Workers.sleep(attempt == 0 ? 1000 : 2000); // parsers often run asynchronously (thumbnailing, import queues)
            for (UploadLogic.OobVariant v : sent.keySet()) {
                try {
                    for (var i : client.getInteractions(burp.api.montoya.collaborator.InteractionFilter.interactionPayloadFilter(v.host()))) {
                        if (!seen.containsKey(v) || i.type() == burp.api.montoya.collaborator.InteractionType.HTTP) seen.put(v, i);
                    }
                } catch (Exception ignored) {
                    // keep polling the others
                }
            }
        }
        for (Map.Entry<UploadLogic.OobVariant, HttpRequestResponse> e : sent.entrySet()) {
            UploadLogic.OobVariant v = e.getKey();
            var i = seen.get(v);
            String result = i == null ? "no callback" : (v.xxe() ? "XXE — " : "SSRF — ") + i.type().name() + " interaction from the server";
            if (table != null) table.add(new Object[]{n.incrementAndGet(), "parser (oob)", v.label(), v.filename(),
                            e.getValue().response() == null ? 0 : (int) e.getValue().response().statusCode(), e.getValue().response() == null ? "-" : "sent", "-", result},
                    i == null ? null : v.xxe() ? ResultsTable.RED : ResultsTable.ORANGE, "Upload", e.getValue());
            if (i != null) issues.add(oobIssue(v, e.getValue(), i));
        }
        return issues;
    }

    static AuditIssue oobIssue(UploadLogic.OobVariant v, HttpRequestResponse up, burp.api.montoya.collaborator.Interaction i) {
        String who = i.clientIp() == null ? "" : " from " + Issues.code(i.clientIp().getHostAddress());
        String what = i.type() == burp.api.montoya.collaborator.InteractionType.HTTP ? "an HTTP request" : "a " + i.type().name() + " lookup";
        if (v.xxe()) {
            return Issues.issue("XML external entity injection via uploaded file (" + v.label() + ")",
                    Issues.ul("Uploaded " + Issues.code(v.filename()) + " whose XML declares an external parameter entity pointing at " + Issues.code(v.host()) + ".",
                            "Burp Collaborator received " + what + who + " for that host: the server <b>parsed the upload with external entities enabled</b>.",
                            "Next step: point the entity at a DTD you host to exfiltrate local files (out-of-band XXE), or test file:// and internal URLs."),
                    "Disable DTDs and external entities in every XML parser that handles uploads (SVG, Office documents, XML imports), "
                            + "or convert uploads with a hardened library before processing them.",
                    "Servers often parse uploaded files: SVG rasterising, thumbnails, Office document previews, metadata extraction and XML imports. "
                            + "If the parser resolves external entities, an attacker can read local files and reach internal services (XXE).",
                    up, AuditIssueSeverity.HIGH, i.type() == burp.api.montoya.collaborator.InteractionType.HTTP ? AuditIssueConfidence.CERTAIN : AuditIssueConfidence.FIRM,
                    Issues.markRequest(up, v.host()));
        }
        return Issues.issue("Server-side request forgery via uploaded SVG (" + v.label() + ")",
                Issues.ul("Uploaded " + Issues.code(v.filename()) + " that references an external image on " + Issues.code(v.host()) + ".",
                        "Burp Collaborator received " + what + who + ": the server <b>rendered the SVG and fetched the image</b>.",
                        "Next step: point the image at internal hosts or cloud metadata endpoints; some renderers also follow file:// links."),
                "Rasterise SVG uploads with external resource loading disabled, or reject SVG uploads.",
                "Image processing libraries (ImageMagick, librsvg, headless browsers) fetch resources referenced by an SVG while rendering it, "
                        + "which lets an attacker make the server send requests (SSRF).",
                up, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, Issues.markRequest(up, v.host()));
    }

    private void addRow(Attempt a) {
        String result;
        Color c;
        if (a.rce()) { result = "EXECUTED — remote code execution"; c = ResultsTable.RED; }
        else if (a.xss()) { result = "Stored XSS (rendered inline)"; c = ResultsTable.ORANGE; }
        else if (a.exec() == UploadLogic.Exec.SERVED_RAW || a.exec() == UploadLogic.Exec.EXECUTED) { result = "stored, served without execution"; c = ResultsTable.YELLOW; }
        else if (a.outcome() == UploadLogic.Outcome.ACCEPTED) { result = a.location() == null ? "accepted (location unknown)" : "accepted, not retrievable"; c = a.variant().executable() ? ResultsTable.YELLOW : null; }
        else { result = a.outcome() == UploadLogic.Outcome.REJECTED ? "rejected" : "unclear"; c = null; }
        LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
        msgs.put("Upload", a.upload());
        if (a.retrieval() != null) msgs.put("Retrieval", a.retrieval());
        table.add(new Object[]{n.incrementAndGet(), a.variant().kind().name().toLowerCase(), a.variant().label(), printable(a.variant().filename()),
                a.upload() == null || !a.upload().hasResponse() ? 0 : (int) a.upload().response().statusCode(),
                a.outcome().name().toLowerCase(), a.location() == null ? "-" : a.location(), result}, c, msgs);
    }

    static String printable(String s) {
        return s.replace("\u0000", "\\0").replace("\n", "\\n").replace("\r", "\\r");
    }

    private void report(Attempt a) {
        try { api.siteMap().add(issue(a)); } catch (Exception ignored) { /* Community edition */ }
    }

    static AuditIssue issue(Attempt a) {
        UploadLogic.Variant v = a.variant();
        HttpRequestResponse up = Issues.markRequest(a.upload(), v.filename());
        HttpRequestResponse got = Issues.markResponse(a.retrieval(), v.expect());
        if (a.rce()) {
            return Issues.issue("File upload leads to code execution (" + v.label() + ")",
                    Issues.ul("Uploaded " + Issues.code(printable(v.filename())) + " with Content-Type " + Issues.code(String.valueOf(v.contentType())) + " using the <b>" + Text.html(v.label()) + "</b> technique.",
                            "Requesting " + Issues.code(a.location()) + " returned the marker " + Issues.code(v.expect()) + ", which only exists after the server <b>executed</b> the file (the source contains it split in two)."),
                    FIX, BG, a.upload(), AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN, up, got);
        }
        if (UploadLogic.isFilenameXss(v)) {
            return Issues.issue("Cross-site scripting via uploaded file name",
                    Issues.ul("Uploaded a file named " + Issues.code(printable(v.filename())) + ".",
                            "The upload response (Content-Type " + Issues.code(String.valueOf(a.upload().response().headerValue("Content-Type")))
                                    + ") contains the file name without HTML encoding: " + Issues.code(v.expect())
                                    + ". If file names are also shown in listings, galleries or admin views this is stored XSS."),
                    "HTML-encode file names wherever they are displayed, and replace user-supplied names with generated ones on the server.",
                    BG, a.upload(), AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, Issues.mark(a.upload(), v.filename(), v.expect()));
        }
        return Issues.issue("File upload allows stored XSS (" + v.label() + ")",
                Issues.ul("Uploaded " + Issues.code(printable(v.filename())) + " (" + Text.html(v.label()) + ").",
                        "It is served from " + Issues.code(a.location()) + " with Content-Type " + Issues.code(String.valueOf(a.retrieval().response().headerValue("Content-Type")))
                                + " and no attachment disposition, so its script runs on that origin when a victim opens the link."),
                FIX, BG, a.upload(), AuditIssueSeverity.MEDIUM, AuditIssueConfidence.FIRM, up, got);
    }

    private final class Active implements ActiveScanCheck {
        private final Set<String> done = java.util.concurrent.ConcurrentHashMap.newKeySet();

        @Override public String checkName() { return "UploadBreaker"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            HttpRequest req = base.request();
            UploadLogic.FilePart part = filePart(req);
            if (part == null || !done.add(req.method() + " " + req.url())) return AuditResult.auditResult();
            HttpRequestResponse b = Net.send(http, req);
            String token = Text.rand(6).toLowerCase();
            String tmpl = template == null ? "" : template.getText();
            List<AuditIssue> issues = new ArrayList<>();
            for (UploadLogic.Variant v : UploadLogic.variants(part.filename(), part.contentType(), token, UploadLogic.ALL)) {
                if (!SCANNER_LABELS.contains(v.label())) continue;
                Attempt a = attempt(req, part, v, Net.status(b), Net.body(b), tmpl, r -> Net.send(http, r));
                if (table != null) addRow(a);
                if (a.rce() || a.xss()) {
                    issues.add(issue(a));
                    if (a.rce()) break;
                }
            }
            if (oobBox == null || oobBox.isSelected()) issues.addAll(oob(req, part, r -> Net.send(http, r)));
            return AuditResult.auditResult(issues);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            HttpRequestResponse rr = sel.get(0);
            UploadLogic.FilePart part = filePart(rr.request());
            if (part == null) return List.of();
            JMenu menu = new JMenu("UploadBreaker");
            JMenuItem send = new JMenuItem("Send to UploadBreaker (file: " + Text.truncate(printable(part.filename()), 40) + ")");
            send.addActionListener(e -> load(rr));
            JMenuItem run = new JMenuItem("Run all bypasses now");
            run.addActionListener(e -> {
                load(rr);
                Workers.run(api, pool, () -> attack(rr, selectedKinds(), template.getText(), (Integer) delay.getValue()));
            });
            JMenuItem oobItem = new JMenuItem("Test server-side parsing only (XXE / SSRF via SVG, XML, DOCX, XLSX — Collaborator)");
            oobItem.addActionListener(e -> {
                load(rr);
                Workers.run(api, pool, () -> {
                    stop = false;
                    List<AuditIssue> found = oob(rr.request(), part, r -> Net.send(api, r));
                    for (AuditIssue i : found) try { api.siteMap().add(i); } catch (Exception ignored) { /* Community edition */ }
                    api.logging().logToOutput("UploadBreaker: " + found.size() + " parser callback(s) for " + rr.request().url());
                });
            });
            menu.add(send);
            menu.add(run);
            menu.add(oobItem);
            return List.of(menu);
        }
    }

    private void load(HttpRequestResponse rr) {
        loaded = rr;
        UploadLogic.FilePart part = filePart(rr.request());
        Ui.later(() -> {
            editor.setRequest(rr.request());
            status.setText("Loaded " + Text.truncate(rr.request().url(), 80) + " — file field '" + part.fieldName() + "', filename '" + printable(part.filename()) + "'.");
        });
    }
}
