package io.github.begdebekir.burp.uploadbreaker;

import io.github.begdebekir.burp.test.T;

import java.util.List;
import java.util.Set;

public class SelfTest {
    static final String CT = "multipart/form-data; boundary=----WebKitFormBoundaryAbC123";
    static final String BODY = "------WebKitFormBoundaryAbC123\r\n"
            + "Content-Disposition: form-data; name=\"title\"\r\n\r\n"
            + "holiday\r\n"
            + "------WebKitFormBoundaryAbC123\r\n"
            + "Content-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\n"
            + "Content-Type: image/png\r\n\r\n"
            + "\u0089PNGDATA\u0000ÿ\r\n"
            + "------WebKitFormBoundaryAbC123--\r\n";

    public static void main(String[] args) {
        T.eq("boundary", "----WebKitFormBoundaryAbC123", UploadLogic.boundary(CT));
        T.eq("quoted boundary", "xyz", UploadLogic.boundary("multipart/form-data; boundary=\"xyz\""));
        T.check("not multipart", UploadLogic.boundary("application/json") == null);

        UploadLogic.FilePart p = UploadLogic.findFilePart(CT, BODY);
        T.check("file part found", p != null);
        T.eq("field name", "avatar", p.fieldName());
        T.eq("filename", "me.png", p.filename());
        T.eq("part content type", "image/png", p.contentType());
        T.eq("content span", "\u0089PNGDATA\u0000ÿ", BODY.substring(p.contentStart(), p.contentEnd()));
        T.check("no file part", UploadLogic.findFilePart(CT, "------WebKitFormBoundaryAbC123\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n------WebKitFormBoundaryAbC123--\r\n") == null);

        String rebuilt = UploadLogic.rebuild(BODY, p, "x.php", "image/gif", "<?php ?>");
        T.check("filename replaced", rebuilt.contains("filename=\"x.php\""));
        T.check("type replaced", rebuilt.contains("Content-Type: image/gif\r\n\r\n<?php ?>\r\n------WebKitFormBoundaryAbC123--"));
        T.check("other fields kept", rebuilt.contains("name=\"title\"\r\n\r\nholiday\r\n"));
        String noType = UploadLogic.rebuild(BODY, p, "x.php", null, "z");
        T.check("type header removed", !noType.contains("image/png") && noType.contains("filename=\"x.php\"\r\n\r\nz\r\n"));
        UploadLogic.FilePart again = UploadLogic.findFilePart(CT, rebuilt);
        T.eq("rebuilt body re-parses", "x.php", again.filename());
        String lf = BODY.replace("\r\n", "\n");
        UploadLogic.FilePart pl = UploadLogic.findFilePart(CT, lf);
        T.check("LF-only bodies", pl != null && lf.substring(pl.contentStart(), pl.contentEnd()).equals("\u0089PNGDATA\u0000ÿ"));

        List<UploadLogic.Variant> all = UploadLogic.variants("me.png", "image/png", "tok", UploadLogic.ALL);
        T.check("many variants (" + all.size() + ")", all.size() >= 60);
        T.check("unique filenames", all.stream().map(UploadLogic.Variant::filename).distinct().count() >= all.size() - 2);
        T.check("double extension uses original ext", all.stream().anyMatch(v -> v.filename().endsWith(".php.png")));
        T.eq("only selected families", 0L, UploadLogic.variants("a.jpg", "image/jpeg", "t", Set.of(UploadLogic.Kind.TRAVERSAL)).stream()
                .filter(v -> v.kind() != UploadLogic.Kind.TRAVERSAL).count());
        for (UploadLogic.Variant v : all) {
            if (v.executable() && v.expect() != null && v.content().contains(v.expect())) T.check("marker must not be in source: " + v.label(), false);
        }
        T.check("PHP marker split", !UploadLogic.phpMarker("ab01").contains(UploadLogic.expect("ab01")));

        T.eq("stored name null byte", "ub_x.php", UploadLogic.storedName("ub_x.php%00.jpg"));
        T.eq("stored name ADS", "ub_x.php", UploadLogic.storedName("ub_x.php::$DATA"));
        T.eq("stored name traversal", "ub_x.php", UploadLogic.storedName("../ub_x.php"));
        T.eq("stored name trailing dot", "ub_x.php", UploadLogic.storedName("ub_x.php."));
        T.eq("stored name IIS semicolon", "ub_x.php", UploadLogic.storedName("ub_x.php;.jpg"));

        T.eq("accepted", UploadLogic.Outcome.ACCEPTED, UploadLogic.classify(200, "Upload ok", 200, "Upload ok"));
        T.eq("rejected by status", UploadLogic.Outcome.REJECTED, UploadLogic.classify(200, "ok", 415, "nope"));
        T.eq("rejected by message", UploadLogic.Outcome.REJECTED, UploadLogic.classify(200, "Saved", 200, "File type not allowed"));
        T.eq("redirect after upload", UploadLogic.Outcome.ACCEPTED, UploadLogic.classify(302, "", 302, ""));

        List<String> loc = UploadLogic.locate("{\"url\":\"\\/media\\/avatars\\/ub_tok00.php\",\"ok\":true}", "ub_tok00.php");
        T.eq("locate JSON path", "/media/avatars/ub_tok00.php", loc.isEmpty() ? null : loc.get(0));
        List<String> loc2 = UploadLogic.locate("<img src=\"uploads/ub_tok00.php\">", "ub_tok00.php");
        T.eq("locate relative", "uploads/ub_tok00.php", loc2.isEmpty() ? null : loc2.get(0));
        T.eq("resolve absolute path", "https://t.example/media/a.php", UploadLogic.resolve("https://t.example/api/upload?x=1", "/media/a.php"));
        T.eq("resolve relative", "https://t.example/api/uploads/a.php", UploadLogic.resolve("https://t.example/api/upload", "uploads/a.php"));
        T.eq("template", "https://t.example/files/a.php", UploadLogic.fromTemplate("https://t.example/files/{filename}", "a.php"));

        UploadLogic.Variant php = all.get(0);
        T.eq("executed", UploadLogic.Exec.EXECUTED, UploadLogic.execution(php, 200, "GIF89a " + php.expect()));
        T.eq("served raw", UploadLogic.Exec.SERVED_RAW, UploadLogic.execution(php, 200, php.content()));
        T.eq("not found", UploadLogic.Exec.NOT_FOUND, UploadLogic.execution(php, 404, php.expect()));
        T.check("svg renders", UploadLogic.rendersActive("image/svg+xml"));
        T.check("png does not", !UploadLogic.rendersActive("image/png"));
        UploadLogic.Variant fx = all.stream().filter(UploadLogic::isFilenameXss).findFirst().orElse(null);
        T.check("filename XSS variant present", fx != null && fx.filename().contains(fx.expect()) && !fx.filename().contains("\"") && !fx.filename().contains("/"));
        T.done();
    }
}
