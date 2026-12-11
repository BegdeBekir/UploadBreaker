package io.github.begdebekir.burp.uploadexposure;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Multipart/form-data parsing and rebuilding for the file part of an upload request. Bodies are handled as
 * ISO-8859-1 strings so that every byte (binary images included) survives the round trip.
 */
public final class Multipart {
    private Multipart() {}

    /** The file part of a multipart body. Offsets are into the body string. */
    public record FilePart(String boundary, int headersStart, int headersEnd, int contentStart, int contentEnd,
                           String fieldName, String filename, String contentType) {}

    private static final Pattern BOUNDARY = Pattern.compile("(?i)boundary=(?:\"([^\"]+)\"|([^;\\s]+))");
    private static final Pattern FILENAME = Pattern.compile("(?i)filename=\"([^\"]*)\"|filename=([^;\\r\\n]*)");
    private static final Pattern NAME = Pattern.compile("(?i);\\s*name=\"([^\"]*)\"");
    private static final Pattern CTYPE = Pattern.compile("(?im)^content-type:\\s*([^\\r\\n]*)");

    public static String boundary(String contentTypeHeader) {
        if (contentTypeHeader == null || !contentTypeHeader.toLowerCase(Locale.ROOT).contains("multipart/")) return null;
        Matcher m = BOUNDARY.matcher(contentTypeHeader);
        if (!m.find()) return null;
        return m.group(1) != null ? m.group(1) : m.group(2);
    }

    /** Finds the first part carrying a filename. Returns null if the body is not a multipart upload. */
    public static FilePart findFilePart(String contentTypeHeader, String body) {
        String b = boundary(contentTypeHeader);
        if (b == null || body == null) return null;
        String delim = "--" + b;
        int pos = body.indexOf(delim);
        while (pos >= 0) {
            int lineEnd = body.indexOf('\n', pos);
            if (lineEnd < 0) return null;
            if (body.startsWith(delim + "--", pos)) return null;
            int headersStart = lineEnd + 1;
            int sep = body.indexOf("\r\n\r\n", headersStart);
            int sepLen = 4;
            int lf = body.indexOf("\n\n", headersStart);
            if (sep < 0 || (lf >= 0 && lf < sep)) { sep = lf; sepLen = 2; }
            if (sep < 0) return null;
            int next = body.indexOf(delim, sep + sepLen);
            if (next < 0) return null;
            String headers = body.substring(headersStart, sep);
            Matcher fm = FILENAME.matcher(headers);
            if (fm.find()) {
                int contentEnd = next;
                if (contentEnd >= 2 && body.startsWith("\r\n", contentEnd - 2)) contentEnd -= 2;
                else if (contentEnd >= 1 && body.charAt(contentEnd - 1) == '\n') contentEnd -= 1;
                Matcher nm = NAME.matcher(headers);
                Matcher cm = CTYPE.matcher(headers);
                String fn = fm.group(1) != null ? fm.group(1) : fm.group(2).trim();
                return new FilePart(b, headersStart, sep, sep + sepLen, contentEnd,
                        nm.find() ? nm.group(1) : null, fn, cm.find() ? cm.group(1).trim() : null);
            }
            pos = next;
        }
        return null;
    }

    /** Rebuilds the body with a new filename, Content-Type and content for the file part. */
    public static String rebuild(String body, FilePart p, String filename, String contentType, String content) {
        String headers = body.substring(p.headersStart(), p.headersEnd());
        String q = filename.replace("\"", "%22");
        Matcher fm = FILENAME.matcher(headers);
        if (fm.find()) headers = headers.substring(0, fm.start()) + "filename=\"" + q + "\"" + headers.substring(fm.end());
        String nl = headers.contains("\r\n") || body.startsWith("\r\n", p.headersEnd()) ? "\r\n" : "\n";
        Matcher cm = CTYPE.matcher(headers);
        if (contentType != null) {
            if (cm.find()) headers = headers.substring(0, cm.start(1)) + contentType + headers.substring(cm.end(1));
            else headers = headers + nl + "Content-Type: " + contentType;
        }
        return body.substring(0, p.headersStart()) + headers + body.substring(p.headersEnd(), p.contentStart())
                + content + body.substring(p.contentEnd());
    }

    public static String ext(String filename) {
        if (filename == null) return "";
        int dot = filename.lastIndexOf('.');
        return dot < 0 || dot == filename.length() - 1 ? "" : filename.substring(dot + 1).toLowerCase(Locale.ROOT);
    }
}
