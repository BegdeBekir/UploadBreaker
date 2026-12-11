package io.github.begdebekir.burp.uploadexposure;

import io.github.begdebekir.burp.common.MiniJson;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds where an uploaded file is stored: the {@code Location} header, URL-like values of the JSON upload response
 * (nested objects included), links in an HTML response that carry the file name, and finally a user-supplied URL
 * pattern with {@code {filename}}, {@code {stem}} and {@code {id}} placeholders. Candidates are only proposals:
 * the extension accepts one only after the owner can fetch it and it serves the test file.
 */
public final class Locator {
    private Locator() {}

    private static final Pattern URL_KEY = Pattern.compile("(?i).*(url|uri|href|link|location|path|src|download|file).*");
    private static final Pattern ID_KEY = Pattern.compile("(?i)(id|file_?id|fileid|uuid|guid|key|name|filename|stored_?name)");
    private static final Pattern URLISH = Pattern.compile("[\"'(=\\s>]([^\"'()<>\\s]{0,300}?)$");

    /** Candidate absolute URLs, most likely first, without duplicates. */
    public static List<String> candidates(String requestUrl, String location, String contentLocation, String body,
                                          String filename, String stem, String template) {
        Set<String> out = new LinkedHashSet<>();
        if (location != null && !location.isBlank()) add(out, requestUrl, location.trim());
        if (contentLocation != null && !contentLocation.isBlank()) add(out, requestUrl, contentLocation.trim());
        Object json = MiniJson.tryParse(body);
        List<String[]> pairs = new ArrayList<>();
        if (json != null) flatten("", json, pairs);
        // 1. URL-ish values under URL-ish keys; 2. any URL-ish value.
        for (String[] kv : pairs) if (URL_KEY.matcher(kv[0]).matches() && urlish(kv[1])) add(out, requestUrl, kv[1]);
        for (String[] kv : pairs) if (urlish(kv[1])) add(out, requestUrl, kv[1]);
        // 3. paths in a non-JSON (e.g. HTML) response that end with the uploaded file name.
        if (json == null) for (String p : byName(body, filename)) add(out, requestUrl, p);
        // 4. the user's pattern.
        if (template != null && !template.isBlank()) {
            for (String u : fromTemplate(template, filename, stem, ids(pairs))) add(out, requestUrl, u);
        }
        return new ArrayList<>(out);
    }

    /** id-like scalar values of the JSON response (for the {@code {id}} placeholder). */
    static List<String> ids(List<String[]> pairs) {
        List<String> out = new ArrayList<>();
        for (String[] kv : pairs) {
            String leaf = kv[0].contains(".") ? kv[0].substring(kv[0].lastIndexOf('.') + 1) : kv[0];
            if (ID_KEY.matcher(leaf).matches() && !kv[1].isBlank() && !kv[1].contains("/") && kv[1].length() <= 200) out.add(kv[1]);
        }
        return out;
    }

    /** Expands the user's pattern. Without {@code {id}} it yields one URL; with it, one per id-like value. */
    public static List<String> fromTemplate(String template, String filename, String stem, List<String> ids) {
        List<String> out = new ArrayList<>();
        String t = template.trim().replace("{filename}", enc(filename)).replace("{stem}", enc(stem));
        if (t.contains("{id}")) {
            for (String id : ids) out.add(t.replace("{id}", enc(id)));
        } else {
            out.add(t);
        }
        return out;
    }

    private static String enc(String s) {
        return s == null ? "" : s.replace(" ", "%20");
    }

    /** "a.b.c" -> value for every scalar leaf of the JSON value (arrays use the parent key). */
    static void flatten(String prefix, Object v, List<String[]> out) {
        Map<String, Object> o = MiniJson.asObject(v);
        if (o != null) {
            for (Map.Entry<String, Object> e : o.entrySet()) flatten(prefix.isEmpty() ? e.getKey() : prefix + "." + e.getKey(), e.getValue(), out);
            return;
        }
        List<Object> l = MiniJson.asList(v);
        if (l != null) {
            for (Object x : l) flatten(prefix, x, out);
            return;
        }
        if (v != null && !(v instanceof Boolean)) out.add(new String[]{prefix, String.valueOf(v)});
    }

    static boolean urlish(String v) {
        if (v == null) return false;
        String s = v.trim();
        if (s.length() < 2 || s.length() > 2000 || s.contains(" ")) return false;
        String l = s.toLowerCase(Locale.ROOT);
        return l.startsWith("http://") || l.startsWith("https://") || (s.startsWith("/") && !s.startsWith("//")) || s.startsWith("//");
    }

    /** Paths/URLs in a page that end with the stored file name (adapted from UploadBreaker's locator). */
    public static List<String> byName(String body, String filename) {
        Set<String> out = new LinkedHashSet<>();
        if (body == null || filename == null || filename.isEmpty()) return new ArrayList<>();
        String b = body.replace("\\/", "/");
        int from = 0;
        while (out.size() < 20) {
            int i = b.indexOf(filename, from);
            if (i < 0) break;
            int start = Math.max(0, i - 300);
            Matcher m = URLISH.matcher(b.substring(start, i));
            String prefix = m.find() ? m.group(1) : "";
            String cand = prefix + filename;
            if (cand.contains("/")) out.add(cand);
            from = i + filename.length();
        }
        return new ArrayList<>(out);
    }

    private static void add(Set<String> out, String requestUrl, String path) {
        try {
            out.add(resolve(requestUrl, path));
        } catch (RuntimeException ignored) {
            // not a usable URL
        }
    }

    /** Resolves a located path against the upload request URL. */
    public static String resolve(String requestUrl, String path) {
        if (path.startsWith("http://") || path.startsWith("https://")) return path;
        java.net.URI base = java.net.URI.create(requestUrl.replace(" ", "%20"));
        String origin = base.getScheme() + "://" + base.getRawAuthority();
        if (path.startsWith("//")) return base.getScheme() + ":" + path;
        if (path.startsWith("/")) return origin + path;
        String p = base.getRawPath() == null || base.getRawPath().isEmpty() ? "/" : base.getRawPath();
        return origin + p.substring(0, p.lastIndexOf('/') + 1) + path;
    }
}
