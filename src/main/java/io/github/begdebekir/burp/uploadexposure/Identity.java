package io.github.begdebekir.burp.uploadexposure;

import burp.api.montoya.http.message.requests.HttpRequest;
import io.github.begdebekir.burp.common.Net;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.PatternSyntaxException;

/**
 * Another user's identity: a set of header overrides and optional regex rewrite rules that turn the owner's request
 * into that user's. Parsed from the identities text box (same format as WriteProof), where each identity may start
 * with a {@code [name]} line; lines without a {@code [name]} header belong to a single default identity called "other".
 */
public final class Identity {
    public final String name;
    public final List<String[]> headers;   // {name, value}
    public final List<String[]> rules;      // {regex, replacement}
    public final boolean unauth;            // strip auth headers instead of replacing them

    public Identity(String name, List<String[]> headers, List<String[]> rules, boolean unauth) {
        this.name = name;
        this.headers = headers;
        this.rules = rules;
        this.unauth = unauth;
    }

    /** Parse identities. A line {@code [name]} starts a new identity; {@code Header: value} adds a header override;
     *  {@code regex => replacement} adds a rewrite rule; blank lines and {@code #} comments are ignored. */
    public static List<Identity> parse(String text) {
        List<Identity> out = new ArrayList<>();
        String name = "other";
        List<String[]> headers = new ArrayList<>();
        List<String[]> rules = new ArrayList<>();
        boolean started = false;
        for (String raw : text.split("\r?\n")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.startsWith("[") && line.endsWith("]")) {
                if (started) out.add(new Identity(name, headers, rules, false));
                name = line.substring(1, line.length() - 1).trim();
                if (name.isEmpty()) name = "other";
                headers = new ArrayList<>();
                rules = new ArrayList<>();
                started = true;
                continue;
            }
            started = true;
            int arrow = line.indexOf("=>");
            if (arrow > 0 && line.indexOf(':') < 0) {
                rules.add(new String[]{line.substring(0, arrow).trim(), line.substring(arrow + 2).trim()});
                continue;
            }
            int colon = line.indexOf(':');
            if (colon > 0) headers.add(new String[]{line.substring(0, colon).trim(), line.substring(colon + 1).trim()});
        }
        if (started) out.add(new Identity(name, headers, rules, false));
        return out;
    }

    /** Apply this identity to the owner's request: replace the named headers and run the rewrite rules. */
    public HttpRequest apply(HttpRequest owner) {
        HttpRequest r = owner;
        for (String[] h : headers) r = Net.removeHeaderAll(r, h[0]).withAddedHeader(h[0], h[1]);
        if (!rules.isEmpty()) {
            String raw = r.toString();
            boolean changed = false;
            for (String[] rule : rules) {
                try {
                    String next = raw.replaceAll(rule[0], rule[1]);
                    if (!next.equals(raw)) { raw = next; changed = true; }
                } catch (PatternSyntaxException | IndexOutOfBoundsException ignored) {
                    // a bad rule is skipped; the caller logs it
                }
            }
            if (changed) r = HttpRequest.httpRequest(r.httpService(), raw);
        }
        return r;
    }

    /** Strip common auth-carrying headers to build an unauthenticated variant. */
    public static HttpRequest stripAuth(HttpRequest owner, String headerList) {
        HttpRequest r = owner;
        for (String name : headerList.split("\\s*,\\s*")) if (!name.isBlank()) r = Net.removeHeaderAll(r, name.trim());
        return r;
    }

    public static Identity anonymous() {
        return new Identity("unauthenticated", List.of(), List.of(), true);
    }

    /** The request this identity sends: auth headers stripped for the anonymous identity, overrides applied otherwise. */
    public HttpRequest request(HttpRequest owner, String stripList) {
        return unauth ? stripAuth(owner, stripList) : apply(owner);
    }
}
