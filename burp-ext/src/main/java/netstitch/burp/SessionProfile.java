package netstitch.burp;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Origin-scoped named auth profile ("master request") for FR-9 session-aware handoff.
 *
 * <p>Headers are kept in memory only and never included in toString()/logs (Invariant I-4).
 */
public final class SessionProfile {
    private static final Pattern LOGIN_REDIRECT_PATTERN = Pattern.compile(
            "(?i)(/login|/signin|/sign-in|/auth|/sso|/oauth|/saml|login=|return_?to=)");

    public final String name;
    public final List<String> originScope;
    private final Map<String, String> headers;

    public SessionProfile(String name, List<String> originScope, Map<String, String> headers) {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("SessionProfile name must not be empty");
        }
        if (originScope == null || originScope.isEmpty()) {
            throw new IllegalArgumentException("SessionProfile requires a non-empty origin_scope");
        }
        if (headers == null || headers.isEmpty()) {
            throw new IllegalArgumentException("SessionProfile requires at least one auth header");
        }
        this.name = name.trim();
        List<String> normalized = new ArrayList<>();
        for (String rule : originScope) {
            if (rule != null && !rule.isBlank()) {
                normalized.add(normalizeRule(rule.trim()));
            }
        }
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException("SessionProfile requires a non-empty origin_scope");
        }
        this.originScope = Collections.unmodifiableList(normalized);
        this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(headers));
    }

    public Map<String, String> headers() {
        return headers;
    }

    @Override
    public String toString() {
        return "SessionProfile{name='" + name + "', originScope=" + originScope
                + ", headerNames=" + headers.keySet() + "}";
    }

    public boolean matchesUrl(String targetUrl) {
        URI uri;
        try {
            uri = URI.create(targetUrl.trim());
        } catch (IllegalArgumentException ex) {
            return false;
        }
        String scheme = uri.getScheme();
        String host = uri.getHost();
        if (scheme == null || host == null) {
            return false;
        }
        String lowerScheme = scheme.toLowerCase(Locale.ROOT);
        if (!"http".equals(lowerScheme) && !"https".equals(lowerScheme)) {
            return false;
        }
        String cleanHost = stripTrailingDot(host.toLowerCase(Locale.ROOT));
        String targetOrigin = formatOrigin(lowerScheme, cleanHost, uri.getPort());

        for (String rule : originScope) {
            if (rule.contains("://")) {
                if (targetOrigin.equals(rule)) {
                    return true;
                }
            } else if (rule.startsWith("*.")) {
                String suffix = rule.substring(2);
                String unbracketed = unbracket(cleanHost);
                if (unbracketed.endsWith("." + suffix) && unbracketed.length() > suffix.length() + 1) {
                    return true;
                }
            } else {
                if (unbracket(cleanHost).equals(unbracket(rule))) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean shouldReplay(int statusCode, String locationHeader) {
        if (statusCode == 401) {
            return true;
        }
        if ((statusCode == 301 || statusCode == 302 || statusCode == 303
                || statusCode == 307 || statusCode == 308)
                && locationHeader != null && !locationHeader.isBlank()) {
            return LOGIN_REDIRECT_PATTERN.matcher(locationHeader).find();
        }
        return false;
    }

    public static SessionProfile loadFromFile(Path path) throws IOException {
        String json = Files.readString(path, StandardCharsets.UTF_8);
        return fromJson(json);
    }

    public static SessionProfile fromJson(String json) {
        String name = extractStringField(json, "name");
        List<String> scope = extractStringArray(json, "origin_scope");
        Map<String, String> headers = extractStringMap(json, "headers");
        return new SessionProfile(name, scope, headers);
    }

    private static String normalizeRule(String raw) {
        if (raw.contains("://")) {
            URI uri = URI.create(raw);
            if (uri.getScheme() == null || uri.getHost() == null) {
                throw new IllegalArgumentException("Invalid origin_scope URI: " + raw);
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            if (!"http".equals(scheme) && !"https".equals(scheme)) {
                throw new IllegalArgumentException("Unsupported origin_scope scheme: " + scheme);
            }
            String host = stripTrailingDot(uri.getHost().toLowerCase(Locale.ROOT));
            return formatOrigin(scheme, host, uri.getPort());
        }
        return stripTrailingDot(raw.toLowerCase(Locale.ROOT));
    }

    private static String formatOrigin(String scheme, String host, int port) {
        String hostDisplay = (host.contains(":") && !host.startsWith("[")) ? "[" + host + "]" : host;
        int defaultPort = "https".equals(scheme) ? 443 : 80;
        if (port > 0 && port != defaultPort) {
            return scheme + "://" + hostDisplay + ":" + port + "/";
        }
        return scheme + "://" + hostDisplay + "/";
    }

    private static String stripTrailingDot(String host) {
        String out = host;
        while (out.endsWith(".")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    private static String unbracket(String host) {
        if (host.startsWith("[") && host.endsWith("]")) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private static String extractStringField(String json, String field) {
        Pattern p = Pattern.compile(
                "\"" + Pattern.quote(field) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        Matcher m = p.matcher(json);
        return m.find() ? BridgeClient.jsonUnescape(m.group(1)) : null;
    }

    private static List<String> extractStringArray(String json, String field) {
        List<String> values = new ArrayList<>();
        Pattern keyPattern = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\\[");
        Matcher keyMatcher = keyPattern.matcher(json);
        if (!keyMatcher.find()) {
            return values;
        }
        int start = keyMatcher.end() - 1;
        int end = BridgeClient.findMatchingDelimiter(json, start, '[', ']');
        if (end < 0) {
            return values;
        }
        String slice = json.substring(start + 1, end);
        Matcher strMatcher = Pattern.compile("\"((?:\\\\.|[^\"\\\\])*)\"").matcher(slice);
        while (strMatcher.find()) {
            values.add(BridgeClient.jsonUnescape(strMatcher.group(1)));
        }
        return values;
    }

    private static Map<String, String> extractStringMap(String json, String field) {
        Map<String, String> map = new LinkedHashMap<>();
        Pattern keyPattern = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*\\{");
        Matcher keyMatcher = keyPattern.matcher(json);
        if (!keyMatcher.find()) {
            return map;
        }
        int start = keyMatcher.end() - 1;
        int end = BridgeClient.findMatchingDelimiter(json, start, '{', '}');
        if (end < 0) {
            return map;
        }
        String slice = json.substring(start + 1, end);
        Matcher pairMatcher = Pattern.compile(
                "\"((?:\\\\.|[^\"\\\\])*)\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"").matcher(slice);
        while (pairMatcher.find()) {
            map.put(
                    BridgeClient.jsonUnescape(pairMatcher.group(1)),
                    BridgeClient.jsonUnescape(pairMatcher.group(2)));
        }
        return map;
    }
}
