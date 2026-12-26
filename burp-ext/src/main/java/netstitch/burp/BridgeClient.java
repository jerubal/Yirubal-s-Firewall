package netstitch.burp;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zero-dependency JDK 17 HTTP/JSON client for the NetStitch localhost bridge (§5.2).
 */
public final class BridgeClient {
    private final String baseUrl;
    private final String bearerToken;
    private final HttpClient httpClient;

    public BridgeClient(String baseUrl, String bearerToken) {
        this.baseUrl = baseUrl.endsWith("/")
                ? baseUrl.substring(0, baseUrl.length() - 1)
                : baseUrl;
        this.bearerToken = bearerToken;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public List<HandoffItem> fetchPending(int limit) throws IOException, InterruptedException {
        int bounded = Math.max(1, Math.min(limit, 50));
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/pending?limit=" + bounded))
                .timeout(Duration.ofSeconds(5))
                .header("Authorization", "Bearer " + bearerToken)
                .GET()
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() != 200) {
            throw new IOException("GET /pending returned HTTP " + resp.statusCode());
        }
        return parsePendingItems(resp.body());
    }

    public void ack(List<Long> ids) throws IOException, InterruptedException {
        if (ids.isEmpty()) {
            return;
        }
        StringBuilder sb = new StringBuilder("{\"ids\":[");
        for (int i = 0; i < ids.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(ids.get(i));
        }
        sb.append("]}");
        postJson("/ack", sb.toString());
    }

    public void fail(long id, String reason) throws IOException, InterruptedException {
        String payload = "{\"items\":[{\"id\":" + id + ",\"reason\":\"" + jsonEscape(reason) + "\"}]}";
        postJson("/fail", payload);
    }

    public void observe(String host, int port, String source, String viaUrl)
            throws IOException, InterruptedException {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"host\":\"").append(jsonEscape(host)).append("\",");
        sb.append("\"ports\":[").append(port).append("],");
        sb.append("\"source\":\"").append(jsonEscape(source)).append("\"");
        if (viaUrl != null && !viaUrl.isEmpty()) {
            sb.append(",\"via_url\":\"").append(jsonEscape(viaUrl)).append("\"");
        }
        sb.append("}");
        postJson("/observe", sb.toString());
    }

    private void postJson(String path, String jsonBody) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + path))
                .timeout(Duration.ofSeconds(5))
                .header("Authorization", "Bearer " + bearerToken)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .build();
        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IOException("POST " + path + " returned HTTP " + resp.statusCode());
        }
    }

    static List<HandoffItem> parsePendingItems(String json) {
        List<HandoffItem> items = new ArrayList<>();
        int itemsIdx = json.indexOf("\"items\"");
        if (itemsIdx < 0) {
            return items;
        }
        int arrayStart = json.indexOf('[', itemsIdx);
        if (arrayStart < 0) {
            return items;
        }
        int arrayEnd = findMatchingDelimiter(json, arrayStart, '[', ']');
        if (arrayEnd < 0) {
            return items;
        }
        int pos = arrayStart + 1;
        while (pos < arrayEnd) {
            int objStart = findNextUnquoted(json, pos, arrayEnd, '{');
            if (objStart < 0) {
                break;
            }
            int objEnd = findMatchingDelimiter(json, objStart, '{', '}');
            if (objEnd < 0 || objEnd > arrayEnd) {
                break;
            }
            String obj = json.substring(objStart + 1, objEnd);
            pos = objEnd + 1;

            Long id = extractLong(obj, "id");
            Long portId = extractLong(obj, "port_id");
            String url = extractString(obj, "url");
            if (id == null || portId == null || url == null) {
                continue;
            }
            String vhost = extractString(obj, "vhost");
            String scheme = extractString(obj, "scheme");
            String originScope = extractString(obj, "origin_scope");
            items.add(new HandoffItem(id, portId, url, vhost, scheme, originScope));
        }
        return items;
    }

    private static int findNextUnquoted(String s, int from, int end, char target) {
        boolean inString = false;
        boolean escaped = false;
        for (int i = from; i < end; i++) {
            char c = s.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                }
            } else {
                if (c == '"') {
                    inString = true;
                } else if (c == target) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static int findMatchingDelimiter(String s, int start, char open, char close) {
        int depth = 0;
        boolean inString = false;
        boolean escaped = false;
        for (int i = start; i < s.length(); i++) {
            char c = s.charAt(i);
            if (inString) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inString = false;
                }
            } else {
                if (c == '"') {
                    inString = true;
                } else if (c == open) {
                    depth++;
                } else if (c == close) {
                    depth--;
                    if (depth == 0) {
                        return i;
                    }
                }
            }
        }
        return -1;
    }

    private static Long extractLong(String obj, String field) {
        Pattern p = Pattern.compile("\"" + Pattern.quote(field) + "\"\\s*:\\s*(-?\\d+)");
        Matcher m = p.matcher(obj);
        if (!m.find()) {
            return null;
        }
        try {
            return Long.parseLong(m.group(1));
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static String extractString(String obj, String field) {
        Pattern p = Pattern.compile(
                "\"" + Pattern.quote(field) + "\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        Matcher m = p.matcher(obj);
        if (!m.find()) {
            return null;
        }
        return jsonUnescape(m.group(1));
    }

    static String jsonEscape(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> sb.append("\\\\");
                case '"' -> sb.append("\\\"");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    static String jsonUnescape(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                switch (next) {
                    case '\\' -> sb.append('\\');
                    case '"' -> sb.append('"');
                    case '/' -> sb.append('/');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'u' -> {
                        if (i + 4 < s.length()) {
                            String hex = s.substring(i + 1, i + 5);
                            try {
                                sb.append((char) Integer.parseInt(hex, 16));
                                i += 4;
                            } catch (NumberFormatException ignored) {
                                sb.append("\\u").append(hex);
                                i += 4;
                            }
                        }
                    }
                    default -> sb.append(next);
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}
