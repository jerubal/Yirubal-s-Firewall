package netstitch.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * NetStitch Montoya API (2023.1) consumer extension (FR-7, C3, C5).
 */
public final class NetStitchExtension implements BurpExtension {
    private static final long POLL_INTERVAL_SECONDS = 5L;
    private static final int BATCH_LIMIT = 50;

    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicBoolean bridgeOfflineLogged = new AtomicBoolean(false);
    private ScheduledExecutorService scheduler;
    private MontoyaApi api;
    private BridgeClient bridge;
    private SessionProfile sessionProfile;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("NetStitch Bridge Consumer");

        String bridgeUrl = setting("netstitch.bridge.url", "NETSTITCH_BRIDGE_URL", "http://127.0.0.1:8765");
        String token = loadToken();
        if (token == null || token.isEmpty()) {
            api.logging().logToError(
                    "NetStitch: no bearer token found. Set NETSTITCH_TOKEN or NETSTITCH_TOKEN_FILE.");
            return;
        }
        this.bridge = new BridgeClient(bridgeUrl, token);
        this.sessionProfile = loadSessionProfile();
        if (this.sessionProfile != null) {
            api.logging().logToOutput("NetStitch loaded origin-scoped session profile: " + this.sessionProfile);
        }

        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "netstitch-bridge-poller");
            t.setDaemon(true);
            return t;
        });

        this.scheduler.scheduleWithFixedDelay(
                this::pollOnce,
                0L,
                POLL_INTERVAL_SECONDS,
                TimeUnit.SECONDS);

        api.extension().registerUnloadingHandler(this::shutdown);
        api.logging().logToOutput("NetStitch extension initialized; polling " + bridgeUrl);
    }

    private void pollOnce() {
        if (!running.get()) {
            return;
        }
        List<HandoffItem> items;
        try {
            items = bridge.fetchPending(BATCH_LIMIT);
            if (bridgeOfflineLogged.getAndSet(false)) {
                api.logging().logToOutput("NetStitch bridge connection restored; draining backlog.");
            }
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
                return;
            }
            if (!bridgeOfflineLogged.getAndSet(true)) {
                api.logging().logToOutput("NetStitch bridge unreachable; retrying silently.");
            }
            return;
        }

        List<Long> ackIds = new ArrayList<>();
        for (HandoffItem item : items) {
            if (!running.get()) {
                break;
            }
            try {
                api.scope().includeInScope(item.originScope);

                HttpRequest req = HttpRequest.httpRequestFromUrl(item.url);
                if (!item.vhost.isEmpty()) {
                    req = req.withUpdatedHeader("Host", item.vhost);
                }

                // Single-hop Montoya sendRequest (appears in Logger; does not auto-follow 3xx).
                HttpRequestResponse rr = api.http().sendRequest(req);
                if (rr != null && rr.response() != null) {
                    api.siteMap().add(rr);
                    maybeReplayWithSession(item, req, rr);
                    reportRedirectIfPresent(item, rr);
                    ackIds.add(item.id);
                } else {
                    safeFail(item.id, "no_response");
                }
            } catch (Exception ex) {
                safeFail(item.id, ex.getClass().getSimpleName() + ": " + ex.getMessage());
            }
        }

        if (!ackIds.isEmpty()) {
            try {
                bridge.ack(ackIds);
            } catch (IOException | InterruptedException ex) {
                if (ex instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                // Lease timeout guarantees unacked items return to pending on recovery.
            }
        }
    }

    private void maybeReplayWithSession(HandoffItem item, HttpRequest baseReq, HttpRequestResponse rr) {
        if (sessionProfile == null) {
            return;
        }
        int status = rr.response().statusCode();
        String location = findHeaderValue(rr, "Location");
        if (!SessionProfile.shouldReplay(status, location)) {
            return;
        }
        String scopeTarget = item.vhost.isEmpty() ? item.url : item.originScope;
        if (!sessionProfile.matchesUrl(scopeTarget)) {
            return;
        }
        HttpRequest authed = baseReq;
        for (java.util.Map.Entry<String, String> entry : sessionProfile.headers().entrySet()) {
            authed = authed.withUpdatedHeader(entry.getKey(), entry.getValue());
        }
        HttpRequestResponse authedRr = api.http().sendRequest(authed);
        if (authedRr != null && authedRr.response() != null) {
            api.siteMap().add(authedRr);
            api.logging().logToOutput(
                    "NetStitch replayed session profile '" + sessionProfile.name + "' for " + scopeTarget);
        }
    }

    private static String findHeaderValue(HttpRequestResponse rr, String name) {
        for (HttpHeader header : rr.response().headers()) {
            if (name.equalsIgnoreCase(header.name())) {
                return header.value();
            }
        }
        return null;
    }

    private void reportRedirectIfPresent(HandoffItem item, HttpRequestResponse rr) {
        int status = rr.response().statusCode();
        if (status < 300 || status >= 400) {
            return;
        }
        String location = findHeaderValue(rr, "Location");
        if (location == null || location.isBlank()) {
            return;
        }
        try {
            URI resolved = URI.create(item.url).resolve(location.trim());
            String host = resolved.getHost();
            if (host == null || host.isBlank()) {
                return;
            }
            int port = resolved.getPort();
            if (port < 1) {
                port = "https".equalsIgnoreCase(resolved.getScheme()) ? 443 : 80;
            }
            bridge.observe(host, port, "redirect", item.url);
        } catch (IllegalArgumentException | IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void safeFail(long id, String reason) {
        try {
            bridge.fail(id, reason == null ? "unknown" : reason);
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private void shutdown() {
        running.set(false);
        if (scheduler != null) {
            scheduler.shutdownNow();
            try {
                scheduler.awaitTermination(1500L, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }
        api.logging().logToOutput("NetStitch poller stopped.");
    }

    private static String setting(String prop, String env, String fallback) {
        String p = System.getProperty(prop);
        if (p != null && !p.isBlank()) {
            return p.trim();
        }
        String e = System.getenv(env);
        if (e != null && !e.isBlank()) {
            return e.trim();
        }
        return fallback;
    }

    private static String loadToken() {
        String direct = setting("netstitch.token", "NETSTITCH_TOKEN", "");
        if (!direct.isEmpty()) {
            return direct;
        }
        String tokenFile = setting("netstitch.token.file", "NETSTITCH_TOKEN_FILE", "netstitch.bridge.token");
        try {
            Path path = Path.of(tokenFile);
            if (Files.exists(path)) {
                return Files.readString(path, StandardCharsets.UTF_8).trim();
            }
        } catch (IOException ignored) {
            return null;
        }
        return null;
    }

    private SessionProfile loadSessionProfile() {
        String sessionFile = setting("netstitch.session.file", "NETSTITCH_SESSION_FILE", "");
        if (sessionFile.isEmpty()) {
            return null;
        }
        try {
            Path path = Path.of(sessionFile);
            if (!Files.exists(path)) {
                api.logging().logToError("NetStitch session file not found: " + sessionFile);
                return null;
            }
            return SessionProfile.loadFromFile(path);
        } catch (IOException | RuntimeException ex) {
            api.logging().logToError(
                    "NetStitch failed to load session profile: " + ex.getClass().getSimpleName());
            return null;
        }
    }
}
