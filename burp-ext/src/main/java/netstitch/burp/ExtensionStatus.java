package netstitch.burp;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.List;

/**
 * Thread-safe, secret-free status & bounded event buffer backing the Burp UI tab.
 *
 * <p>Invariant I-4: this class never stores bearer tokens, cookies, or auth header values.
 */
public final class ExtensionStatus {
    public static final int MAX_EVENTS = 100;

    public record EventEntry(String timestampUtc, String kind, String detail) {}

    public record Snapshot(
            String bridgeUrl,
            String stateLabel,
            boolean paused,
            String lastPollUtc,
            String lastError,
            long leasedTotal,
            long ackedTotal,
            long failedTotal,
            long redirectsObserved,
            long sessionReplays,
            String sessionSummary,
            List<EventEntry> events) {}

    private final String bridgeUrl;
    private boolean connected;
    private boolean paused;
    private boolean tokenConfigured;
    private String lastPollUtc = "never";
    private String lastError;
    private long leasedTotal;
    private long ackedTotal;
    private long failedTotal;
    private long redirectsObserved;
    private long sessionReplays;
    private String sessionSummary = "None loaded";
    private final Deque<EventEntry> events = new ArrayDeque<>();

    public ExtensionStatus(String bridgeUrl, boolean tokenConfigured) {
        this.bridgeUrl = bridgeUrl == null ? "" : bridgeUrl;
        this.tokenConfigured = tokenConfigured;
    }

    public synchronized void setPaused(boolean paused) {
        this.paused = paused;
        addEventLocked(paused ? "PAUSED" : "RESUMED", paused ? "Polling paused by operator" : "Polling resumed by operator");
    }

    public synchronized boolean isPaused() {
        return paused;
    }

    public synchronized void setSessionProfile(SessionProfile profile) {
        this.sessionSummary = formatSessionSummary(profile);
        if (profile == null) {
            addEventLocked("SESSION", "Cleared active session profile");
        } else {
            addEventLocked("SESSION", "Loaded " + this.sessionSummary);
        }
    }

    public synchronized void recordOnline(int leasedCount) {
        this.connected = true;
        this.lastError = null;
        this.lastPollUtc = nowUtc();
        if (leasedCount > 0) {
            this.leasedTotal += leasedCount;
            addEventLocked("LEASE", "Leased " + leasedCount + " pending handoff(s)");
        }
    }

    public synchronized void recordOffline(String errorLabel) {
        boolean wasConnected = this.connected;
        this.connected = false;
        this.lastPollUtc = nowUtc();
        this.lastError = errorLabel == null ? "unreachable" : errorLabel;
        if (wasConnected || this.events.isEmpty()) {
            addEventLocked("OFFLINE", "Bridge unreachable (" + this.lastError + ")");
        }
    }

    public synchronized void recordAcked(long id, String url, int statusCode) {
        this.ackedTotal++;
        addEventLocked("ACK", url + " -> HTTP " + statusCode + " (#" + id + ")");
    }

    public synchronized void recordFailed(long id, String url, String reason) {
        this.failedTotal++;
        addEventLocked("FAIL", url + " (#" + id + "): " + (reason == null ? "unknown" : reason));
    }

    public synchronized void recordRedirect(String host, int port, String viaUrl) {
        this.redirectsObserved++;
        addEventLocked("REDIRECT", "Observed " + host + ":" + port + " via " + viaUrl);
    }

    public synchronized void recordSessionReplay(String profileName, String scopeTarget) {
        this.sessionReplays++;
        addEventLocked("SESSION_REPLAY", "Applied profile '" + profileName + "' to " + scopeTarget);
    }

    public synchronized void recordInfo(String kind, String detail) {
        addEventLocked(kind, detail);
    }

    public synchronized void clearEvents() {
        this.events.clear();
    }

    public synchronized Snapshot snapshot() {
        String label;
        if (!tokenConfigured) {
            label = "NO TOKEN";
        } else if (paused) {
            label = "PAUSED";
        } else if (connected) {
            label = "CONNECTED";
        } else {
            label = "OFFLINE";
        }
        return new Snapshot(
                bridgeUrl,
                label,
                paused,
                lastPollUtc,
                lastError,
                leasedTotal,
                ackedTotal,
                failedTotal,
                redirectsObserved,
                sessionReplays,
                sessionSummary,
                Collections.unmodifiableList(new ArrayList<>(events)));
    }

    static String formatSessionSummary(SessionProfile profile) {
        if (profile == null) {
            return "None loaded";
        }
        // Metadata only — NEVER expose header values (Invariant I-4).
        return profile.name
                + " | scope=" + profile.originScope
                + " | headers=" + profile.headers().keySet();
    }

    private void addEventLocked(String kind, String detail) {
        events.addFirst(new EventEntry(nowUtc(), kind, detail == null ? "" : detail));
        while (events.size() > MAX_EVENTS) {
            events.removeLast();
        }
    }

    private static String nowUtc() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
    }
}
