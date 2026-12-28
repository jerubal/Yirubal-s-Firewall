package netstitch.burp;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExtensionStatusTest {
    @Test
    void tracksLifecycleCountersPauseAndNoTokenState() {
        ExtensionStatus noToken = new ExtensionStatus("http://127.0.0.1:8765", false);
        assertEquals("NO TOKEN", noToken.snapshot().stateLabel());

        ExtensionStatus status = new ExtensionStatus("http://127.0.0.1:8765", true);
        assertEquals("OFFLINE", status.snapshot().stateLabel());

        status.recordOnline(2);
        status.recordAcked(1L, "https://api.lab.local:8443/", 200);
        status.recordFailed(2L, "http://10.0.0.5:8080/", "timeout");
        status.recordRedirect("app2.lab.local", 9443, "https://api.lab.local:8443/");
        status.recordSessionReplay("sso-a", "https://api.lab.local:8443/");

        ExtensionStatus.Snapshot snap = status.snapshot();
        assertEquals("CONNECTED", snap.stateLabel());
        assertEquals(2L, snap.leasedTotal());
        assertEquals(1L, snap.ackedTotal());
        assertEquals(1L, snap.failedTotal());
        assertEquals(1L, snap.redirectsObserved());
        assertEquals(1L, snap.sessionReplays());

        status.setPaused(true);
        assertTrue(status.isPaused());
        assertEquals("PAUSED", status.snapshot().stateLabel());

        status.recordOffline("ConnectException");
        status.setPaused(false);
        assertEquals("OFFLINE", status.snapshot().stateLabel());
    }

    @Test
    void boundsEventBufferAndNeverExposesSessionSecrets() {
        ExtensionStatus status = new ExtensionStatus("http://127.0.0.1:8765", true);
        SessionProfile profile = new SessionProfile(
                "sso-prod",
                List.of("https://app.example.com"),
                Map.of("Cookie", "sid=do-not-leak-value", "Authorization", "Bearer jwt-do-not-leak"));
        status.setSessionProfile(profile);

        String summary = status.snapshot().sessionSummary();
        assertTrue(summary.contains("sso-prod"));
        assertTrue(summary.contains("Cookie"));
        assertFalse(summary.contains("do-not-leak-value"));
        assertFalse(summary.contains("jwt-do-not-leak"));

        for (int i = 0; i < ExtensionStatus.MAX_EVENTS + 25; i++) {
            status.recordInfo("INFO", "event-" + i);
        }
        List<ExtensionStatus.EventEntry> events = status.snapshot().events();
        assertEquals(ExtensionStatus.MAX_EVENTS, events.size());
        assertEquals("event-" + (ExtensionStatus.MAX_EVENTS + 24), events.get(0).detail());

        status.clearEvents();
        assertTrue(status.snapshot().events().isEmpty());
    }
}
