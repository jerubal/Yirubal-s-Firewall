package netstitch.burp;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SessionProfileTest {
    @Test
    void enforcesOriginScopeAndRedactsToString() {
        String json = """
                {
                  "name": "sso-a",
                  "origin_scope": [
                    "https://app1.example.com:8443",
                    "https://app2.example.com:443",
                    "*.sso.example.com"
                  ],
                  "headers": {
                    "Cookie": "sid=super-secret-cookie",
                    "Authorization": "Bearer super-secret-jwt"
                  }
                }
                """;
        SessionProfile profile = SessionProfile.fromJson(json);
        assertEquals("sso-a", profile.name);
        assertFalse(profile.toString().contains("super-secret-cookie"));
        assertFalse(profile.toString().contains("super-secret-jwt"));

        assertTrue(profile.matchesUrl("https://app1.example.com:8443/dashboard"));
        assertTrue(profile.matchesUrl("https://app2.example.com/api"));
        assertTrue(profile.matchesUrl("https://portal.sso.example.com/me"));

        // Must never match wrong port, apex of wildcard, or unrelated host.
        assertFalse(profile.matchesUrl("https://app1.example.com:9090/dashboard"));
        assertFalse(profile.matchesUrl("https://sso.example.com/"));
        assertFalse(profile.matchesUrl("https://other.example.org/"));
    }

    @Test
    void triggersOnlyOn401OrLoginRedirect() {
        assertTrue(SessionProfile.shouldReplay(401, null));
        assertTrue(SessionProfile.shouldReplay(302, "/login?next=/home"));
        assertTrue(SessionProfile.shouldReplay(307, "https://sso.example.com/oauth/authorize"));
        assertFalse(SessionProfile.shouldReplay(200, null));
        assertFalse(SessionProfile.shouldReplay(302, "/docs"));
        assertFalse(SessionProfile.shouldReplay(302, null));
    }

    @Test
    void rejectsEmptyScopeOrHeaders() {
        assertThrows(IllegalArgumentException.class, () ->
                SessionProfile.fromJson("{\"name\":\"x\",\"origin_scope\":[],\"headers\":{\"Cookie\":\"a=b\"}}"));
        assertThrows(IllegalArgumentException.class, () ->
                SessionProfile.fromJson("{\"name\":\"x\",\"origin_scope\":[\"https://a.example\"],\"headers\":{}}"));
        assertThrows(IllegalArgumentException.class, () ->
                SessionProfile.fromJson("{\"name\":\"x\",\"origin_scope\":[\"http://\"],\"headers\":{\"Cookie\":\"a=b\"}}"));
        assertThrows(IllegalArgumentException.class, () ->
                SessionProfile.fromJson("{\"name\":\"x\",\"origin_scope\":[\"ftp://a.example\"],\"headers\":{\"Cookie\":\"a=b\"}}"));
    }
}
