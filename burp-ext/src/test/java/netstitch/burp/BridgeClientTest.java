package netstitch.burp;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BridgeClientTest {
    @Test
    void parsesIpv4Ipv6AndEscapedPendingItems() {
        String json = """
                {
                  "lease_seconds": 60,
                  "items": [
                    {
                      "id": 1,
                      "port_id": 10,
                      "url": "https://[2001:db8::5]:443/",
                      "vhost": "api.lab.local",
                      "scheme": "https",
                      "origin_scope": "https://api.lab.local/"
                    },
                    {
                      "id": 2,
                      "port_id": 11,
                      "url": "http://10.0.0.10:8080/a\\"b",
                      "vhost": "",
                      "scheme": "http",
                      "origin_scope": "http://10.0.0.10:8080/"
                    }
                  ]
                }
                """;
        List<HandoffItem> items = BridgeClient.parsePendingItems(json);
        assertEquals(2, items.size());

        assertEquals(1L, items.get(0).id);
        assertEquals("https://[2001:db8::5]:443/", items.get(0).url);
        assertEquals("api.lab.local", items.get(0).vhost);

        assertEquals(2L, items.get(1).id);
        assertEquals("http://10.0.0.10:8080/a\"b", items.get(1).url);
        assertEquals("", items.get(1).vhost);
    }

    @Test
    void handlesEmptyAndMalformedJsonGracefully() {
        assertTrue(BridgeClient.parsePendingItems("{}").isEmpty());
        assertTrue(BridgeClient.parsePendingItems("{\"items\":[{\"id\":1}]}").isEmpty());
        assertTrue(BridgeClient.parsePendingItems("{\"items\":[").isEmpty());
    }

    @Test
    void escapesAndUnescapesJsonRoundTrip() {
        String raw = "line1\n\"quoted\"\\slash\t\u0007";
        String escaped = BridgeClient.jsonEscape(raw);
        assertEquals(raw, BridgeClient.jsonUnescape(escaped));
    }
}
