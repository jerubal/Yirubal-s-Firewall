package netstitch.burp;

/**
 * Immutable handoff item leased from GET /pending (SRS v0.4 §5.2).
 */
public final class HandoffItem {
    public final long id;
    public final long portId;
    public final String url;
    public final String vhost;
    public final String scheme;
    public final String originScope;

    public HandoffItem(
            long id,
            long portId,
            String url,
            String vhost,
            String scheme,
            String originScope) {
        this.id = id;
        this.portId = portId;
        this.url = url;
        this.vhost = vhost == null ? "" : vhost;
        this.scheme = scheme == null ? "http" : scheme;
        this.originScope = originScope == null ? url : originScope;
    }
}
