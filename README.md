# CoCreate HTTP

`@cocreate/http` creates native HTTP and secure HTTP/2 servers and registers them by
port on the returned `server.http` registry. Each numeric property is the native
Node server instance; the consuming server owns listener startup and shutdown.

```js
server.http = await (await import('@cocreate/http')).default.init(server);
// When CoCreate TCP is disabled:
server.http[80].listen(80);
server.http[443].listen(443);
```

`server.http.createServer(port, secure)` creates and registers another native
server without listening. `secure` selects HTTP/2 with HTTP/1.1 compatibility;
plaintext HTTP redirects to the configured HTTPS port. Secure listeners enable
HTTP/1.1 WebSocket upgrades alongside HTTP/2 requests. ACME challenges, file requests,
webhooks and direct CoCreate API transport retain their existing handling.
Ports come from `server.config.get('ports')`, defaulting to HTTP 80 and HTTPS
443.

## HTTP/3

When `server.quic` is available, HTTP initializes an HTTP/3 listener at the
configured HTTPS port (default 443), adapts its Fetch-style request stream to
the existing file and CoCreate transport handlers, and sets `Alt-Svc` on
HTTPS responses while the QUIC listener is active. HTTP/3 can be disabled with
`http3.enabled: false`. Set `http3.address` and provider options through the
same config object. The QUIC provider owns the bound UDP socket; HTTP creates
the corresponding `server.udp[port]` registration without binding it.

The selected HTTP/3 backend currently accepts one certificate per listener.
HTTP obtains it through CoCreate TLS for `http3.host` or `server.host`, or uses
configured `certificateFile` and `privateKeyFile` paths. Per-organization SNI
certificate selection is not available through this backend yet.

## Development

Run `npm test` for the module tests and `npm run build` to create the Node.js
bundle.
