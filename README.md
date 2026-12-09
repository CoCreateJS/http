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

HTTP/3 is opt-in through `http3.enabled: true`. When the optional native
`node:quic` API is available, HTTP adapts its request headers and stream body to
the same authorization, file routing, CoCreate transport, and response
handling used by HTTP/1.1 and HTTP/2. Native QUIC owns its UDP socket, so HTTP
does not bind a CoCreate UDP socket for it. TCP and UDP listeners can share the
configured HTTPS port number.

Node.js must be built with QUIC and started with `--experimental-quic`. If the
runtime lacks that feature or the activation flag, HTTP/1.1 and HTTP/2 continue
normally, HTTP/3 is not initialized, and responses do not advertise it. An
HTTP/3 listener failure is logged without stopping the TCP listeners.

Certificates are retrieved from CoCreate TLS and passed to Node in memory.
Configure `http3.host` for a single host or `http3.hosts` as a map from SNI
hostname to organization UUID or an object with `organizationId` and an optional
`certificateHost` for shared certificates. Renewal refreshes all contexts using
that certificate through a bounded QUIC restart. HTTPS advertises HTTP/3 while
the UDP listener is operational and the configured origin and certificate cover
the requested authority. CoCreate disables TLS 0-RTT and rejects HTTP/3 requests
marked as early data before application dispatch.

Node implements HTTP/3 framing and QPACK. CoCreate handles application
semantics. Node does not implement server push or higher-level routing, and its
extended CONNECT setting does not provide a WebSocket/WebTransport adapter;
the existing WebSocket upgrade path remains on TCP.

## Development

Run `npm test` for the module tests and `npm run build` to create the Node.js
bundle.
