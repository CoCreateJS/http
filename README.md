# CoCreate HTTP

`@cocreate/http` creates native HTTP and HTTPS servers and registers them by
port on the returned `server.http` registry. Each numeric property is the native
Node server instance; the consuming server owns listener startup and shutdown.

```js
server.http = await (await import('@cocreate/http')).default.init(server);
// When CoCreate TCP is disabled:
server.http[80].listen(80);
server.http[443].listen(443);
```

`server.http.createServer(port, secure)` creates and registers another native
server without listening. `secure` selects `node:https`; plaintext HTTP
redirects to the configured HTTPS port. ACME challenges, file requests,
webhooks and direct CoCreate API transport retain their existing handling.
Ports come from `server.config.get('ports')`, defaulting to HTTP 80 and HTTPS
443.
