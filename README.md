# CoCreate HTTP

`@cocreate/http` creates the native HTTP and HTTPS application servers used by
CoCreate. The consuming server assigns the returned instances and owns their
listener lifecycle.

```js
const { http, https } = await (await import('@cocreate/http')).default.init(server);
server.http = http;
server.https = https;
```

The module preserves CoCreate request routing, HTTPS redirect behavior, OAuth
and webhook handling, file delivery, authorization, and CoCreate POST transport.
The HTTPS redirect uses `server.config.get('ports').https`, defaulting to `443`.
