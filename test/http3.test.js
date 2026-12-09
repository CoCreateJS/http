import assert from 'node:assert/strict';
import { connect as connectHttp2 } from 'node:http2';
import { request as httpsRequest } from 'node:https';
import { once } from 'node:events';
import test from 'node:test';
import { generateKeyPairSync } from 'node:crypto';
import { handleHttp3Request, default as httpModule } from '../src/index.js';
import { createSelfSignedCert } from '../../tls/src/index.js';

test('adapts native HTTP/3 request and response streams to the existing file handler', async () => {
    const responseHeaders = [];
    const responseChunks = [];
    const server = {
        files: {
            async send(request, response, context) {
                assert.equal(request.url, '/asset?size=small');
                assert.equal(request.method, 'POST');
                assert.equal(request.headers.host, 'example.test');
                assert.equal(context.pathname, '/asset');
                assert.equal(context.rawBody.toString(), 'request body');
                response.setHeader('Content-Type', 'text/plain');
                response.writeHead(202);
                response.write('streamed ');
                response.end('over HTTP/3');
            }
        }
    };
    const stream = {
        sendHeaders(headers, options) { responseHeaders.push({ headers, options }); },
        writer: {
            writeSync(chunk) { responseChunks.push(Buffer.from(chunk)); return true; },
            async end() {}
        },
        async *[Symbol.asyncIterator]() { yield [Buffer.from('request '), Buffer.from('body')]; },
        destroy(error) { throw error; }
    };
    await handleHttp3Request(server, stream, {
        ':method': 'POST',
        ':path': '/asset?size=small',
        ':scheme': 'https',
        ':authority': 'example.test',
        'content-type': 'text/plain'
    });

    assert.deepEqual(responseHeaders, [{
        headers: { ':status': '202', 'content-type': 'text/plain' },
        options: { terminal: false }
    }]);
    assert.equal(Buffer.concat(responseChunks).toString(), 'streamed over HTTP/3');
});

test('HTTP/3 requires explicit enablement and an available native QUIC runtime', async () => {
    const tls = await createSelfSignedCert('example.test');
    let certificateLookups = 0;
    let listenerCreations = 0;
    const server = {
        organizationId: 'org-1',
        host: 'example.test',
        shutdownHandlers: new Set(),
        config: { get: key => key === 'ports' ? { http: 8080, https: 8443 } : key === 'http3' ? {} : undefined },
        tls: {
            createHttpsOptions: () => ({ cert: tls.cert, key: tls.key }),
            async checkCertificate() { certificateLookups++; return {}; }
        },
        quic: { available: false, createServer() { listenerCreations++; } }
    };

    await httpModule.init(server);
    assert.equal(certificateLookups, 0);
    assert.equal(listenerCreations, 0);

    server.config.get = key => key === 'ports' ? { http: 8081, https: 8444 }
        : key === 'http3' ? { enabled: true, host: 'example.test' }
            : key === 'http3.enabled' ? true : undefined;
    await httpModule.init(server);
    assert.equal(certificateLookups, 0);
    assert.equal(listenerCreations, 0);
});

test('loads CoCreate TLS identities into native SNI contexts in memory', async () => {
    const tls = await createSelfSignedCert('example.test');
    const privateKey = generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' });
    let nativeOptions;
    let certificateLookups = 0;
    let refreshed;
    const config = { enabled: true, hosts: { 'example.test': 'org-1', 'api.example.test': 'org-2' } };
    const server = {
        organizationId: 'org-1',
        shutdownHandlers: new Set(),
        config: { get: key => key === 'ports' ? { http: 8080, https: 8443 }
            : key === 'http3' ? config
                : key === 'http3.enabled' ? true : undefined },
        tls: {
            createHttpsOptions: () => ({ cert: tls.cert, key: tls.key }),
            async checkCertificate(host, organizationId) {
                certificateLookups++;
                assert.equal(organizationId, host === 'example.test' ? 'org-1' : 'org-2');
                return { valid: true, key: privateKey, cert: 'PEM CERTIFICATE' };
            }
        },
        quic: {
            available: true,
            createServer(port, options) {
                assert.equal(port, 8443);
                nativeOptions = options;
                return { handle(handlers) { this.handlers = handlers; } };
            },
            refreshCertificate(host, identity) { refreshed = { host, identity }; }
        }
    };

    await httpModule.init(server);
    assert.equal(certificateLookups, 2);
    assert.equal(nativeOptions.sni['example.test'].keys[0].type, 'private');
    assert.equal(nativeOptions.sni['example.test'].certs[0].toString(), 'PEM CERTIFICATE');
    assert.equal(nativeOptions.sni['api.example.test'].port, 8443);
    await server.ingress.createServer('api.example.test');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(refreshed.host, 'api.example.test');
    assert.equal(refreshed.identity.cert.toString(), 'PEM CERTIFICATE');
});

test('creates a secure HTTP/2 listener with HTTP/1 compatibility', { timeout: 10000 }, async t => {
    const { cert, key } = await createSelfSignedCert('localhost');
    let observedAuthority;
    let observedAltSvc;
    const quic = { 0: { listening: false, port: 0 } };
    const server = {
        config: { get: key => key === 'ports' ? { http: 8080, https: 0 } : undefined },
        tls: { createHttpsOptions: () => ({ cert, key }) },
        quic,
        files: {
            async send(request, response) {
                observedAuthority = request.headers.host;
                observedAltSvc = response.getHeader('Alt-Svc');
                if (response.stream) {
                    response.setHeader('Connection', 'keep-alive');
                    response.setHeader('Transfer-Encoding', 'chunked');
                }
                response.writeHead(200, { 'Content-Type': 'text/plain' });
                response.end(`served ${request.url}`);
            }
        }
    };
    const listeners = await httpModule.init(server);
    const secure = listeners[0];
    secure.listen(0, '127.0.0.1');
    await once(secure, 'listening');
    t.after(() => new Promise(resolve => secure.close(resolve)));

    const session = connectHttp2(`https://localhost:${secure.address().port}`, { rejectUnauthorized: false });
    t.after(() => session.close());
    await once(session, 'remoteSettings');
    assert.equal(session.remoteSettings.enableConnectProtocol, false);
    const request = session.request({ ':path': '/asset?size=small' });
    const response = once(request, 'response');
    const chunks = [];
    request.on('data', chunk => chunks.push(chunk));
    const [headers] = await response;
    await once(request, 'end');
    assert.equal(headers[':status'], 200);
    assert.equal(Buffer.concat(chunks).toString(), 'served /asset?size=small');
    assert.equal(observedAuthority, `localhost:${secure.address().port}`);
    assert.equal(headers.connection, undefined);
    assert.equal(headers['transfer-encoding'], undefined);
    assert.equal(observedAltSvc, 'clear');

    quic[0].listening = true;
    quic[0].port = secure.address().port;
    const advertised = await new Promise((resolve, reject) => {
        httpsRequest({
            hostname: 'localhost', port: secure.address().port, path: '/alt-svc', rejectUnauthorized: false
        }, response => {
            response.resume();
            response.on('end', () => resolve(response.headers['alt-svc']));
        }).once('error', reject).end();
    });
    assert.equal(advertised, `h3=":${secure.address().port}"; ma=86400`);

    const legacyResponse = await new Promise((resolve, reject) => {
        const legacyRequest = httpsRequest({
            hostname: 'localhost', port: secure.address().port, path: '/http1', rejectUnauthorized: false
        }, response => {
            const legacyChunks = [];
            response.on('data', chunk => legacyChunks.push(chunk));
            response.on('end', () => resolve({ status: response.statusCode, body: Buffer.concat(legacyChunks).toString() }));
        });
        legacyRequest.once('error', reject);
        legacyRequest.end();
    });
    assert.deepEqual(legacyResponse, { status: 200, body: 'served /http1' });
});
