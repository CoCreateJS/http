import assert from 'node:assert/strict';
import { connect as connectHttp2 } from 'node:http2';
import { request as httpsRequest } from 'node:https';
import { once } from 'node:events';
import test from 'node:test';
import { handleHttp3Request, default as httpModule } from '../src/index.js';
import { createSelfSignedCert } from '../../tls/src/index.js';

test('adapts HTTP/3 Fetch requests to the existing file handler response contract', async () => {
    const server = {
        files: {
            async send(request, response, context) {
                assert.equal(request.url, '/asset?size=small');
                assert.equal(request.method, 'GET');
                assert.equal(request.headers.host, 'example.test');
                assert.equal(context.pathname, '/asset');
                response.setHeader('Content-Type', 'text/plain');
                response.writeHead(202);
                response.end('served over HTTP/3');
            }
        }
    };
    const request = new Request('https://example.test/asset?size=small');
    const response = await handleHttp3Request(server, request);

    assert.equal(response.status, 202);
    assert.equal(response.headers.get('content-type'), 'text/plain');
    assert.equal(await response.text(), 'served over HTTP/3');
});

test('creates a secure HTTP/2 listener with HTTP/1 compatibility', { timeout: 10000 }, async t => {
    const { cert, key } = await createSelfSignedCert('localhost');
    let observedAuthority;
    const server = {
        config: { get: key => key === 'ports' ? { http: 8080, https: 0 } : undefined },
        tls: { createHttpsOptions: () => ({ cert, key }) },
        files: {
            async send(request, response) {
                observedAuthority = request.headers.host;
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
