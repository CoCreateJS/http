import assert from 'node:assert/strict';
import { connect as connectHttp2 } from 'node:http2';
import { request as httpsRequest } from 'node:https';
import { once } from 'node:events';
import test from 'node:test';
import { handleHttp3Request, default as httpModule } from '../src/index.js';
import { createSelfSignedCert } from '../../tls/src/index.js';

test('adapts native HTTP/3 request and response streams to the existing file handler', async () => {
    const responseHeaders = [];
    const responseChunks = [];
    const server = {
        files: {
            async send(request, response, requestUrl) {
                assert.equal(request.url, '/asset?size=small');
                assert.equal(request.method, 'POST');
                assert.equal(request.headers.host, 'example.test');
                assert.ok(requestUrl instanceof URL);
                assert.equal(requestUrl.pathname, '/asset');
                assert.equal(requestUrl.searchParams.get('size'), 'small');
                assert.equal(request.rawBody.toString(), 'request body');
                response.setHeader('Content-Type', 'text/plain');
                response.writeHead(202);
                response.write('streamed ');
                response.end('over HTTP/3');
            }
        }
    };
    const stream = {
        sendHeaders(headers, options) { responseHeaders.push({ headers: { ...headers }, options }); },
        writer: {
            async write(chunk) { responseChunks.push(Buffer.from(chunk)); },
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
        on() {}, off() {}, isWorker: true, isPrimary: true,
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
    const shared = await createSelfSignedCert('*.example.test');
    let nativeOptions;
    let certificateLookups = 0;
    let refreshed;
    const config = { enabled: true, hosts: {
        'example.test': 'org-1',
        'api.example.test': { organizationId: 'org-2', certificateHost: 'cert.example.test', authoritative: false },
        '*.example.test': { organizationId: 'org-2', certificateHost: 'cert.example.test' }
    } };
    const server = {
        on() {}, off() {}, isWorker: true, isPrimary: true,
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
                return { valid: true, ...(host === 'example.test' ? tls : shared), domain: host };
            }
        },
        quic: {
            available: true,
            createServer(port, options) {
                assert.equal(port, 8443);
                nativeOptions = options;
                return { handle(handlers) { this.handlers = handlers; } };
            },
            refreshCertificate(host, identity) { refreshed = { host, identity }; return true; }
        }
    };

    await httpModule.init(server);
    assert.equal(certificateLookups, 2);
    assert.equal(nativeOptions.sni['example.test'].keys[0].type, 'private');
    assert.equal(nativeOptions.sni['example.test'].certs[0].toString(), tls.cert);
    assert.equal(nativeOptions.sni['api.example.test'].authoritative, false);
    assert.equal(nativeOptions.sni['*'].certs[0], nativeOptions.sni['api.example.test'].certs[0]);
    assert.equal(nativeOptions.sni['api.example.test'].port, 8443);
    await server.ingress.createServer('cert.example.test');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(refreshed.host, 'cert.example.test');
    assert.equal(refreshed.identity.cert.toString(), shared.cert);
    assert.equal(certificateLookups, 3);
});

test('creates a secure HTTP/2 listener with HTTP/1 compatibility', { timeout: 10000 }, async t => {
    const { cert, key } = await createSelfSignedCert('localhost');
    let observedAuthority;
    let observedAltSvc;
    const wildcard = await createSelfSignedCert('*.example.test');
    const quic = {
        available: true,
        0: { listening: false, port: 0, handle(handlers) { this.handlers = handlers; } },
        createServer() { return this[0]; }
    };
    const http3 = { enabled: true, hosts: {
        localhost: {},
        '*.example.test': {},
        'private.example.test': { certificateHost: '*.example.test', authoritative: false },
        'uncovered.test': { certificateHost: '*.example.test' }
    } };
    const server = {
        on() {}, off() {}, isWorker: true, isPrimary: true,
        config: { get: name => name === 'ports' ? { http: 8080, https: 0 } : name === 'http3' ? http3 : undefined },
        tls: {
            createHttpsOptions: () => ({ cert, key }),
            async checkCertificate(host) {
                return { valid: true, ...(host === 'localhost' ? { cert, key } : wildcard), domain: host };
            }
        },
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
    const port = secure.address().port;
    const getAltSvc = host => new Promise((resolve, reject) => {
        httpsRequest({
            hostname: 'localhost', port, headers: { host }, path: '/alt-svc', rejectUnauthorized: false
        }, response => {
            response.resume();
            response.on('end', () => resolve(response.headers['alt-svc']));
        }).once('error', reject).end();
    });
    const advertised = `h3=":${port}"; ma=86400`;
    assert.equal(await getAltSvc(`localhost:${port}`), advertised);
    assert.equal(await getAltSvc(`docs.example.test:${port}`), advertised);
    assert.equal(await getAltSvc(`deep.docs.example.test:${port}`), 'clear');
    assert.equal(await getAltSvc(`example.test:${port}`), 'clear');
    assert.equal(await getAltSvc(`private.example.test:${port}`), 'clear');
    assert.equal(await getAltSvc(`uncovered.test:${port}`), 'clear');
    assert.equal(await getAltSvc('localhost:443'), 'clear');

    const otherSni = Object.assign(mockStream(), { session: { servername: 'localhost' } });
    await quic[0].handlers.onheaders.call(otherSni, { ...requestHeaders, ':authority': `docs.example.test:${port}` });
    assert.equal(otherSni.headers[0][':status'], '421');
    const wildcardSni = Object.assign(mockStream(), { session: { servername: 'docs.example.test' } });
    await quic[0].handlers.onheaders.call(wildcardSni, { ...requestHeaders, ':authority': `docs.example.test:${port}` });
    assert.equal(wildcardSni.headers[0][':status'], '200');
    quic[0].listening = false;
    assert.equal(await getAltSvc(`localhost:${port}`), 'clear');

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

const requestHeaders = {
    ':method': 'GET', ':scheme': 'https', ':path': '/test', ':authority': 'example.test'
};

function mockStream(body) {
    const chunks = [];
    const headers = [];
    const informational = [];
    return {
        chunks, headers, informational,
        sendHeaders(fields, { terminal }) { headers.push({ ...fields, terminal }); },
        sendInformationalHeaders(fields) { informational.push({ ...fields }); },
        writer: { async write(chunk) { chunks.push(chunk); }, async end() {} },
        async *[Symbol.asyncIterator]() { if (body) yield [Buffer.from(body)]; },
        destroy(_error, options) { this.destroyed = true; this.destroyCode = options?.code; }
    };
}

test('rejects malformed requests, contradictory authority, CONNECT and early data before dispatch', async () => {
    const server = { files: { send() { assert.fail('request reached application'); } } };
    for (const [fields, status, early] of [
        [{ ':scheme': undefined }, 0x10en],
        [{ ':scheme': 'http' }, 0x10en],
        [{ ':method': ['GET', 'POST'] }, 0x10en],
        [{ ':method': 'GET ' }, 0x10en],
        [{ ':authority': 'user@example.test' }, 0x10en],
        [{ host: 'example.test:8443' }, 0x10en],
        [{ host: ['example.test', 'example.test'] }, 0x10en],
        [{ ':path': 'https://example.test/' }, 0x10en],
        [{ ':path': '/bad%z1' }, 0x10en],
        [{ 'x-test': 'line\nfeed' }, 0x10en],
        [{ connection: 'upgrade' }, 0x10en],
        [{ ':method': 'CONNECT', ':authority': 'example.test:443', ':scheme': undefined, ':path': undefined }, '501'],
        [{ ':method': 'CONNECT', ':protocol': 'websocket' }, '501'],
        [{ ':method': 'HEAD' }, '425', true],
        [{ 'early-data': '1' }, '425']
    ]) {
        const headers = { ...requestHeaders, ...fields };
        for (const name of Object.keys(headers)) if (headers[name] === undefined) delete headers[name];
        const stream = Object.assign(mockStream(), { early });
        await handleHttp3Request(server, stream, headers);
        assert.equal(stream.destroyCode ?? stream.headers[0]?.[':status'], status, JSON.stringify(fields));
    }
});

test('sends informational headers and suppresses HEAD, 204, 205 and 304 bodies', async () => {
    for (const [method, status, length] of [
        ['HEAD', 200, '12'], ['GET', 204, undefined], ['GET', 205, '0'], ['GET', 304, '12']
    ]) {
        const server = { files: { send(_req, response) {
            response.writeEarlyHints({ link: '</asset>; rel=preload', 'content-length': '12' });
            response.writeHead(status, { 'content-length': '12', connection: 'x-hop', 'x-hop': 'drop', upgrade: 'h3' });
            response.end('ignored body');
        } } };
        const stream = mockStream();
        await handleHttp3Request(server, stream, { ...requestHeaders, ':method': method });
        assert.deepEqual(stream.informational, [{ ':status': '103', link: '</asset>; rel=preload' }]);
        assert.equal(stream.headers[0][':status'], String(status));
        assert.equal(stream.headers[0]['content-length'], length);
        assert.equal(stream.headers[0].terminal, true);
        assert.equal(stream.headers[0]['x-hop'], undefined);
        assert.equal(stream.headers[0].upgrade, undefined);
        assert.equal(stream.chunks.length, 0);
    }
});

test('serializes async QUIC writes without duplicate chunks and cancels pending writes', { timeout: 2000 }, async () => {
    const server = { files: { send(_req, response) { response.write('first'); response.end('second'); } } };
    const stream = mockStream();
    const first = Promise.withResolvers();
    const calls = [];
    stream.writer.write = async (chunk, { signal }) => {
        calls.push(chunk.toString());
        await new Promise((resolve, reject) => {
            const abort = () => reject(signal.reason);
            signal.addEventListener('abort', abort, { once: true });
            first.promise.then(() => {
                signal.removeEventListener('abort', abort);
                resolve();
            });
        });
    };

    const request = handleHttp3Request(server, stream, requestHeaders);
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(calls, ['first']);
    stream.onstopsending(new Error('peer cancelled'));
    await request;
    first.resolve();
    assert.deepEqual(calls, ['first']);
    assert.equal(stream.destroyed, true);
    assert.equal(stream.destroyCode, 0x10cn);
});

test('connection termination releases a pending HTTP transport response listener', { timeout: 2000 }, async () => {
    const connection = Promise.withResolvers();
    const dispatched = Promise.withResolvers();
    const server = {
        responseListeners: new Map(),
        db: { async getOrganizationId() { return 'org'; } },
        authorize: { async request() { return true; } },
        emit() { dispatched.resolve(); return true; }
    };
    const stream = mockStream(JSON.stringify({ execute: 'workflow.run', uuid: 'pending' }));
    stream.closed = connection.promise;
    const request = handleHttp3Request(server, stream, { ...requestHeaders, ':method': 'POST', ':path': '/' });
    await dispatched.promise;
    assert.equal(server.responseListeners.size, 1);
    connection.resolve();
    await request;
    assert.equal(server.responseListeners.size, 0);
});

test('native HTTP/3 adapter streams concurrent requests on one connection', { timeout: 20000 }, async t => {
    let native;
    try { native = await import('node:quic'); }
    catch (error) {
        if (error.code === 'ERR_UNKNOWN_BUILTIN_MODULE') return t.skip('node:quic is unavailable');
        throw error;
    }
    const { init: initQuic } = await import('../../quic/src/index.js');
    const { cert, key } = await createSelfSignedCert('localhost');
    let wildcard = await createSelfSignedCert('*.example.test');
    const config = { enabled: true, hosts: {
        localhost: {},
        '*.example.test': { certificateHost: 'example.test' },
        'api.example.test': { certificateHost: 'example.test' }
    } };
    const server = {
        on() {}, off() {}, isWorker: true, isPrimary: true,
        id: 'http3-test-server', state: { isProxy: false },
        config: {
            get: name => name === 'ports' ? { http: 8080, https: 0 }
                : name === 'http3' ? config : name === 'quic' ? { enabled: true } : undefined,
            query: async () => ({})
        },
        db: {
            async getOrganizationId() { return null; },
            async execute() { return { object: [{ serverId: 'http3-test-server' }] }; }
        },
        evaluate: async ({ executeAST }) => executeAST,
        tls: {
            createHttpsOptions: () => ({ cert, key }),
            async checkCertificate(host) {
                return { valid: true, ...(host === 'localhost' ? { cert, key } : wildcard), domain: host };
            }
        },
        files: { async send(request, response) {
            if (request.method === 'HEAD') return response.writeHead(200, { 'Content-Length': '4' }).end('body');
            if (request.method === 'GET') return response.end('native HTTP/3');
            const rawBody = request.rawBody;
            for (let offset = 0; offset < rawBody.length; offset += 16384) {
                if (!response.write(rawBody.subarray(offset, offset + 16384))) await once(response, 'drain');
            }
            response.end();
        } }
    };
    server.quic = await initQuic(server);
    assert.equal(server.quic.available, true);
    server.http = await httpModule.init(server);
    server.http[0].listen(0, '127.0.0.1');
    await once(server.http[0], 'listening');
    t.after(() => new Promise(resolve => server.http[0].close(resolve)));
    const port = server.http[0].address().port;
    const listener = server.quic[0];
    await listener.start({ port, address: '127.0.0.1' });
    t.after(() => listener.stop({ gracePeriodMs: 0 }));
    const session = await native.connect(listener.address, {
        servername: 'localhost', ca: Buffer.from(cert), alpn: 'h3'
    });
    try {
        await session.opened;
        const roundTrip = async (method, body, extraHeaders) => {
            let responseHeaders;
            const stream = await session.createBidirectionalStream({
                onheaders(headers) { responseHeaders = headers; }
            });
            if (body !== undefined) stream.setBody(body);
            stream.sendHeaders({
                ':method': method, ':scheme': 'https', ':path': '/test', ':authority': `localhost:${port}`,
                ...extraHeaders
            }, { terminal: body === undefined });
            const received = [];
            for await (const batch of stream) for (const chunk of batch) received.push(Buffer.from(chunk));
            return { status: responseHeaders?.[':status'], body: Buffer.concat(received) };
        };
        await Promise.all([17, 213].map(async value => {
            const expected = Buffer.alloc(512 * 1024, value);
            async function* body() {
                for (let offset = 0; offset < expected.length; offset += 8192) {
                    yield expected.subarray(offset, offset + 8192);
                }
            }
            assert.deepEqual(await roundTrip('POST', body()), { status: 200, body: expected });
        }));
        assert.deepEqual(await roundTrip('HEAD'), { status: 200, body: Buffer.alloc(0) });
        assert.equal((await roundTrip('GET', undefined, { 'early-data': '1' })).status, 425);
    } finally {
        await session.close();
    }

    const probe = async (hostname, certificate) => {
        const peer = await native.connect(listener.address, {
            servername: hostname, ca: Buffer.from(certificate), alpn: 'h3'
        });
        try {
            await peer.opened;
            let responseHeaders;
            const stream = await peer.createBidirectionalStream({
                onheaders(headers) { responseHeaders = headers; }
            });
            stream.sendHeaders({
                ':method': 'GET', ':scheme': 'https', ':path': '/test', ':authority': `${hostname}:${port}`
            }, { terminal: true });
            const chunks = [];
            for await (const batch of stream) for (const chunk of batch) chunks.push(Buffer.from(chunk));
            assert.equal(responseHeaders[':status'], 200);
            assert.equal(Buffer.concat(chunks).toString(), 'native HTTP/3');
        } finally {
            await peer.close();
        }
    };
    await probe('docs.example.test', wildcard.cert);
    await probe('api.example.test', wildcard.cert);
    wildcard = await createSelfSignedCert('*.example.test');
    const renewed = once(listener, 'listening');
    server.ingress.createServer('example.test');
    await renewed;
    await probe('docs.example.test', wildcard.cert);
    await probe('api.example.test', wildcard.cert);
    await probe('localhost', cert);

    await t.test('independent curl HTTP/3 client', async t => {
        const { execFile, execFileSync } = await import('node:child_process');
        const { promisify } = await import('node:util');
        const curl = process.env.COCREATE_HTTP3_CURL || 'curl';
        let version;
        try { version = execFileSync(curl, ['--version'], { encoding: 'utf8' }); }
        catch (error) {
            if (error.code === 'ENOENT') return t.skip('curl is unavailable');
            throw error;
        }
        if (!/^Features:.*\bHTTP3\b/m.test(version)) return t.skip('curl lacks HTTP/3 support');
        const { stdout } = await promisify(execFile)(curl, [
            '--http3-only', '--insecure', '--noproxy', '*', '--silent', '--show-error',
            '--max-time', '5', '--write-out', '\n%{http_version}', `https://localhost:${port}/test`,
            '--resolve', `localhost:${port}:127.0.0.1`
        ]);
        assert.equal(stdout, 'native HTTP/3\n3');
    });
});

test('a stalled QUIC certificate lookup leaves TCP HTTPS available', { timeout: 2000 }, async t => {
    const { cert, key } = await createSelfSignedCert('localhost');
    const server = {
        on() {}, off() {}, isWorker: true, isPrimary: true,
        config: { get: name => name === 'ports' ? { http: 8080, https: 0 } : name === 'http3'
            ? { enabled: true, host: 'localhost', startTimeoutMs: 15 } : undefined },
        tls: {
            createHttpsOptions: () => ({ cert, key }),
            checkCertificate() { return new Promise(() => {}); }
        },
        quic: { available: true, createServer() { assert.fail('QUIC started without a certificate'); } },
        files: { send(_req, response) { response.end('fallback'); } }
    };
    const https = (await httpModule.init(server))[0];
    https.listen(0, '127.0.0.1');
    await once(https, 'listening');
    t.after(() => new Promise(resolve => https.close(resolve)));
    await new Promise((resolve, reject) => {
        httpsRequest({
            hostname: '127.0.0.1', port: https.address().port, rejectUnauthorized: false
        }, async response => {
            try {
                assert.equal(response.statusCode, 200);
                assert.equal(response.headers['alt-svc'], 'clear');
                const chunks = [];
                for await (const chunk of response) chunks.push(chunk);
                assert.equal(Buffer.concat(chunks).toString(), 'fallback');
                resolve();
            } catch (error) { reject(error); }
        }).once('error', reject).end();
    });
});
