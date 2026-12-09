import Http from 'node:http';
import { createSecureServer } from 'node:http2';
import { Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { createPrivateKey } from 'node:crypto';
import { uuid } from '@cocreate/utils';

const hasDestinationExpression = value => (Array.isArray(value) ? value : [value])
    .some(item => typeof item === 'string' && item.includes('$'));
const http2ForbiddenHeaders = new Set([
    'connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te'
]);

function filterHttp2Headers(headers) {
    if (!headers || typeof headers !== 'object') return headers;
    const entries = headers instanceof Map ? [...headers] : Object.entries(headers);
    const filtered = entries.filter(([name]) => !http2ForbiddenHeaders.has(String(name).toLowerCase()));
    return headers instanceof Map ? new Map(filtered) : Object.fromEntries(filtered);
}

function adaptHttp2Request(req, res) {
    const authority = req.authority || req.headers[':authority'];
    if (authority && !req.headers.host) req.headers.host = authority;

    const setHeader = res.setHeader;
    res.setHeader = function (name, value) {
        if (http2ForbiddenHeaders.has(String(name).toLowerCase())) return this;
        return setHeader.call(this, name, value);
    };
    if (typeof res.appendHeader === 'function') {
        const appendHeader = res.appendHeader;
        res.appendHeader = function (name, value) {
            if (http2ForbiddenHeaders.has(String(name).toLowerCase())) return this;
            return appendHeader.call(this, name, value);
        };
    }

    const writeHead = res.writeHead;
    res.writeHead = function (statusCode, statusMessage, headers) {
        let hasSeparateHeaders = headers !== undefined;
        if (!hasSeparateHeaders && statusMessage && typeof statusMessage === 'object') {
            headers = statusMessage;
            hasSeparateHeaders = true;
            statusMessage = undefined;
        }
        for (const name of res.getHeaderNames?.() || []) {
            if (http2ForbiddenHeaders.has(String(name).toLowerCase())) res.removeHeader(name);
        }
        if (hasSeparateHeaders) headers = filterHttp2Headers(headers);
        if (hasSeparateHeaders) {
            return statusMessage === undefined
                ? writeHead.call(this, statusCode, headers)
                : writeHead.call(this, statusCode, statusMessage, headers);
        }
        return statusMessage === undefined
            ? writeHead.call(this, statusCode)
            : writeHead.call(this, statusCode, statusMessage);
    };
}

/**
 * Creates port-keyed HTTP and HTTPS application servers for a CoCreate server context.
 * @param {object} server - CoCreate server instance.
 * @returns {Promise<object>} Port-keyed native HTTP and HTTPS servers with a createServer factory.
 * @public
 * @environment server
 */
async function init(server) {
    const ports = server.config.get('ports') || {};
    let http3Identities = new Map();
    const http = {
        createServer(port, secure = false) {
            const serverPort = Number(port);
            if (!Number.isInteger(serverPort) || serverPort < 0 || serverPort > 65535) {
                throw new RangeError(`Invalid HTTP server port: ${port}`);
            }
            if (http[serverPort]) {
                if (http[serverPort].secure !== Boolean(secure)) {
                    throw new Error(`HTTP port ${serverPort} is already registered with a different security mode.`);
                }
                return http[serverPort];
            }
            const listener = secure
                ? createSecureServer({
                    ...server.tls.createHttpsOptions(server),
                    allowHTTP1: true
                }, (req, res) => {
                    if (req.httpVersionMajor === 2) adaptHttp2Request(req, res);
                    if (server.quic?.[serverPort]?.listening && supportsHttp3Origin(http3Identities, req.headers.host)) {
                        const quicPort = server.quic[serverPort].port ?? serverPort;
                        res.setHeader('Alt-Svc', `h3=":${quicPort}"; ma=86400`);
                    } else {
                        res.setHeader('Alt-Svc', 'clear');
                    }
                    return handleRequest(server, req, res);
                })
                : Http.createServer((req, res) => {
                    const requestUrl = req.url || '/';
                    if (requestUrl.startsWith('/.well-known/acme-challenge/')) {
                        return handleRequest(server, req, res);
                    }
                    const rawHost = req.headers.host || 'localhost';
                    const host = rawHost.split(':')[0];
                    const httpsPort = Number(ports.https ?? 443);
                    const portSuffix = httpsPort !== 443 ? `:${httpsPort}` : '';
                    res.writeHead(301, { Location: `https://${host}${portSuffix}${requestUrl}` });
                    res.end();
                });
            listener.port = serverPort;
            listener.secure = Boolean(secure);
            http[serverPort] = listener;
            if (server.http === http) server.socket?.attach();
            return listener;
        }
    };

    const configured = [
        [Number(ports.http ?? 80), false],
        [Number(ports.https ?? 443), true]
    ];
    for (const [port, secure] of configured) http.createServer(port, secure);
    const http3Config = server.config.get('http3') || {};
    const http3Enabled = http3Config.enabled === true || server.config.get('http3.enabled') === true;
    if (http3Enabled && server.quic?.available === true && server.quic?.createServer) {
        const port = Number(ports.https ?? 443);
        try {
            const { sni, identities } = await resolveHttp3Identities(server, http3Config, port);
            const { enabled: _enabled, hosts: _hosts, host: _host, ...options } = http3Config;
            const listener = server.quic.createServer(port, { ...options, sni });
            listener.handle({ onheaders: function onheaders(headers) {
                return handleHttp3Request(server, this, headers);
            } });
            http3Identities = identities;
            installCertificateRenewalHook(server, identities);
        } catch (error) {
            console.error('[@cocreate/http] HTTP/3 listener is unavailable:', error.message);
        }
    }
    return http;
}

const http3ForbiddenHeaders = new Set([
    'connection', 'keep-alive', 'proxy-connection', 'transfer-encoding', 'upgrade', 'te'
]);

function normalizeHttp3Hosts(config, server) {
    const hosts = config.hosts;
    if (Array.isArray(hosts)) {
        return hosts.map(entry => typeof entry === 'string'
            ? { host: entry, organizationId: server.organizationId }
            : { ...entry, host: entry.host || entry.domain });
    }
    if (hosts && typeof hosts === 'object') {
        return Object.entries(hosts).map(([host, value]) => ({
            host,
            ...(typeof value === 'string' ? { organizationId: value } : value)
        }));
    }
    const host = config.host || server.host;
    return host ? [{ host, organizationId: server.organizationId }] : [];
}

function normalizeSniHost(host) {
    const value = String(host || '').trim().toLowerCase();
    if (value.startsWith('[')) return value.slice(1, value.indexOf(']'));
    return value.indexOf(':') === value.lastIndexOf(':') ? value.replace(/:\d+$/, '') : value;
}

function supportsHttp3Origin(identities, authority) {
    const host = normalizeSniHost(authority);
    if (!host) return false;
    const exact = identities.get(host);
    if (exact) return exact.authoritative;
    const dot = host.indexOf('.');
    const wildcard = dot > 0 && identities.get('*' + host.slice(dot));
    return Boolean(wildcard?.authoritative);
}

async function resolveHttp3Identity(server, host, organizationId) {
    if (typeof server.tls?.checkCertificate !== 'function') {
        throw new Error('CoCreate TLS certificate management is unavailable.');
    }
    let orgId = organizationId || server.organizationId;
    if (!orgId && typeof server.db?.getOrganization === 'function') {
        const organization = await server.db.getOrganization({ host });
        orgId = organization?.uuid;
    }
    const credentials = await server.tls.checkCertificate(host, orgId);
    if (!credentials?.valid || !credentials.cert || !credentials.key) {
        throw new Error(`No valid CoCreate TLS certificate is available for HTTP/3 host ${host}.`);
    }
    return {
        key: createPrivateKey(credentials.key),
        cert: Buffer.from(credentials.cert),
        organizationId: orgId
    };
}

async function resolveHttp3Identities(server, config, port) {
    const hosts = normalizeHttp3Hosts(config, server);
    if (!hosts.length) throw new Error('Set http3.host or http3.hosts before enabling HTTP/3.');
    const sni = {};
    const identities = new Map();
    for (const entry of hosts) {
        const host = normalizeSniHost(entry.host);
        if (!host || host === '*' && !entry.certificateHost) {
            throw new Error('Each HTTP/3 host entry must name a certificate host.');
        }
        const certificateHost = entry.certificateHost || host;
        const identity = await resolveHttp3Identity(server, certificateHost, entry.organizationId);
        sni[host] = {
            keys: [identity.key],
            certs: [identity.cert],
            port: Number(entry.port ?? port),
            authoritative: entry.authoritative !== false
        };
        identities.set(host, { ...identity, certificateHost, authoritative: entry.authoritative !== false });
    }
    return { sni, identities };
}

function installCertificateRenewalHook(server, identities) {
    const ingress = server.ingress ??= {};
    const previous = ingress.createServer;
    const createServer = domain => {
        const result = previous?.call(ingress, domain);
        const host = normalizeSniHost(domain);
        const known = identities.get(host);
        void resolveHttp3Identity(server, host, known?.organizationId || server.organizationId)
            .then(identity => server.quic?.refreshCertificate?.(host, identity))
            .catch(error => console.error(`[@cocreate/http] Failed to refresh HTTP/3 certificate for ${host}:`, error.message));
        return result;
    };
    ingress.createServer = createServer;
    (server.shutdownHandlers ??= new Set()).add(() => {
        if (ingress.createServer === createServer) {
            if (previous === undefined) delete ingress.createServer;
            else ingress.createServer = previous;
        }
    });
}

class Http3Response extends Writable {
    constructor(stream, method) {
        super();
        this.quicStream = stream;
        this.method = method;
        this.statusCode = 200;
        this.headersSent = false;
        this.headers = new Map();
        this.suppressBody = method === 'HEAD';
    }

    setHeader(name, value) {
        if (this.headersSent) throw new Error('Cannot set headers after they are sent.');
        this.headers.set(String(name).toLowerCase(), Array.isArray(value) ? value.map(String) : String(value));
        return this;
    }

    appendHeader(name, value) {
        const key = String(name).toLowerCase();
        const previous = this.headers.get(key);
        return this.setHeader(key, previous === undefined
            ? value
            : [...(Array.isArray(previous) ? previous : [previous]), ...(Array.isArray(value) ? value : [value])]);
    }

    getHeader(name) { return this.headers.get(String(name).toLowerCase()); }
    getHeaderNames() { return [...this.headers.keys()]; }
    removeHeader(name) { this.headers.delete(String(name).toLowerCase()); }

    writeHead(statusCode, statusMessage, headers) {
        if (this.headersSent) throw new Error('Headers have already been sent.');
        if (statusMessage && typeof statusMessage === 'object') headers = statusMessage;
        this.statusCode = Number(statusCode);
        if (!Number.isInteger(this.statusCode) || this.statusCode < 100 || this.statusCode > 599) {
            throw new RangeError(`Invalid HTTP status code: ${statusCode}`);
        }
        if (headers && typeof headers === 'object') {
            for (const [name, value] of Object.entries(headers)) this.setHeader(name, value);
        }
        this.flushHeaders();
        return this;
    }

    flushHeaders() {
        if (this.headersSent) return;
        if (this.statusCode === 101) this.statusCode = 501;
        this.suppressBody ||= this.statusCode === 204 || this.statusCode === 304;
        const headers = { ':status': String(this.statusCode) };
        for (const [name, value] of this.headers) {
            if (name.startsWith(':') || http3ForbiddenHeaders.has(name)) continue;
            headers[name] = value;
        }
        this.quicStream.sendHeaders(headers, { terminal: this.suppressBody });
        this.headersSent = true;
    }

    _write(chunk, _encoding, callback) {
        if (this.suppressBody) return callback();
        this.flushHeaders();
        writeQuicChunk(this.quicStream.writer, chunk).then(() => callback(), callback);
    }

    _final(callback) {
        try {
            this.flushHeaders();
            if (this.suppressBody) return callback();
            this.quicStream.writer.end().then(() => callback(), callback);
        } catch (error) {
            callback(error);
        }
    }

    _destroy(error, callback) {
        if (error) this.quicStream.destroy?.(error);
        callback(error);
    }
}

async function writeQuicChunk(writer, chunk) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    while (!writer.writeSync(bytes)) {
        const { ondrain } = await import(/* webpackIgnore: true */ 'node:stream/iter');
        const drain = ondrain(writer);
        if (!drain) throw new Error('Native QUIC stream closed while waiting for write capacity.');
        await drain;
    }
}

export async function handleHttp3Request(server, stream, headers = stream?.headers) {
    const authority = headers?.[':authority'] || headers?.host;
    const path = headers?.[':path'] || '/';
    const controller = new AbortController();
    const requestHeaders = {};
    for (const [name, value] of Object.entries(headers || {})) {
        if (name.startsWith(':')) continue;
        requestHeaders[name.toLowerCase()] = value;
    }
    if (authority) requestHeaders.host = authority;

    const req = {
        url: path,
        method: headers?.[':method'] || 'GET',
        headers: requestHeaders,
        httpVersion: '3.0',
        httpVersionMajor: 3,
        socket: { encrypted: true, alpnProtocol: 'h3' },
        signal: controller.signal,
        async *[Symbol.asyncIterator]() {
            for await (const batch of stream) {
                for (const chunk of batch) yield Buffer.from(chunk);
            }
        }
    };
    const res = new Http3Response(stream, req.method);
    const abort = error => controller.abort(error);
    stream.onerror = abort;
    stream.onreset = abort;
    const completed = finished(res);
    const requestHandler = req.method === 'CONNECT'
        ? Promise.resolve().then(() => {
            res.writeHead(501, { 'Content-Type': 'text/plain; charset=utf-8' });
            res.end('HTTP/3 CONNECT is not supported by this server.');
        })
        : !authority || !headers?.[':method'] || !headers?.[':path']
            ? Promise.resolve().then(() => {
                res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
                res.end('Invalid HTTP/3 request headers.');
            })
            : handleRequest(server, req, res);
    const handling = requestHandler
        .catch(error => {
            if (!res.headersSent) {
                res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
                res.end('Internal Server Error');
            } else if (!res.writableEnded) {
                res.destroy(error);
            }
        })
        .finally(() => { if (!res.writableEnded) res.end(); });
    await Promise.all([completed, handling]);
}

/**
 * Handles inbound HTTP requests at the server edge.
 * @param {object} server - CoCreate server instance.
 * @param {import('node:http').IncomingMessage} req - Incoming HTTP request.
 * @param {import('node:http').ServerResponse} res - HTTP response.
 * @returns {Promise<void>}
 * @environment server
 */
async function handleRequest(server, req, res) {
    try {
        const rawUrl = req.url || '/';
        const [reqPath] = rawUrl.split('?');

        if (
            !reqPath.startsWith('/.well-known/acme-challenge/') &&
            server.tls?.checkOrganizationAccess
        ) {
            const access = await server.tls.checkOrganizationAccess(req.headers.host);
            if (access.allowed === false) {
                res.writeHead(402, {
                    'Content-Type': 'application/json; charset=utf-8',
                    'Cache-Control': 'no-store',
                    'Account-Balance': 'false'
                });
                res.end(JSON.stringify({
                    error: 'Organization balance depleted',
                    organizationBalance: false,
                    balance: access.balance,
                    currency: access.currency
                }));
                return;
            }
        }

        if (reqPath === '/' && req.method === 'POST') {
            return handleTransport(server, req, res);
        }

        const url = new URL(rawUrl, `https://${req.headers.host || 'localhost'}`);
        const rawBody = req.rawBody ?? (req.method === 'GET' || req.method === 'HEAD' ? undefined : await readRequestBody(req));
        if (rawBody !== undefined) req.rawBody = rawBody;
        return server.files.send(req, res, {
            pathname: reqPath,
            method: req.method,
            headers: req.headers,
            query: Object.fromEntries(url.searchParams),
            searchParams: url.searchParams,
            payload: req.body ?? req.payload,
            rawBody
        });
    } catch (error) {
        console.error('[@cocreate/http] Edge request routing error:', error);
        if (!res.headersSent) {
            res.writeHead(500, { 'Content-Type': 'text/plain' });
        }
        res.end('Internal Error: Request routing failed');
    }
}

async function readRequestBody(req) {
    const chunks = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    return Buffer.concat(chunks);
}

async function handleTransport(server, req, res) {
    let payload;
    let responseUuid;
    try {
        const chunks = [];
        let size = 0;
        for await (const chunk of req) {
            const buffer = Buffer.from(chunk);
            size += buffer.length;
            if (size > 1024 * 1024) {
                return sendJson(res, 413, { error: 'Request body exceeds 1 MiB.' });
            }
            chunks.push(buffer);
        }

        payload = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error();
        if (typeof payload.execute !== 'string' || !payload.execute.trim()) {
            return sendJson(res, 400, { error: 'A CoCreate payload object with an execute operation is required.' });
        }
        if (hasDestinationExpression(payload.server) || hasDestinationExpression(payload.worker)) {
            return sendJson(res, 400, { error: 'Destination expressions require server code.' });
        }
        payload.uuid ||= uuid();
    } catch {
        return sendJson(res, 400, { error: 'A valid JSON CoCreate payload is required.' });
    }

    try {
        const host = new URL(`https://${req.headers.host}`).hostname;
        const organization = await server.db.getOrganization({ host });
        if (!organization?.uuid || organization.error) {
            return sendJson(res, 404, { error: 'Organization not found for this host.' });
        }

        const bearer = req.headers.authorization?.match(/^Bearer\s+(\S+)$/i)?.[1];
        const token = bearer || getCookieToken(req.headers.cookie);
        payload.organizationId = organization.uuid;
        payload.host = host;
        payload.clientId ??= req.headers['x-cocreate-client-id'];
        delete payload.token;
        if (token && server.authenticate?.execute) {
            try {
                await server.authenticate.execute(payload, token);
            } catch { delete payload.userId; /* Invalid sessions remain anonymous. */ }
        } else delete payload.userId;
        const userId = payload.userId;

        const apiKeyHeader = req.headers['x-api-key'];
        if (bearer && apiKeyHeader && bearer !== apiKeyHeader && !userId) {
            return sendJson(res, 401, { error: 'Conflicting API keys were provided.' });
        }
        const apikey = apiKeyHeader || (userId ? undefined : bearer);
        if (apikey !== undefined && (typeof apikey !== 'string' || !apikey.trim())) {
            return sendJson(res, 401, { error: 'A valid API key is required.' });
        }

        const authorizationPayload = { ...payload };
        delete authorizationPayload.authorize;
        delete authorizationPayload.apikey;
        if (apikey) authorizationPayload.apikey = apikey;
        if (userId) authorizationPayload.userId = userId;
        else delete authorizationPayload.userId;

        const request = await server.authorize.request(authorizationPayload);
        if (request.authorize !== true)
            throw Object.assign(new Error('Operation is not authorized.'), { code: 'AUTHORIZATION_DENIED' });
        request.uuid = payload.uuid;

        if (server.responseListeners.has(request.uuid)) {
            return sendJson(res, 409, { error: 'A request with this UUID is already being handled.' });
        }

        try {
            const response = new Promise(resolve => {
                server.responseListeners.set(request.uuid, result => {
                    const failed = result?.success === false || hasErrors(result?.error);
                    sendJson(res, failed ? 400 : 200, result);
                    resolve(result);
                });
            });
            responseUuid = request.uuid;
            res.once('close', () => server.responseListeners.delete(request.uuid));

            const dispatch = await dispatchPayload(server, request);
            if (!dispatch.emitted && server.responseListeners.has(request.uuid)) {
                const result = dispatch.result && typeof dispatch.result === 'object'
                    ? { ...request, ...dispatch.result, uuid: request.uuid }
                    : { ...request, ...(dispatch.result === undefined ? {} : { result: dispatch.result }) };
                await server.send(result);
            }
            await response;
        } catch (error) {
            if (server.responseListeners.has(request.uuid)) {
                await server.send({ ...request, success: false, error: error.message });
            }
        }
    } catch (error) {
        if (responseUuid) server.responseListeners.delete(responseUuid);
        if (res.writableEnded) return;
        if (error.code === 'AUTHORIZATION_DENIED') {
            return sendJson(res, 403, { error: error.message });
        }
        if (error.code === 'HTTP_HANDLER_NOT_FOUND') {
            return sendJson(res, 404, { error: error.message });
        }
        console.error('[@cocreate/http] HTTP transport request failed:', error);
        return sendJson(res, 500, { error: 'Unable to process the transport request.' });
    }
}

function getCookieToken(cookieHeader = '') {
    const cookie = cookieHeader.split(';').map(value => value.trim()).find(value => value.startsWith('token='));
    if (!cookie) return null;
    try { return decodeURIComponent(cookie.slice(6)); }
    catch { return null; }
}

async function dispatchPayload(server, payload) {
    const moduleName = payload.execute.split('.')[0];
    if (payload.execute === 'crdt' || payload.execute === 'cursor') {
        await server.send(payload);
        return { result: undefined, emitted: false };
    }
    const module = server[moduleName];
    if (typeof module?.execute === 'function') {
        const result = moduleName === 'agent'
            ? await module.execute(payload)
            : await module.execute(payload, { send: false });
        return { result, emitted: false };
    }
    if (typeof module?.send === 'function') {
        return { result: await module.send(payload), emitted: false };
    }
    if (typeof module === 'function') {
        return { result: await module(payload, {}), emitted: false };
    }

    if (typeof server.emit !== 'function' || !server.emit(payload.execute, payload)) {
        throw Object.assign(new Error(`No handler is registered for '${payload.execute}'.`), { code: 'HTTP_HANDLER_NOT_FOUND' });
    }
    return { emitted: true };
}

function hasErrors(error) {
    return Array.isArray(error) ? error.length > 0 : Boolean(error);
}

function sendJson(res, status, body, headers = {}) {
    if (res.writableEnded) return;
    res.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        ...headers
    });
    res.end(JSON.stringify(body));
}

export default { init };
