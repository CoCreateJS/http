import Http from 'node:http';
import { createSecureServer } from 'node:http2';
import { Readable } from 'node:stream';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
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
                    if (server.quic?.[serverPort]?.listening) res.setHeader('Alt-Svc', `h3=":${serverPort}"; ma=86400`);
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
    if (server.quic?.createServer && server.config.get('http3.enabled') !== false) {
        const port = Number(ports.https ?? 443);
        const config = server.config.get('http3') || {};
        try {
            const certFiles = await resolveHttp3Certificate(server, config);
            // The QUIC provider owns the bound UDP socket. Register CoCreate's
            // UDP socket for port-aware discovery, but leave it unbound.
            server.udp?.createServer?.(port);
            const listener = server.quic.createServer(port, certFiles);
            listener.handle({ stream: request => handleHttp3Request(server, request) });
        } catch (error) {
            console.error('[@cocreate/http] HTTP/3 listener is unavailable:', error.message);
        }
    }
    return http;
}

async function resolveHttp3Certificate(server, config) {
    if (config.certificateFile && config.privateKeyFile) {
        const { enabled: _enabled, host: _host, ...settings } = config;
        return settings;
    }
    const host = config.host || server.host;
    if (!host || typeof server.tls?.checkCertificate !== 'function') {
        throw new Error('HTTP/3 requires certificateFile/privateKeyFile or a host with CoCreate TLS certificate management.');
    }
    const credentials = await server.tls.checkCertificate(host, server.organizationId);
    if (!credentials?.valid || !credentials.cert || !credentials.key)
        throw new Error(`No valid TLS certificate is available for HTTP/3 host ${host}.`);
    const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'cocreate-http3-'));
    const certificateFile = path.join(directory, 'fullchain.pem');
    const privateKeyFile = path.join(directory, 'private-key.pem');
    await Promise.all([
        fs.writeFile(certificateFile, credentials.cert, { mode: 0o600 }),
        fs.writeFile(privateKeyFile, credentials.key, { mode: 0o600 })
    ]);
    const cleanup = () => fs.rm(directory, { recursive: true, force: true });
    (server.shutdownHandlers ??= new Set()).add(cleanup);
    const { enabled: _enabled, host: _host, ...settings } = config;
    return { ...settings, certificateFile, privateKeyFile };
}

export function handleHttp3Request(server, request) {
    let controller;
    let responseStarted = false;
    let responseEnded = false;
    let status = 200;
    const headers = new Headers();
    let resolveResponse;
    const response = new Promise(resolve => { resolveResponse = resolve; });
    const closeHandlers = new Set();
    const body = new ReadableStream({
        start(value) { controller = value; },
        cancel() { responseEnded = true; notifyClose(); }
    });
    const res = {
        headersSent: false,
        writableEnded: false,
        once(event, callback) { if (event === 'close') closeHandlers.add(callback); return this; },
        setHeader(name, value) { headers.set(name, Array.isArray(value) ? value.join(', ') : String(value)); return this; },
        getHeader(name) { return headers.get(name); },
        writeHead(code, values = {}) {
            status = Number(code) || 200;
            for (const [name, value] of Object.entries(values || {})) this.setHeader(name, value);
            startResponse();
            return this;
        },
        write(chunk) {
            startResponse();
            if (!responseEnded && chunk !== undefined) controller.enqueue(Buffer.from(chunk));
            return !responseEnded;
        },
        end(chunk) {
            if (chunk !== undefined) this.write(chunk);
            startResponse();
            if (!responseEnded) {
                responseEnded = true;
                this.writableEnded = true;
                if (controller) controller.close();
                notifyClose();
            }
            return this;
        }
    };
    function notifyClose() {
        for (const callback of closeHandlers) callback();
        closeHandlers.clear();
    }
    function startResponse() {
        if (responseStarted) return;
        responseStarted = true;
        res.headersSent = true;
        const noBody = status === 204 || status === 304 || status === 101;
        resolveResponse(new Response(noBody ? null : body, { status: noBody ? (status === 101 ? 200 : status) : status, headers }));
        if (noBody && !responseEnded) { responseEnded = true; res.writableEnded = true; }
    }

    const url = new URL(request.url);
    const requestHeaders = Object.fromEntries(request.headers);
    requestHeaders.host ??= url.host;
    const req = {
        url: `${url.pathname}${url.search}`,
        method: request.method,
        headers: requestHeaders,
        socket: { encrypted: true },
        async *[Symbol.asyncIterator]() {
            if (request.body) yield* Readable.fromWeb(request.body);
        }
    };
    request.signal?.addEventListener('abort', () => {
        responseEnded = true;
        res.writableEnded = true;
        try { controller?.error(request.signal.reason); } catch {}
        notifyClose();
    }, { once: true });
    void handleRequest(server, req, res).catch(error => {
        if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end(error.message);
    }).finally(() => { if (!res.writableEnded) res.end(); });
    return response;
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
