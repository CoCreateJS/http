import Http from 'node:http';
import { createSecureServer } from 'node:http2';
import { Writable } from 'node:stream';
import { finished } from 'node:stream/promises';
import { isIP } from 'node:net';
import { createPrivateKey, X509Certificate } from 'node:crypto';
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

function adaptHttp2Request(request, response) {
    const authority = request.authority || request.headers[':authority'];
    if (authority && !request.headers.host) request.headers.host = authority;

    const setHeader = response.setHeader;
    response.setHeader = function (name, value) {
        if (http2ForbiddenHeaders.has(String(name).toLowerCase())) return this;
        return setHeader.call(this, name, value);
    };
    if (typeof response.appendHeader === 'function') {
        const appendHeader = response.appendHeader;
        response.appendHeader = function (name, value) {
            if (http2ForbiddenHeaders.has(String(name).toLowerCase())) return this;
            return appendHeader.call(this, name, value);
        };
    }

    const writeHead = response.writeHead;
    response.writeHead = function (statusCode, statusMessage, headers) {
        let hasSeparateHeaders = headers !== undefined;
        if (!hasSeparateHeaders && statusMessage && typeof statusMessage === 'object') {
            headers = statusMessage;
            hasSeparateHeaders = true;
            statusMessage = undefined;
        }
        for (const name of response.getHeaderNames?.() || []) {
            if (http2ForbiddenHeaders.has(String(name).toLowerCase())) response.removeHeader(name);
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
    const isWorker = server.isWorker ?? true;
    const isPrimary = server.isPrimary ?? true;
    const ports = server.config?.get?.('ports') || {};
    const config = { enabled: true, ...server.config?.get?.('http') };
    const enabled = isWorker && config.enabled !== false;
    let cordoned = false;
    const rejectRequest = response => response.writeHead(503).end();
    let http3Identities = new Map();
    const http = {
        config, enabled,
        createServer(port, secure = false) {
            if (!enabled) throw new Error('HTTP is disabled.');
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
                }, (request, response) => {
                    if (request.httpVersionMajor === 2) adaptHttp2Request(request, response);
                    if (cordoned) return rejectRequest(response);
                    const authority = request.headers[':authority'] ?? request.headers.host;
                    if (server.quic?.[serverPort]?.listening &&
                        (!request.headers.host || sameAuthority(authority, request.headers.host)) &&
                        supportsHttp3Origin(http3Identities, authority, listener.address()?.port)) {
                        const quicPort = server.quic[serverPort].port ?? serverPort;
                        response.setHeader('Alt-Svc', `h3=":${quicPort}"; ma=86400`);
                    } else {
                        response.setHeader?.('Alt-Svc', 'clear');
                    }
                    return handleRequest(server, request, response);
                })
                : Http.createServer((request, response) => {
                    if (cordoned) return rejectRequest(response);
                    const requestTarget = request.url || '/';
                    const rawHost = request.headers.host || 'localhost';
                    const host = rawHost.split(':')[0];
                    const httpsPort = Number(ports.https ?? 443);
                    const portSuffix = httpsPort !== 443 ? `:${httpsPort}` : '';
                    response.writeHead(301, { Location: `https://${host}${portSuffix}${requestTarget}` });
                    response.end();
                });
            const emit = listener.emit;
            listener.emit = function (event, ...args) {
                if (event === 'upgrade' && cordoned) {
                    args[1].end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
                    return true;
                }
                return emit.call(this, event, ...args);
            };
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
    if (enabled) for (const [port, secure] of configured) http.createServer(port, secure);
    const http3Config = server.config?.get?.('http3') || {};
    const http3Enabled = http3Config.enabled === true || server.config?.get?.('http3.enabled') === true;
    if (enabled && http3Enabled && server.quic?.available === true && server.quic?.createServer) {
        const port = Number(ports.https ?? 443);
        try {
            const { sni, identities } = await loadHttp3Identities(server, http3Config, port);
            const { enabled: _enabled, hosts: _hosts, host: _host, ...options } = http3Config;
            const listener = server.quic.createServer(port, { ...options, alpn: 'h3', sni });
            listener.handle({ onheaders: function onheaders(headers) {
                return handleHttp3Request(server, this, headers,
                    authority => supportsHttp3Origin(identities, authority, http[port].address()?.port, this.session?.servername), () => cordoned);
            } });
            http3Identities = identities;
            installCertificateRenewalHook(server, identities);
        } catch (error) {
            console.error('[@cocreate/http] HTTP/3 listener is unavailable:', error.message);
        }
    }
    // Native listeners are needed only where TCP does not own the port.
    http.nativeListeners = () => Object.entries(http)
        .filter(([key, listener]) => /^\d+$/.test(key) && typeof listener?.listen === 'function')
        .filter(([key]) => Number(key) === server.workerHttpsPort ||
            !server.tcp?.[key] || server.tcp.config?.enabled === false)
        .map(([key, listener]) => [Number(key), listener]);
    let pending = Promise.resolve();
    const serialize = action => {
        const next = pending.then(action);
        pending = next.catch(() => {});
        return next;
    };
    const start = () => serialize(async () => {
        if (!enabled) return;
        if (server.workerId != null || server.isWorker !== undefined) {
            const basePort = Number(server.config?.get?.('ports.workerBase') ?? ports.workerBase ?? 8000);
            const slot = isPrimary ? 0 : Number(server.workerId) - 1;
            const port = basePort + slot;
            if (!Number.isInteger(basePort) || basePort < 1 || !Number.isInteger(slot) || slot < 0 || port > 65535)
                throw new RangeError(`Invalid dedicated worker HTTPS port for worker ${server.workerId}.`);
            if (configured.some(([shared]) => shared === port))
                throw new Error(`Dedicated worker HTTPS port ${port} collides with a shared HTTP/HTTPS port.`);
            server.workerHttpsPort = port;
            http.createServer(port, true);
        }
        await Promise.all(http.nativeListeners().map(([port, listener]) => {
            if (listener.listening) return;
            return new Promise((resolve, reject) => {
                const onError = error => { listener.off('listening', onListening); reject(error); };
                const onListening = () => { listener.off('error', onError); resolve(); };
                listener.once('error', onError);
                listener.once('listening', onListening);
                try { listener.listen(port, listener.options?.address || process.env.BIND_IP || server.bindIp || '0.0.0.0'); }
                catch (error) { listener.off('error', onError); listener.off('listening', onListening); reject(error); }
            });
        }));
    });
    const stop = () => serialize(() => Promise.all(http.nativeListeners().filter(([, listener]) => listener.listening)
        .map(([, listener]) => new Promise((resolve, reject) => {
            listener.close(error => error ? reject(error) : resolve());
            server.emit?.('edgeListenerClosing', { listener });
        }))));
    const onCordon = ({ value }) => {
        cordoned = Boolean(value);
    };
    http.start = start;
    http.stop = stop;
    server.http = http;
    if (typeof server.on === 'function') {
        server.on('state.cordon', onCordon);
        server.on('server.ready', start);
    }
    (server.shutdownHandlers ??= new Set()).add(async () => {
        cordoned = true;
        server.off?.('state.cordon', onCordon);
        server.off?.('server.ready', start);
        await stop();
    });
    if (typeof server.on !== 'function' || (server.isWorker === undefined && server.isPrimary === undefined)) await start();
    return http;
}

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

const fieldName = /^[!#$%&'*+.^_`|~0-9a-z-]+$/i;
const dnsName = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

function parseAuthority(authority) {
    if (typeof authority !== 'string') return;
    const match = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([0-9]{1,5}))?$/i.exec(authority);
    if (!match || match[0] !== authority) return;
    const [, name, port] = match;
    const bracketed = name.startsWith('[');
    const host = (bracketed ? name.slice(1, -1) : name).toLowerCase();
    if (bracketed ? isIP(host) !== 6 : !dnsName.test(host)) return;
    const originPort = port === undefined ? 443 : Number(port);
    if (originPort < 1 || originPort > 65535) return;
    try {
        const url = new URL(`https://${authority}`);
        if (!bracketed && url.hostname !== host) return;
        return { host: bracketed ? url.hostname.slice(1, -1) : host, port: originPort, explicitPort: port !== undefined };
    } catch {
        return undefined;
    }
}

function sameAuthority(first, second) {
    const a = parseAuthority(first);
    const b = parseAuthority(second);
    return Boolean(a && b && a.host === b.host && a.port === b.port);
}

function normalizeSniHost(host) {
    const name = String(host || '').trim().toLowerCase();
    if (name === '*' || name.startsWith('*.') && dnsName.test(name.slice(2))) return name;
    if (isIP(name) === 6) return parseAuthority(`[${name}]`)?.host;
    return parseAuthority(name)?.host;
}

function certificateCovers(certificate, host) {
    const now = Date.now();
    if (now < certificate.validFromDate.getTime() || now >= certificate.validToDate.getTime()) return false;
    return Boolean(isIP(host) ? certificate.checkIP(host)
        : certificate.checkHost(host, { subject: 'never', partialWildcards: false }));
}

function supportsHttp3Origin(identities, authority, boundPort, servername) {
    const origin = parseAuthority(authority);
    if (!origin) return false;
    const { host, port } = origin;
    const dot = host.indexOf('.');
    const identity = identities.get(host) || (dot > 0 ? identities.get('*' + host.slice(dot)) : undefined)
        || identities.get('*');
    if (!identity?.authoritative || port !== (identity.port || boundPort) ||
        !certificateCovers(identity.certificate, host)) return false;
    if (servername === undefined) return true;
    const selected = identities.get(servername) || identities.values().find(entry => entry.fallback);
    return Boolean(selected && (selected === identity || certificateCovers(selected.certificate, host)));
}

async function resolveHttp3Identity(server, host, organizationId) {
    if (typeof server.tls?.checkCertificate !== 'function') {
        throw new Error('CoCreate TLS certificate management is unavailable.');
    }
    let orgId = organizationId || server.organizationId;
    if (!orgId && typeof server.db?.getOrganizationId === 'function') {
        try { orgId = await server.db.getOrganizationId({ host }); }
        catch { /* Preserve the existing best-effort certificate lookup. */ }
    }
    const credentials = await server.tls.checkCertificate(host, orgId);
    if (!credentials?.valid || !credentials.cert || !credentials.key) {
        throw new Error(`No valid CoCreate TLS certificate is available for HTTP/3 host ${host}.`);
    }
    const key = createPrivateKey(credentials.key);
    const certificate = new X509Certificate(credentials.cert);
    if (!certificate.checkPrivateKey(key)) {
        throw new Error(`CoCreate TLS certificate and key do not match for HTTP/3 host ${host}.`);
    }
    return {
        key,
        cert: Buffer.from(credentials.cert),
        certificate,
        certificateHost: normalizeSniHost(credentials.domain || host),
        organizationId: orgId
    };
}

async function loadHttp3Identities(server, config, port) {
    let timer;
    const controller = new AbortController();
    const timeout = Number.isFinite(config.startTimeoutMs) &&
        config.startTimeoutMs >= 0 && config.startTimeoutMs <= 2147483647
        ? config.startTimeoutMs : 10000;
    try {
        return await Promise.race([
            resolveHttp3Identities(server, config, port, controller.signal),
            new Promise((_, reject) => {
                timer = setTimeout(() => {
                    const error = new Error('HTTP/3 certificate lookup timed out.');
                    controller.abort(error);
                    reject(error);
                }, timeout);
            })
        ]);
    } finally {
        clearTimeout(timer);
    }
}

async function resolveHttp3Identities(server, config, port, signal) {
    const hosts = normalizeHttp3Hosts(config, server);
    if (!hosts.length) throw new Error('Set http3.host or http3.hosts before enabling HTTP/3.');
    const sni = Object.create(null);
    const identities = new Map();
    const certificates = new Map();
    for (const entry of hosts) {
        signal.throwIfAborted();
        const host = normalizeSniHost(entry.host);
        const certificateHost = normalizeSniHost(entry.certificateHost || host);
        if (!host || !certificateHost || certificateHost === '*') {
            throw new Error('Each HTTP/3 host entry must name a certificate host.');
        }
        const key = JSON.stringify([certificateHost, entry.organizationId || server.organizationId]);
        if (!certificates.has(key)) {
            certificates.set(key, await resolveHttp3Identity(server, certificateHost, entry.organizationId));
        }
        const identity = certificates.get(key);
        const authority = parseAuthority(entry.host);
        const configuredPort = entry.port ?? (authority?.explicitPort ? authority.port : port);
        const authoritative = entry.authoritative !== false;
        const context = {
            keys: [identity.key],
            certs: [identity.cert],
            port: Number(configuredPort),
            authoritative,
            verifyPrivateKey: true,
            certificateHost: identity.certificateHost,
            organizationId: identity.organizationId
        };
        if (!Number.isInteger(context.port) || context.port < 0 || context.port > 65535) {
            throw new Error(`Invalid HTTP/3 origin port for ${host}.`);
        }
        const fallback = host.startsWith('*') || isIP(host) !== 0;
        identities.set(host, { ...identity, port: context.port, authoritative, fallback });
        if (fallback) {
            // IP clients omit SNI. Native QUIC selects exact DNS names and one fallback identity.
            if (sni['*'] && sni['*'].certs[0] !== identity.cert) {
                throw new Error('Native QUIC supports one default certificate for wildcard and IP origins.');
            }
            sni['*'] = context;
        } else {
            sni[host] = context;
        }
    }
    return { sni, identities };
}

function installCertificateRenewalHook(server, identities) {
    const ingress = server.ingress ??= {};
    const previous = ingress.createServer;
    const pending = new Map();
    const createServer = domain => {
        const result = previous?.call(ingress, domain);
        const host = normalizeSniHost(domain);
        const groups = new Map();
        for (const identity of identities.values()) {
            if (identity.certificateHost !== host) continue;
            const group = groups.get(identity.organizationId) || [];
            group.push(identity);
            groups.set(identity.organizationId, group);
        }
        for (const [organizationId, group] of groups) {
            const key = JSON.stringify([host, organizationId]);
            if (pending.has(key)) continue;
            const refresh = Promise.resolve()
                .then(() => resolveHttp3Identity(server, host, organizationId))
                .then(async identity => {
                    if (await server.quic?.refreshCertificate?.(host, identity)) {
                        for (const current of group) Object.assign(current, identity);
                    }
                })
                .catch(error => console.error(`[@cocreate/http] Failed to refresh HTTP/3 certificate for ${host}:`, error.message))
                .finally(() => pending.delete(key));
            pending.set(key, refresh);
        }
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
    constructor(stream, method, signal) {
        super();
        this.quicStream = stream;
        this.method = method;
        this.signal = signal;
        this.statusCode = 200;
        this.headersSent = false;
        this.headers = new Map();
    }

    setHeader(name, value) {
        if (this.headersSent) throw new Error('Cannot set headers after they are sent.');
        Http.validateHeaderName(name);
        for (const item of Array.isArray(value) ? value : [value]) Http.validateHeaderValue(name, item);
        this.headers.set(name.toLowerCase(), Array.isArray(value) ? value.map(String) : String(value));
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
    removeHeader(name) {
        if (this.headersSent) throw new Error('Cannot remove headers after they are sent.');
        this.headers.delete(String(name).toLowerCase());
    }

    writeContinue() { this.writeHead(100); }
    writeProcessing() { this.writeHead(102); }
    writeEarlyHints(headers) { this.writeHead(103, headers); }

    writeHead(statusCode, statusMessage, headers) {
        if (this.headersSent) throw new Error('Headers have already been sent.');
        if (statusMessage && typeof statusMessage === 'object') headers = statusMessage;
        this.statusCode = Number(statusCode);
        if (!Number.isInteger(this.statusCode) || this.statusCode < 100 || this.statusCode > 599) {
            throw new RangeError(`Invalid HTTP status code: ${statusCode}`);
        }
        if (this.statusCode === 101) throw new RangeError('HTTP/3 does not support status 101.');
        if (this.statusCode < 200) {
            try {
                const fields = new Map();
                for (const [name, value] of Object.entries(headers || {})) {
                    Http.validateHeaderName(name);
                    for (const item of Array.isArray(value) ? value : [value]) Http.validateHeaderValue(name, item);
                    fields.set(name.toLowerCase(), value);
                }
                if (this.quicStream.sendInformationalHeaders(this.getWireHeaders(fields)) === false) {
                    throw new Error('Native QUIC refused informational headers.');
                }
            } finally {
                this.statusCode = 200;
            }
            return this;
        }
        for (const [name, value] of Object.entries(headers || {})) this.setHeader(name, value);
        this.flushHeaders();
        return this;
    }

    getWireHeaders(fields) {
        const headers = { __proto__: null, ':status': String(this.statusCode) };
        const connectionFields = String(fields.get('connection') || '').toLowerCase()
            .split(',').map(name => name.trim());
        for (const [name, value] of fields) {
            if (http2ForbiddenHeaders.has(name) || connectionFields.includes(name)) continue;
            if (name === 'content-length' && (this.statusCode < 200 || this.statusCode === 204 || this.statusCode === 205)) continue;
            headers[name] = value;
        }
        if (this.statusCode === 205) headers['content-length'] = '0';
        return headers;
    }

    flushHeaders() {
        if (this.headersSent) return;
        if (!Number.isInteger(this.statusCode) || this.statusCode < 200 || this.statusCode > 599) {
            throw new RangeError(`Invalid final HTTP/3 status code: ${this.statusCode}`);
        }
        this.suppressBody = this.method === 'HEAD' || [204, 205, 304].includes(this.statusCode);
        if (this.quicStream.sendHeaders(this.getWireHeaders(this.headers), { terminal: this.suppressBody }) === false) {
            throw new Error('Native QUIC refused response headers.');
        }
        this.headersSent = true;
    }

    _write(chunk, _encoding, callback) {
        try {
            this.flushHeaders();
            if (this.suppressBody) return callback();
            this.quicStream.writer.write(chunk, { signal: this.signal }).then(() => callback(), callback);
        } catch (error) {
            callback(error);
        }
    }

    _final(callback) {
        try {
            this.flushHeaders();
            if (this.suppressBody) return callback();
            this.quicStream.writer.end({ signal: this.signal }).then(() => callback(), callback);
        } catch (error) {
            callback(error);
        }
    }

    _destroy(error, callback) {
        try {
            if (!this.writableFinished && !this.quicStream.destroyed) {
                this.quicStream.destroy(error, this.signal.aborted ? { code: H3_REQUEST_CANCELLED } : undefined);
            }
        } catch (destroyError) {
            error ??= destroyError;
        }
        callback(error);
    }
}

const H3_NO_ERROR = 0x100n;
const H3_REQUEST_CANCELLED = 0x10cn;
const H3_MESSAGE_ERROR = 0x10en;
const requestPseudoHeaders = new Set([':authority', ':method', ':scheme', ':path', ':protocol']);
const singletonRequestHeaders = new Set(['host', 'authorization', 'content-length', 'content-type', 'x-api-key']);

function parseHttp3Request(headers) {
    if (!headers || typeof headers !== 'object') return;
    const requestHeaders = Object.create(null);
    for (const [name, value] of Object.entries(headers)) {
        if (name.startsWith(':')) {
            if (!requestPseudoHeaders.has(name) || typeof value !== 'string') return;
            continue;
        }
        const values = Array.isArray(value) ? value : [value];
        if (!fieldName.test(name) || name !== name.toLowerCase() || !values.length ||
            values.some(item => typeof item !== 'string' || /[\x00-\x08\x0a-\x1f\x7f]|^[ \t]|[ \t]$/.test(item))) return;
        if (http2ForbiddenHeaders.has(name) && !(name === 'te' && values.length === 1 && values[0].toLowerCase() === 'trailers')) return;
        if (singletonRequestHeaders.has(name) && Array.isArray(value)) return;
        requestHeaders[name] = name === 'cookie' ? values.join('; ') : values.join(', ');
    }

    const method = headers[':method'];
    const authority = headers[':authority'] ?? requestHeaders.host;
    const origin = parseAuthority(authority);
    const path = headers[':path'];
    const scheme = headers[':scheme'];
    const protocol = headers[':protocol'];
    if (!origin || typeof method !== 'string' || !fieldName.test(method) ||
        (requestHeaders.host !== undefined && !sameAuthority(authority, requestHeaders.host)) ||
        (requestHeaders['content-length'] !== undefined && !/^\d+$/.test(requestHeaders['content-length']))) return;
    if (method === 'CONNECT' && protocol === undefined) {
        if (!headers[':authority'] || !origin.explicitPort || path !== undefined || scheme !== undefined) return;
    } else {
        if (protocol !== undefined && (method !== 'CONNECT' || !fieldName.test(protocol) || !headers[':authority'])) return;
        if (scheme !== 'https' || typeof path !== 'string' ||
            !(method === 'OPTIONS' && path === '*' || path.startsWith('/') &&
                !/[\x00-\x20\x7f#\\]/.test(path) && !/%(?![a-f0-9]{2})/i.test(path))) return;
    }
    requestHeaders.host = authority;
    return { method, path, authority, requestHeaders };
}

export async function handleHttp3Request(server, stream, headers = stream?.headers, supportsOrigin, isCordoned) {
    const parsedRequest = parseHttp3Request(headers);
    if (!parsedRequest) {
        stream.closed?.catch(() => {});
        stream.destroy(new Error('Malformed HTTP/3 request headers.'), { code: H3_MESSAGE_ERROR });
        return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    const response = new Http3Response(stream, parsedRequest.method, signal);
    const abort = error => {
        if (response.writableFinished || signal.aborted) return;
        const reason = error instanceof Error ? error : new Error('Native QUIC request terminated.');
        controller.abort(reason);
        if (!response.destroyed) response.destroy(reason);
    };
    stream.onerror = abort;
    stream.onreset = abort;
    stream.onstopsending = abort;
    stream.closed?.then(() => abort(), abort);
    let requestBodyEnded = false;
    response.once('finish', () => {
        if (!requestBodyEnded && !stream.destroyed) stream.stopSending?.(H3_NO_ERROR);
    });
    const completed = finished(response, { cleanup: true });

    const handling = Promise.resolve().then(async () => {
        if (signal.aborted) return;
        if (isCordoned?.()) return response.writeHead(503).end();
        if (stream.early || parsedRequest.requestHeaders['early-data'] !== undefined) return response.writeHead(425).end();
        if (parsedRequest.method === 'CONNECT') return response.writeHead(501).end();
        if (supportsOrigin && !supportsOrigin(parsedRequest.authority)) return response.writeHead(421).end();
        const request = {
            url: parsedRequest.path,
            method: parsedRequest.method,
            headers: parsedRequest.requestHeaders,
            httpVersion: '3.0',
            httpVersionMajor: 3,
            socket: { encrypted: true, alpnProtocol: 'h3' },
            signal,
            async *[Symbol.asyncIterator]() {
                for await (const batch of stream) {
                    signal.throwIfAborted();
                    for (const chunk of batch) yield asBuffer(chunk);
                }
                requestBodyEnded = true;
            }
        };
        await handleRequest(server, request, response);
    }).catch(error => {
        if (response.destroyed) return;
        if (!response.headersSent) response.writeHead(500).end();
        else response.destroy(error);
    }).finally(() => { if (!response.writableEnded && !response.destroyed) response.end(); });
    try {
        await Promise.all([completed, handling]);
    } catch (error) {
        if (!signal.aborted) throw error;
    }
}

function asBuffer(chunk) {
    if (Buffer.isBuffer(chunk)) return chunk;
    if (ArrayBuffer.isView(chunk)) return Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    return Buffer.from(chunk);
}

/**
 * Handles inbound HTTP requests at the server edge.
 * @param {object} server - CoCreate server instance.
 * @param {import('node:http').IncomingMessage} request - Incoming HTTP request.
 * @param {import('node:http').ServerResponse} response - HTTP response.
 * @returns {Promise<void>}
 * @environment server
 */
async function handleRequest(server, request, response) {
    try {
        const rawUrl = request.url || '/';
        if (request.headers['early-data'] !== undefined) return response.writeHead(425).end();
        const protocol = request.headers[':scheme'] || (request.socket?.encrypted ? 'https' : 'http');
        const requestUrl = new URL(rawUrl, `${protocol}://${request.headers.host || 'localhost'}`);
        const pathname = requestUrl.pathname;

        if (server.tls?.checkOrganizationAccess) {
            const access = await server.tls.checkOrganizationAccess(request.headers.host);
            if (access.allowed === false) {
                response.writeHead(402, {
                    'Content-Type': 'application/json; charset=utf-8',
                    'Cache-Control': 'no-store',
                    'Account-Balance': 'false'
                });
                response.end(JSON.stringify({
                    error: 'Organization balance depleted',
                    organizationBalance: false,
                    balance: access.balance,
                    currency: access.currency
                }));
                return;
            }
        }

        if (pathname === '/' && request.method === 'POST') {
            return handleTransport(server, request, response, requestUrl);
        }

        request.signal?.throwIfAborted();
        if (response.destroyed) return;
        if (request.rawBody === undefined && request.method !== 'GET' && request.method !== 'HEAD') {
            request.rawBody = await readRequestBody(request);
        }
        request.signal?.throwIfAborted();
        return server.files.send(request, response, requestUrl);
    } catch (error) {
        if (response.destroyed || request.signal?.aborted) return;
        console.error('[@cocreate/http] Edge request routing error:', error);
        if (!response.headersSent) {
            response.writeHead(500, { 'Content-Type': 'text/plain' });
        }
        response.end('Internal Error: Request routing failed');
    }
}

async function readRequestBody(request) {
    const chunks = [];
    for await (const chunk of request) chunks.push(asBuffer(chunk));
    return chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
}

async function handleTransport(server, request, response, requestUrl) {
    let payload;
    try {
        const chunks = [];
        let size = 0;
        for await (const chunk of request) {
            const buffer = asBuffer(chunk);
            size += buffer.length;
            if (size > 1024 * 1024) {
                return sendJson(response, 413, { error: 'Request body exceeds 1 MiB.' });
            }
            chunks.push(buffer);
        }

        request.rawBody = Buffer.concat(chunks);
        payload = JSON.parse(request.rawBody.toString('utf8'));
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error();
        if (typeof payload.execute !== 'string' || !payload.execute.trim()) {
            return sendJson(response, 400, { error: 'execute is required' });
        }
        if (hasDestinationExpression(payload.server) || hasDestinationExpression(payload.worker)) {
            return sendJson(response, 400, { error: 'Destination expressions require server code.' });
        }
        payload.uuid ||= uuid();
    } catch {
        return sendJson(response, 400, { error: 'A valid JSON CoCreate payload is required.' });
    }

    try {
        const host = requestUrl.hostname;
        let organizationId;
        try { organizationId = await server.db.getOrganizationId({ host }); }
        catch {
            return sendJson(response, 404, { error: 'Organization not found for this host.' });
        }
        if (!organizationId) {
            return sendJson(response, 404, { error: 'Organization not found for this host.' });
        }

        const bearer = request.headers.authorization?.match(/^Bearer\s+(\S+)$/i)?.[1];
        const token = bearer || getCookieToken(request.headers.cookie);
        payload.organizationId = organizationId;
        payload.host = host;
        payload.clientId ??= request.headers['x-cocreate-client-id'];
        delete payload.token;
        delete payload.authenticated;
        delete payload.apiKey;
        if (token && server.authenticate?.execute) {
            try {
                await server.authenticate.execute(payload, token);
            } catch { delete payload.userId; /* Invalid sessions remain anonymous. */ }
        } else delete payload.userId;
        const userId = payload.userId;
        const authenticated = payload.authenticated === true;
        const exchangedApiKey = authenticated ? payload.apiKey : undefined;
        delete payload.authenticated;
        delete payload.apiKey;

        const apiKeyHeader = request.headers['x-api-key'];
        if (bearer && apiKeyHeader && bearer !== apiKeyHeader && !userId) {
            return sendJson(response, 401, { error: 'Conflicting API keys were provided.' });
        }
        const apiKey = apiKeyHeader || exchangedApiKey || (userId || authenticated ? undefined : bearer);
        if (apiKey !== undefined && (typeof apiKey !== 'string' || !apiKey.trim())) {
            return sendJson(response, 401, { error: 'A valid API key is required.' });
        }

        if (payload.execute === 'connect') {
            if (!authenticated) {
                return sendJson(response, 401, {
                    execute: 'connect', uuid: payload.uuid, success: false,
                    error: 'Authentication failed.'
                });
            }
            response.setHeader('Cache-Control', 'no-store');
            return sendJson(response, 200, {
                execute: 'connect', uuid: payload.uuid, success: true,
                ...(userId !== undefined ? { userId } : {}),
                ...(exchangedApiKey ? { apiKey: exchangedApiKey } : {})
            });
        }

        const authorizationPayload = { ...payload };
        delete authorizationPayload.authorize;
        delete authorizationPayload.apiKey;
        if (apiKey) authorizationPayload.apiKey = apiKey;
        if (userId) authorizationPayload.userId = userId;
        else delete authorizationPayload.userId;

        const authorized = await server.authorize.request(authorizationPayload);
        delete authorizationPayload.apiKey;
        if (authorized !== true)
            throw Object.assign(new Error('Operation is not authorized.'), { code: 'AUTHORIZATION_DENIED' });
        const operationRequest = authorizationPayload;
        operationRequest.uuid = payload.uuid;

        if (response.destroyed || response.writableEnded || operationRequest.signal?.aborted) return;
        if (server.responseListeners.has(operationRequest.uuid)) {
            return sendJson(response, 409, { error: 'A request with this UUID is already being handled.' });
        }

        let complete;
        const responsePromise = new Promise(resolve => { complete = resolve; });
        const unregister = () => {
            if (server.responseListeners.get(operationRequest.uuid) === respond) server.responseListeners.delete(operationRequest.uuid);
            complete();
        };
        const respond = result => {
            try {
                const failed = result?.success === false || hasErrors(result?.error);
                const responsePayload = exchangedApiKey && result && typeof result === 'object'
                    ? { ...result, apiKey: exchangedApiKey }
                    : result;
                sendJson(response, failed ? 400 : 200, responsePayload);
            } finally {
                unregister();
            }
        };
        server.responseListeners.set(operationRequest.uuid, respond);
        response.once('close', unregister);
        const dispatch = async () => {
            try {
                const { emitted, result } = await dispatchPayload(server, operationRequest);
                if (!emitted && server.responseListeners.get(operationRequest.uuid) === respond) {
                    const envelope = result && typeof result === 'object'
                        ? { ...operationRequest, ...result, uuid: operationRequest.uuid }
                        : { ...operationRequest, ...(result === undefined ? {} : { result }) };
                    await server.send(envelope);
                }
            } catch (error) {
                if (server.responseListeners.get(operationRequest.uuid) === respond) {
                    await server.send({ ...operationRequest, success: false, error: error.message });
                }
            }
        };
        try {
            await Promise.race([responsePromise, dispatch().then(() => responsePromise)]);
        } finally {
            unregister();
            response.off?.('close', unregister);
        }
    } catch (error) {
        if (response.writableEnded || response.destroyed || request.signal?.aborted) return;
        if (error.code === 'AUTHORIZATION_DENIED') {
            return sendJson(response, 403, { error: error.message });
        }
        if (error.code === 'HTTP_HANDLER_NOT_FOUND') {
            return sendJson(response, 404, { error: error.message });
        }
        console.error('[@cocreate/http] HTTP transport request failed:', error);
        return sendJson(response, 500, { error: 'Unable to process the transport request.' });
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

function sendJson(response, status, body, headers = {}) {
    if (response.writableEnded || response.destroyed) return;
    response.writeHead(status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        ...headers
    });
    response.end(JSON.stringify(body));
}

export default { init };
