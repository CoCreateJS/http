import assert from 'node:assert/strict';
import test from 'node:test';
import HTTP from '../src/index.js';

function createServer(tls, files = { send() { assert.fail('File should not receive a denied request.'); } }) {
    return {
        on() {}, off() {}, isWorker: true, isPrimary: true,
        config: { get: key => key === 'ports' ? { http: 18080, https: 18443 } : undefined },
        tls: { createHttpsOptions: () => ({}), ...tls },
        files
    };
}

test('HTTP redirects challenge-shaped paths to HTTPS like other paths', async () => {
    const server = createServer();
    const http = await HTTP.init(server);
    let status;
    let headers;

    http[18080].emit('request', {
        url: '/.well-known/acme-challenge/token?check=1',
        headers: { host: 'tenant.example' }
    }, {
        writeHead(code, values) { status = code; headers = values; },
        end() {}
    });

    assert.equal(status, 301);
    assert.equal(headers.Location, 'https://tenant.example:18443/.well-known/acme-challenge/token?check=1');
});

test('organization access checks also apply to challenge-shaped HTTPS paths', async () => {
    let checkedHost;
    const server = createServer({
        async checkOrganizationAccess(host) {
            checkedHost = host;
            return { allowed: false, balance: 0 };
        }
    });
    const http = await HTTP.init(server);
    const responseResult = Promise.withResolvers();
    const response = {
        destroyed: false,
        headersSent: false,
        setHeader() {},
        writeHead(status) { this.statusCode = status; this.headersSent = true; },
        end(body) { this.body = body; responseResult.resolve(); }
    };

    http[18443].emit('request', {
        url: '/.well-known/acme-challenge/token?check=1',
        method: 'GET',
        headers: { host: 'tenant.example' },
        socket: { encrypted: true }
    }, response);
    await responseResult.promise;

    assert.equal(checkedHost, 'tenant.example');
    assert.equal(response.statusCode, 402);
    assert.equal(JSON.parse(response.body).organizationBalance, false);
});
