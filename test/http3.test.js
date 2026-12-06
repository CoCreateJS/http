import assert from 'node:assert/strict';
import test from 'node:test';
import { handleHttp3Request } from '../src/index.js';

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
