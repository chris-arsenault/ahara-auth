import assert from "node:assert/strict";
import { test } from "node:test";
import { cached, makeHandler, remember } from "./swapper.mjs";

const KEY = "ahara_abcdefghijklmnop_secret";

function event(headers) {
  const lowered = Object.fromEntries(
    Object.entries({ host: "arconis.ahara.io", ...headers }).map(([name, value]) => [
      name.toLowerCase(),
      [{ key: name, value }],
    ]),
  );
  return { Records: [{ cf: { request: { uri: "/mcp", method: "POST", headers: lowered } } }] };
}

function handler(exchangeImpl, now = 1000) {
  const calls = [];
  const store = new Map();
  const wrapped = async (key, resource) => {
    calls.push({ key, resource });
    return exchangeImpl(key, resource);
  };
  return { run: makeHandler({ store, exchangeImpl: wrapped, clock: () => now }), calls, store };
}

test("passes requests without a key and strips a client-sent marker", async () => {
  const { run, calls } = handler(() => assert.fail("no exchange"));
  const request = await run(event({ Authorization: "Bearer eyJ.cognito.jwt", "X-Ahara-Auth": "key" }));
  assert.equal(request.headers.authorization[0].value, "Bearer eyJ.cognito.jwt");
  assert.equal(request.headers["x-ahara-auth"], undefined);
  assert.equal(calls.length, 0);
});

test("passes anonymous requests unchanged", async () => {
  const { run } = handler(() => assert.fail("no exchange"));
  const request = await run(event({}));
  assert.equal(request.headers.authorization, undefined);
});

test("swaps a key for a token for the requested host and marks it", async () => {
  const { run, calls } = handler(async () => ({ token: "jwt-1", expiresIn: 900 }));
  const request = await run(event({ Authorization: `Bearer ${KEY}` }));
  assert.deepEqual(calls, [{ key: KEY, resource: "https://arconis.ahara.io" }]);
  assert.equal(request.headers.authorization[0].value, "Bearer jwt-1");
  assert.equal(request.headers["x-ahara-auth"][0].value, "key");
  assert.equal(request.headers.host[0].value, "arconis.ahara.io");
});

test("reuses a cached token until shortly before it expires", async () => {
  let n = 0;
  const { run, calls } = handler(async () => ({ token: `jwt-${++n}`, expiresIn: 900 }));
  await run(event({ Authorization: `Bearer ${KEY}` }));
  const again = await run(event({ Authorization: `Bearer ${KEY}` }));
  assert.equal(again.headers.authorization[0].value, "Bearer jwt-1");
  assert.equal(calls.length, 1);

  const store = new Map();
  remember(store, "id", "jwt", 1900);
  assert.equal(cached(store, "id", 1830), "jwt");
  assert.equal(cached(store, "id", 1841), undefined);
  assert.equal(store.size, 0);
});

test("refuses a rejected key with 401 and a bearer challenge", async () => {
  const { run } = handler(async () => ({ refused: true }));
  const response = await run(event({ Authorization: `Bearer ${KEY}` }));
  assert.equal(response.status, "401");
  assert.match(response.headers["www-authenticate"][0].value, /^Bearer error="invalid_token"/);
  assert.doesNotMatch(response.body, /secret/);
});

test("answers 502 when the token endpoint fails", async () => {
  const { run } = handler(async () => {
    throw new Error("down");
  });
  const response = await run(event({ Authorization: `Bearer ${KEY}` }));
  assert.equal(response.status, "502");
});

test("never caches a refused key", async () => {
  const { run, store } = handler(async () => ({ refused: true }));
  await run(event({ Authorization: `Bearer ${KEY}` }));
  assert.equal(store.size, 0);
});
