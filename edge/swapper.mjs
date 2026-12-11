// Edge key swapper: CloudFront viewer-request function (Lambda@Edge).
//
// A request carrying `Authorization: Bearer ahara_...` has its key exchanged
// for a short-lived JWT at the key token endpoint; the request then continues
// to the ALB with that JWT and `X-Ahara-Auth: key`, which selects the ALB rule
// that checks the key issuer. Every other request passes unchanged, minus any
// client-sent X-Ahara-Auth. The ALB, not this function, decides access.

import { createHash } from "node:crypto";
import config from "./config.json" with { type: "json" };

const KEY_PREFIX = "Bearer ahara_";
const MARKER = "x-ahara-auth";
const REFRESH_MARGIN_SECONDS = 60;
const CACHE_LIMIT = 500;

// Exchanged tokens by sha256(key, resource), reused until shortly before
// they expire. Holds only hashes of keys.
const cache = new Map();

export function cacheKey(apiKey, resource) {
  return createHash("sha256").update(`${apiKey}\n${resource}`).digest("hex");
}

export function cached(store, id, now) {
  const entry = store.get(id);
  if (entry && entry.expiresAt - REFRESH_MARGIN_SECONDS > now) {
    return entry.token;
  }
  store.delete(id);
  return undefined;
}

export function remember(store, id, token, expiresAt) {
  if (store.size >= CACHE_LIMIT) {
    store.delete(store.keys().next().value);
  }
  store.set(id, { token, expiresAt });
}

function refusal(status, error, description) {
  return {
    status: String(status),
    statusDescription: status === 401 ? "Unauthorized" : "Bad Gateway",
    headers: {
      "content-type": [{ key: "Content-Type", value: "application/json" }],
      "cache-control": [{ key: "Cache-Control", value: "no-store" }],
      ...(status === 401 && {
        "www-authenticate": [
          { key: "WWW-Authenticate", value: `Bearer error="invalid_token", error_description="${description}"` },
        ],
      }),
    },
    body: JSON.stringify({ error, message: description }),
  };
}

export async function exchange(apiKey, resource, fetchImpl = fetch) {
  const response = await fetchImpl(config.tokenUrl, {
    method: "POST",
    headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
    body: JSON.stringify({ resource }),
    signal: AbortSignal.timeout(config.timeoutMs),
  });
  if (response.status === 401 || response.status === 403 || response.status === 400) {
    return { refused: true };
  }
  if (!response.ok) {
    throw new Error(`token endpoint returned ${response.status}`);
  }
  const body = await response.json();
  return { token: body.access_token, expiresIn: body.expires_in };
}

export function makeHandler({ store = cache, exchangeImpl = exchange, clock = () => Date.now() / 1000 } = {}) {
  return async (event) => {
    const request = event.Records[0].cf.request;
    delete request.headers[MARKER];

    const authorization = request.headers.authorization?.[0]?.value ?? "";
    if (!authorization.startsWith(KEY_PREFIX)) {
      return request;
    }
    const apiKey = authorization.slice("Bearer ".length);
    const resource = `https://${request.headers.host[0].value}`;
    const id = cacheKey(apiKey, resource);
    const now = clock();

    let token = cached(store, id, now);
    if (!token) {
      let result;
      try {
        result = await exchangeImpl(apiKey, resource);
      } catch {
        return refusal(502, "key_exchange_failed", "the API key could not be exchanged");
      }
      if (result.refused) {
        return refusal(401, "invalid_key", "the API key is invalid, expired, revoked or not valid for this app");
      }
      token = result.token;
      remember(store, id, token, now + result.expiresIn);
    }

    request.headers.authorization = [{ key: "Authorization", value: `Bearer ${token}` }];
    request.headers[MARKER] = [{ key: "X-Ahara-Auth", value: "key" }];
    return request;
  };
}

export const handler = makeHandler();
