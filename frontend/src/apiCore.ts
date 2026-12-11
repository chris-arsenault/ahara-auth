/**
 * The only module that calls fetch. The account API, the Cognito token
 * endpoint and the Cognito user API all go through these helpers.
 */

export type FetchLike = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>;

export type AccessTokenRequest = Partial<{
  forceRefresh: boolean;
}>;

export type ApiRequestOptions = Partial<{
  method: string;
  body: unknown;
}>;

type ApiErrorPayload = Partial<{
  error: string;
  message: string;
  __type: string;
  error_description: string;
}>;

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.name = "ApiClientError";
  }
}

export function isMfaRequiredError(error: unknown): boolean {
  return (
    error instanceof ApiClientError &&
    error.status === 403 &&
    error.code === "mfa_required"
  );
}

export function errorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}

export function defaultFetch(input: RequestInfo | URL, init?: RequestInit) {
  return globalThis.fetch(input, init);
}

/** POST application/x-www-form-urlencoded, returning the JSON body. */
export async function postForm<T>(
  url: string,
  fields: Record<string, string>,
  fetchImpl: FetchLike = defaultFetch,
): Promise<T> {
  const response = await fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(fields).toString(),
  });
  if (!response.ok) {
    throw await apiError(response);
  }
  return (await response.json()) as T;
}

/** POST a JSON body with explicit headers, returning the JSON body. */
export async function postJson<T>(
  url: string,
  headers: Record<string, string>,
  body: unknown,
  fetchImpl: FetchLike = defaultFetch,
): Promise<T> {
  const response = await fetchImpl(url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw await apiError(response);
  }
  const text = await response.text();
  return (text ? JSON.parse(text) : {}) as T;
}

export type AuthenticatedRequest = {
  url: string;
  getAccessToken: (request?: AccessTokenRequest) => Promise<string | null>;
  requestOptions: ApiRequestOptions;
  fetchImpl: FetchLike;
};

/**
 * Sends a bearer-authenticated request. A 401 forces one token refresh and
 * one retry; a second 401 is thrown to the caller.
 */
export async function authenticatedRequest<T>({
  url,
  getAccessToken,
  requestOptions,
  fetchImpl,
}: AuthenticatedRequest): Promise<T> {
  const token = await getAccessToken();
  if (!token) {
    throw new ApiClientError(401, "unauthorized", "Sign-in required");
  }
  let response = await fetchImpl(url, requestParts(token, requestOptions));
  if (response.status === 401) {
    const refreshed = await getAccessToken({ forceRefresh: true });
    if (refreshed) {
      response = await fetchImpl(url, requestParts(refreshed, requestOptions));
    }
  }
  if (!response.ok) {
    throw await apiError(response);
  }
  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

function requestParts(token: string, request: ApiRequestOptions): RequestInit {
  const headers = new Headers({ authorization: `Bearer ${token}` });
  let body: string | undefined;
  if (request.body !== undefined) {
    headers.set("content-type", "application/json");
    body = JSON.stringify(request.body);
  }
  return { method: request.method ?? "GET", headers, body };
}

async function apiError(response: Response) {
  let payload: ApiErrorPayload = {};
  try {
    payload = (await response.json()) as ApiErrorPayload;
  } catch {
    payload = {};
  }
  const code = payload.error ?? cognitoErrorCode(payload.__type) ?? "api_error";
  const message =
    payload.message ??
    payload.error_description ??
    (response.statusText || `Request failed (${response.status})`);
  return new ApiClientError(response.status, code, message);
}

/** Cognito's __type looks like "prefix#CodeMismatchException" or just the name. */
function cognitoErrorCode(type: string | undefined) {
  return type ? type.split("#").pop() : undefined;
}
