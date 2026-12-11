type RuntimeGlobal<T> = T | undefined;

type RuntimeConfig = Partial<{
  apiBaseUrl: string;
  cognitoDomain: string;
  cognitoClientId: string;
  cognitoRegion: string;
  appBaseUrl: string;
}>;

declare global {
  interface Window {
    __APP_CONFIG__: RuntimeGlobal<RuntimeConfig>;
  }
}

const runtimeConfig =
  typeof window !== "undefined" ? window.__APP_CONFIG__ : undefined;

const readRuntime = (value?: string) =>
  value && value.trim().length > 0 ? value.trim() : undefined;

const trimSlash = (value: string) => {
  let end = value.length;
  while (end > 0 && value[end - 1] === "/") {
    end -= 1;
  }
  return value.slice(0, end);
};

const currentOrigin = () =>
  typeof window !== "undefined" ? window.location.origin : "";

export const config = {
  apiBaseUrl: trimSlash(
    readRuntime(runtimeConfig?.apiBaseUrl) ??
      import.meta.env.VITE_API_BASE_URL ??
      "",
  ),
  cognitoDomain: trimSlash(
    readRuntime(runtimeConfig?.cognitoDomain) ??
      import.meta.env.VITE_COGNITO_DOMAIN ??
      "",
  ),
  cognitoClientId:
    readRuntime(runtimeConfig?.cognitoClientId) ??
    import.meta.env.VITE_COGNITO_CLIENT_ID ??
    "",
  cognitoRegion:
    readRuntime(runtimeConfig?.cognitoRegion) ??
    import.meta.env.VITE_COGNITO_REGION ??
    "",
  appBaseUrl: trimSlash(
    readRuntime(runtimeConfig?.appBaseUrl) ??
      import.meta.env.VITE_APP_BASE_URL ??
      currentOrigin(),
  ),
};

export type AppConfig = typeof config;
