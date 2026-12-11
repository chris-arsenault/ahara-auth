//! Echo endpoint for probe.account.ahara.io, the test product wired only
//! through the ahara-tf-patterns alb-api key rules and edge module. It shows
//! which token reached it after the ALB accepted the request.

use axum::http::{header, HeaderMap};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

const ECHOED: [&str; 9] = [
    "iss",
    "sub",
    "username",
    "aud",
    "client_id",
    "key_id",
    "scope",
    "token_use",
    "exp",
];

pub fn describe(headers: &HeaderMap) -> serde_json::Value {
    let claims = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|token| token.split('.').nth(1))
        .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .unwrap_or_default();
    let echoed: serde_json::Map<_, _> = ECHOED
        .iter()
        .filter_map(|name| claims.get(*name).map(|v| (name.to_string(), v.clone())))
        .collect();
    let via_key = headers.get("x-ahara-auth").and_then(|v| v.to_str().ok()) == Some("key");
    serde_json::json!({"claims": echoed, "viaKey": via_key})
}

pub async fn probe(headers: HeaderMap) -> Json<serde_json::Value> {
    Json(describe(&headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echoes_selected_claims_and_the_key_marker() {
        let payload =
            URL_SAFE_NO_PAD.encode(r#"{"iss":"i","aud":"a","key_id":"k","email":"hidden"}"#);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer h.{payload}.s").parse().unwrap(),
        );
        headers.insert("x-ahara-auth", "key".parse().unwrap());
        let described = describe(&headers);
        assert_eq!(
            described["claims"],
            serde_json::json!({"iss":"i","aud":"a","key_id":"k"})
        );
        assert_eq!(described["viaKey"], true);
    }

    #[test]
    fn tolerates_requests_without_a_token() {
        let described = describe(&HeaderMap::new());
        assert_eq!(described["claims"], serde_json::json!({}));
        assert_eq!(described["viaKey"], false);
    }
}
