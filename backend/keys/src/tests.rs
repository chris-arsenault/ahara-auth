use super::*;
use rand::rngs::StdRng;
use rand::SeedableRng;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::EncodePublicKey;
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};

#[test]
fn generated_key_parses_and_matches_its_hash() {
    let mut rng = StdRng::seed_from_u64(1);
    let key = generate(&mut rng);
    let (id, secret) = parse(&key.full).unwrap();
    assert_eq!(id, key.id);
    assert!(secret_matches(secret, &key.secret_hash));
    assert!(!secret_matches("wrong", &key.secret_hash));
    assert!(!key.full.contains(&key.secret_hash));
}

#[test]
fn secrets_with_underscores_still_parse() {
    let (id, secret) = parse("ahara_abcdefghijklmnop_a_b-c").unwrap();
    assert_eq!((id, secret), ("abcdefghijklmnop", "a_b-c"));
}

#[test]
fn malformed_keys_are_rejected() {
    for key in [
        "",
        "ahara_",
        "ahara_abcdefghijklmnop",
        "ahara_abcdefghijklmnop_",
        "ahara_ABCDEFGHIJKLMNOP_secret",
        "ahara_short_secret",
        "other_abcdefghijklmnop_secret",
        "eyJhbGciOiJSUzI1NiJ9.e30.sig",
    ] {
        assert!(parse(key).is_none(), "{key}");
    }
}

#[test]
fn keys_differ_between_generations() {
    let mut rng = StdRng::seed_from_u64(2);
    assert_ne!(generate(&mut rng).full, generate(&mut rng).full);
}

fn claims() -> Claims {
    let owner = Owner {
        sub: "sub-1",
        username: "user",
        key_id: "abcdefghijklmnop",
    };
    Claims::new(
        "https://api.account.ahara.io",
        owner,
        "https://arconis.ahara.io",
        &["read".to_string(), "write".to_string()],
        vec!["arconis:admin".to_string()],
        1_000,
        "jti-1".to_string(),
    )
}

#[test]
fn claims_mirror_an_access_token() {
    let value = serde_json::to_value(claims()).unwrap();
    assert_eq!(value["token_use"], "access");
    assert_eq!(value["scope"], "read write");
    assert_eq!(value["ahara_roles"], serde_json::json!(["arconis:admin"]));
    assert_eq!(value["exp"], 1_000 + TOKEN_LIFETIME_SECS);
    assert_eq!(value["aud"], "https://arconis.ahara.io");

    let no_roles = Claims::new(
        "https://api.account.ahara.io",
        Owner {
            sub: "sub-1",
            username: "user",
            key_id: "abcdefghijklmnop",
        },
        "https://arconis.ahara.io",
        &[],
        vec![],
        1_000,
        "jti-2".to_string(),
    );
    assert!(serde_json::to_value(no_roles)
        .unwrap()
        .get("ahara_roles")
        .is_none());
}

#[test]
fn signed_token_verifies_against_the_published_jwks() {
    let mut rng = StdRng::seed_from_u64(3);
    let private = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let der = private.to_public_key().to_public_key_der().unwrap();

    let input = signing_input("kid-1", &claims());
    let signature = SigningKey::<Sha256>::new(private).sign(input.as_bytes());
    let token = assemble(&input, &signature.to_bytes());

    let jwks = jwks("kid-1", der.as_bytes()).unwrap();
    let jwk = &jwks["keys"][0];
    assert_eq!(jwk["kid"], "kid-1");
    assert_eq!(jwk["alg"], "RS256");
    let decode = |field: &str| {
        BigUint::from_bytes_be(
            &URL_SAFE_NO_PAD
                .decode(jwk[field].as_str().unwrap())
                .unwrap(),
        )
    };
    let public = RsaPublicKey::new(decode("n"), decode("e")).unwrap();

    let (signed, sig) = token.rsplit_once('.').unwrap();
    let sig = Signature::try_from(URL_SAFE_NO_PAD.decode(sig).unwrap().as_slice()).unwrap();
    VerifyingKey::<Sha256>::new(public)
        .verify(signed.as_bytes(), &sig)
        .unwrap();

    let header: serde_json::Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(signed.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["kid"], "kid-1");
}
