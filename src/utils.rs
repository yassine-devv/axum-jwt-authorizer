use crate::{
    errors::{ApiError, JwkError, JwtTokenVerifyError},
    models::{Jwk, Jwks, JwtHeader, JwtPayload},
};
use axum::{body::Body, response::Response};
use base64::{Engine, engine::general_purpose};
use http::StatusCode;
use jsonwebtoken::{DecodingKey, Validation};
use regex::Regex;
use serde::de::DeserializeOwned;

pub async fn make_api_call<T>(url: &str) -> Result<T, ApiError>
where
    T: DeserializeOwned, //T its a type that owns its data
{
    let res = reqwest::get(url).await?.error_for_status()?;

    let data = res.json::<T>().await?;

    Ok(data)
}

pub fn handle_api_resp<T>(resp: Result<T, ApiError>, message: &str) -> Result<T, Response> {
    match resp {
        Ok(data) => Ok(data),
        Err(_) => {
            let body = serde_json::json!({
                "message": &message,
                "code": 500
            });

            let response = Response::builder()
                .status(500)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();

            Err(response)
        }
    }
}

// pub fn validate_jwt_cert(jwt: &str, jwk: &Jwk) -> Result<JwtPayload, JwtTokenVerifyError> {
//     // get the correct algorithm
//     let alg =
//         Algorithm::from_str(&jwk.alg).map_err(|_| JwtTokenVerifyError::UnsupportedAlgorithm)?;

//     let mut validation_config = Validation::new(alg);
//     validation_config.validate_exp = true;
//     validation_config.validate_aud = false;

//     // extract cert x5c
//     let x5c_list = jwk.x5c.as_ref().ok_or(JwtTokenVerifyError::InvalidKey)?;
//     let x5c = x5c_list.first().ok_or(JwtTokenVerifyError::InvalidKey)?;

//     let cert = format!(
//         "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
//         &x5c.trim()
//     );

//     let cert_bytes = cert.as_bytes();

//     // 3. Usa il metodo specifico per il PEM
//     // Questo metodo internamente si occupa di gestire gli header e il Base64
//     let decoding_key =
//         DecodingKey::from_rsa_pem(cert_bytes).map_err(|_| JwtTokenVerifyError::InvalidKey)?;

//     // // convert cert from Base64 into byte
//     // let der_cert = general_purpose::STANDARD
//     //     .decode(cert)
//     //     .map_err(|_| JwtTokenVerifyError::InvalidKey)?;
//     // //let der_cert = base64::decode(cert_b64).map_err(|_| JwtTokenVerifyError::InvalidKey)?;

//     // // 4. decode using public rsa key
//     // let decoding_key = DecodingKey::from_rsa_der(&der_cert);

//     let token_data = jsonwebtoken::decode::<JwtPayload>(&jwt, &decoding_key, &validation_config)
//         .map_err(|e| {
//             let err = JwtTokenVerifyError::JwtValidationFailed(e);
//             eprintln!("DEBUG ERROR: {}", err);
//             err
//         })?;

//     Ok(token_data.claims)
// }

pub fn validate_jwt(
    jwt: &str,
    validation_config: &Validation,
    decoding_key: &DecodingKey,
) -> Result<JwtPayload, JwtTokenVerifyError> {
    let token_data = jsonwebtoken::decode::<JwtPayload>(&jwt, &decoding_key, &validation_config)
        .map_err(|e| {
            let err = JwtTokenVerifyError::JwtValidationFailed(e);
            eprintln!("DEBUG ERROR: {}", err);
            err
        })?;

    Ok(token_data.claims)
}

pub fn get_jwk(jwks: &Jwks, jwt_kid: &Option<String>) -> Result<Jwk, JwkError> {
    if let Some(kid) = jwt_kid.as_ref() {
        let jwk = jwks.keys.iter().find(|jwk| jwk.kid.as_deref() == Some(kid));
        match jwk {
            Some(jwk) => Ok(jwk.clone()),
            None => {
                let jwk = get_jwk_by_use(jwks)?;
                Ok(jwk)
            }
        }
    } else {
        let jwk = get_jwk_by_use(jwks)?;
        Ok(jwk)
    }
}

fn get_jwk_by_use(jwks: &Jwks) -> Result<Jwk, JwkError> {
    let jwk = jwks
        .keys
        .iter()
        .find(|jwk| jwk.pk_use.as_deref() == Some("sig"));

    match jwk {
        Some(jwk) => Ok(jwk.clone()),
        None => return Err(JwkError::NoJwkFound),
    }
}

pub fn get_and_validate_jwt(authorization_header: Option<&str>) -> Result<String, Response<Body>> {
    // varify if there is jwt token
    let auth_val = authorization_header.ok_or_else(|| {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::empty())
            .unwrap()
    })?;

    // using regex to validate jwt
    let re = Regex::new(r"(?i)Bearer\s+(.+)").unwrap();

    // validate format and get effective token
    let caps = re.captures(auth_val).ok_or_else(|| {
        Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("Invalid Authorization format"))
            .unwrap()
    })?;

    let jwt_token = caps[1].to_string();

    let jwt_parts: Vec<&str> = jwt_token.split('.').collect();
    if jwt_parts.len() != 3 {
        return Err(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("Jwt malformed"))
            .unwrap());
    }

    Ok(jwt_token)
}

pub fn get_jwt_header(jwt: &String) -> Result<JwtHeader, Response<Body>> {
    let jwt_parts: Vec<&str> = jwt.split('.').collect();

    // 1. Decodifica Base64
    let decoded_bytes = general_purpose::URL_SAFE_NO_PAD
        .decode(jwt_parts[0])
        .map_err(|e| {
            eprintln!("Base64 decode error: {}", e);
            Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Body::from("Invalid Base64 in header"))
                .unwrap()
        })?;

    let header_json = String::from_utf8(decoded_bytes).map_err(|_| {
        Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("Invalid UTF-8 in header"))
            .unwrap()
    })?;

    let jwt_header: JwtHeader = serde_json::from_str(&header_json).map_err(|e| {
        eprintln!("JSON parse error: {}", e);
        Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Body::from("Invalid JSON in header"))
            .unwrap()
    })?;

    Ok(jwt_header)
}
