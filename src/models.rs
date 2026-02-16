use std::{collections::HashMap, str::FromStr};

use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};

use crate::errors::{JwkError, JwtTokenVerifyError};

#[derive(Serialize, Deserialize, Debug)]
pub struct OpenIdConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub introspection_endpoint: String,
    pub userinfo_endpoint: String,
    pub end_session_endpoint: String,
    pub jwks_uri: String,
    pub check_session_iframe: String,
}

// #[derive(Debug, Serialize, Deserialize)]
// pub struct Jwk {
//     pub kid: Option<String>,
//     pub kty: Jwk,
//     pub alg: Algorithm,
//     pub r#use: Option<String>,
//     pub x5c: Option<Vec<String>>,
// }

#[derive(Debug, Serialize, Deserialize)]
pub struct Jwks {
    pub keys: Vec<Jwk>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Jwk {
    pub kid: Option<String>,
    pub kty: Option<String>,
    pub alg: String, // this string will be converted into Algorithm enum value
    #[serde(rename = "use")]
    pub pk_use: Option<String>,
    pub x5c: Option<Vec<String>>,
}

pub struct CustomJwt {}

#[derive(Debug, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: String,
    pub kid: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JwtPayload {
    pub exp: i64,
    pub iat: i64,
    pub auth_time: i64,
    pub jti: String,
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub typ: String,
    pub azp: String,
    pub sid: String,
    pub acr: String,

    #[serde(rename = "allowed-origins")]
    pub allowed_origins: Vec<String>,

    pub realm_access: RealmAccess,
    pub resource_access: HashMap<String, ResourceAccess>,

    pub scope: String,
    pub email_verified: bool,
    pub grp: Option<Vec<String>>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
    pub given_name: Option<String>,
    pub family_name: Option<String>,
    pub email: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RealmAccess {
    pub roles: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ResourceAccess {
    pub roles: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ValidationArgs {
    //algorithm: Algorithm,
    validation_config: Validation,
    decoding_key: DecodingKey,
    jwt: String,
}

impl ValidationArgs {
    pub fn new(jwt: String, jwk: &Jwk) -> Result<ValidationArgs, JwkError> {
        let algorithm =
            Algorithm::from_str(&jwk.alg).map_err(|_| JwkError::UnsupportedAlgorithm)?;

        let mut validation_config = Validation::new(algorithm);
        validation_config.validate_aud = false;

        let decoding_key = ValidationArgs::get_decoding_key(jwk.x5c.clone())?;

        Ok(ValidationArgs {
            validation_config,
            decoding_key,
            jwt,
        })
    }

    fn get_decoding_key(jwk_x5c: Option<Vec<String>>) -> Result<DecodingKey, JwkError> {
        let x5c_list = jwk_x5c.as_ref().ok_or(JwkError::InvalidKey)?;
        let x5c = x5c_list.first().ok_or(JwkError::InvalidKey)?;

        let cert = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            &x5c.trim()
        );

        let cert_bytes = cert.as_bytes();

        match DecodingKey::from_rsa_pem(cert_bytes) {
            Ok(key) => return Ok(key),
            Err(e) => {
                eprintln!("ERROR: {}", e);
                Err(JwkError::InvalidKey)
            }
        }
    }

    pub fn validate(&self) -> Result<JwtPayload, JwtTokenVerifyError> {
        jsonwebtoken::decode::<JwtPayload>(&self.jwt, &self.decoding_key, &self.validation_config)
            .map(|token_data| token_data.claims)
            .map_err(|e| {
                let err = JwtTokenVerifyError::JwtValidationFailed(e);
                eprintln!("{}", err);
                err
            })
    }
}
