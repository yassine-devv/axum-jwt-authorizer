use thiserror::Error;

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("Http request error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Invalid api response")]
    InvalidResponse,

    #[error("Error during parsing response: {0}")]
    Parse(#[from] serde_json::Error),
}

#[derive(Debug, Error)]
pub enum JwtTokenVerifyError {
    #[error("Jwt validation failed: {0}")]
    JwtValidationFailed(#[from] jsonwebtoken::errors::Error),
}

#[derive(Debug, Error)]
pub enum JwkError {
    #[error("No jwk was found")]
    NoJwkFound,

    #[error("Unsupported algorithm")]
    UnsupportedAlgorithm,

    #[error("No algorithm from JWK provided")]
    NoAlgProvided,

    #[error("Invalid or not present public key from JWK")]
    InvalidKey,
}
