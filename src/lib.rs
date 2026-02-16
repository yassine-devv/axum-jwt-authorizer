use axum::{
    body::Body,
    http::Request,
    response::{IntoResponse, Response},
};
use futures_util::future::BoxFuture;
use http::StatusCode;
use models::{Jwks, ValidationArgs};
use tower::{Layer, Service};
use utils::{get_and_validate_jwt, get_jwk, get_jwt_header, handle_api_resp, make_api_call};
pub mod errors;

pub mod models;
pub mod utils;

#[derive(Clone)]
pub struct OAuthLayer {
    pub jwks_uri: String,
}

impl OAuthLayer {
    pub fn new(jwks_uri: String) -> Self {
        Self { jwks_uri }
    }
}

impl<S> Layer<S> for OAuthLayer {
    type Service = OAuthServiceLayer<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OAuthServiceLayer {
            inner,
            jwks_uri: self.jwks_uri.clone(),
        }
    }
}

#[derive(Clone)]
pub struct OAuthServiceLayer<S> {
    inner: S,
    jwks_uri: String,
}

impl<S, B> Service<Request<B>> for OAuthServiceLayer<S>
where
    S: Service<Request<B>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    B: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let mut inner = self.inner.clone(); //pass the request to the next layer

        let jwks_uri = self.jwks_uri.clone();

        Box::pin(async move {
            //extract the authorization header from request
            let auth_header = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok());

            let jwt_token = match get_and_validate_jwt(auth_header) {
                Ok(token) => token,
                Err(resp) => return Ok(resp),
            };

            let jwt_header = match get_jwt_header(&jwt_token) {
                Ok(header) => header,
                Err(resp) => return Ok(resp),
            };

            let jwks_res = make_api_call::<Jwks>(&jwks_uri).await;

            let jwks: Jwks = match handle_api_resp(jwks_res, "Unable to retrieve JWKS") {
                Ok(data) => data,
                Err(response) => return Ok(response),
            };

            let jwk = get_jwk(&jwks, &jwt_header.kid);

            let jwk = match jwk {
                Ok(jwk) => jwk,
                Err(e) => {
                    eprintln!("DEBUG ERROR: {}", e);
                    return Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Body::from("No JWK was found"))
                        .unwrap());
                }
            };

            let validation_args = match ValidationArgs::new(jwt_token.to_string(), &jwk) {
                Ok(args) => args,
                Err(e) => {
                    eprintln!("Errore creazione validation args: {}", e);
                    // Se errore, ritorna subito la risposta di errore
                    return Ok(Response::builder()
                        .status(StatusCode::BAD_REQUEST)
                        .body(Body::empty())
                        .unwrap());
                }
            };

            match validation_args.validate() {
                Ok(jwt_payload) => {
                    println!("{jwt_payload:?}");
                    let res = inner.call(req).await?;
                    Ok(res)
                }
                Err(_) => {
                    //error handling jwt refused
                    let response = StatusCode::UNAUTHORIZED.into_response();
                    Ok(response)
                }
            }
        })
    }
}
