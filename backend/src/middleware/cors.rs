use crate::config::settings::{CorsConfig, Environment};
use axum::http::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    HeaderValue, Method,
};
use tower_http::cors::{AllowOrigin, CorsLayer};

pub fn build_cors_layer(config: &CorsConfig, env_mode: Environment) -> CorsLayer {
    let allows_all = config.allowed_origins.iter().any(|o| o == "*");

    let layer = CorsLayer::new()
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([AUTHORIZATION, ACCEPT, CONTENT_TYPE]);

    if env_mode == Environment::Production {
        let origins: Vec<HeaderValue> = config
            .allowed_origins
            .iter()
            .filter(|o| *o != "*")
            .filter_map(|o| o.parse::<HeaderValue>().ok())
            .collect();

        if origins.is_empty() {
            // Restrictive fallback: emit no Access-Control-Allow-Origin headers if misconfigured
            return layer.allow_origin(AllowOrigin::list(Vec::<HeaderValue>::new()));
        }
        return layer
            .allow_origin(AllowOrigin::list(origins))
            .allow_credentials(true);
    }

    if allows_all {
        layer.allow_origin(tower_http::cors::Any)
    } else {
        let origins: Vec<HeaderValue> = config
            .allowed_origins
            .iter()
            .filter_map(|o| o.parse::<HeaderValue>().ok())
            .collect();

        if origins.is_empty() {
            layer.allow_origin(tower_http::cors::Any)
        } else {
            layer
                .allow_origin(AllowOrigin::list(origins))
                .allow_credentials(true)
        }
    }
}
