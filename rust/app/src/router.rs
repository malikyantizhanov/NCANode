//! Complete `axum` router (`build_router`) serving all NCANode endpoints, Actuator health,
//! OpenAPI 3.1 docs, home page, warmup interceptor (`/*/verify`), CORS, body limits, and tracing.

use crate::error::{ApiError, ValidJson};
use crate::openapi::swagger_config_json;
use crate::state::AppState;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ncanode_types::{
    CmsCreateRequest, CmsDataResponse, CmsExtendRequest, CmsResponse, CmsVerificationResponse,
    CmsVerifyRequest, JwsSignRequest, JwsSignResponse, JwsVerifyRequest, JwsVerifyResponse,
    JwtDecodeRequest, JwtDecodeResponse, JwtEncodeRequest, JwtEncodeResponse, PdfExtendRequest,
    PdfSignRequest, PdfSignResponse, PdfVerificationResponse, PdfVerifyRequest,
    Pkcs12AliasesResponse, Pkcs12InfoRequest, SbaSignRequest, SbaSignResponse, SbaVerifyRequest,
    VerificationResponse, WsseSignRequest, X509InfoRequest, XmlSignRequest, XmlSignResponse,
    XmlVerifyRequest, ant_path_matches,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

pub fn build_router(state: Arc<AppState>) -> Router {
    let max_body = state.max_request_body_bytes();
    let tracing_cfg = state.config.tracing.clone();

    let trace_layer = TraceLayer::new_for_http().make_span_with(move |request: &Request<_>| {
        let path = request.uri().path();
        if tracing_cfg.is_path_excluded(path) {
            tracing::Span::none()
        } else {
            tracing::info_span!(
                "http.server.requests",
                method = %request.method(),
                uri = %path,
            )
        }
    });

    Router::new()
        // Home page & Actuator & OpenAPI
        .route("/", get(home_page))
        .route("/actuator/health", get(actuator_health))
        .route("/v3/api-docs", get(openapi_json))
        .route("/v3/api-docs.yaml", get(openapi_yaml))
        .route("/v3/api-docs/swagger-config", get(openapi_swagger_config))
        // PKCS#12
        .route("/pkcs12/aliases", post(pkcs12_aliases))
        .route("/pkcs12/info", post(pkcs12_info))
        // X.509
        .route("/x509/info", post(x509_info))
        .route("/x509/sign", post(x509_sign))
        .route("/x509/verify", post(x509_verify))
        // CMS / CAdES
        .route("/cms/sign", post(cms_sign))
        .route("/cms/sign/add", post(cms_sign_add))
        .route("/cms/extend", post(cms_extend))
        .route("/cms/verify", post(cms_verify))
        .route("/cms/extract", post(cms_extract))
        // XML / XAdES
        .route("/xml/sign", post(xml_sign))
        .route("/xml/verify", post(xml_verify))
        // WSSE
        .route("/wsse/sign", post(wsse_sign))
        .route("/wsse/verify", post(wsse_verify))
        // JWT
        .route("/jwt/encode", post(jwt_encode))
        .route("/jwt/decode", post(jwt_decode))
        // JWS
        .route("/jws/sign", post(jws_sign))
        .route("/jws/sign/add", post(jws_sign_add))
        .route("/jws/verify", post(jws_verify))
        // PDF / PAdES
        .route("/pdf/sign", post(pdf_sign))
        .route("/pdf/extend", post(pdf_extend))
        .route("/pdf/verify", post(pdf_verify))
        // Warmup interceptor matching `WarmupConfiguration.addInterceptors` (`/*/verify` -> 503)
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            warmup_verify_interceptor,
        ))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(CorsLayer::permissive())
        .layer(trace_layer)
        .with_state(state)
}

async fn warmup_verify_interceptor(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    if ant_path_matches("/*/verify", req.uri().path()) && !state.services.is_ready() {
        return Err(ApiError::warmup());
    }
    Ok(next.run(req).await)
}

async fn home_page(State(state): State<Arc<AppState>>) -> Html<String> {
    Html((*state.home_html).clone())
}

async fn actuator_health(State(state): State<Arc<AppState>>) -> (StatusCode, Json<Value>) {
    let ca_ready = state.services.is_ca_ready();
    let crl_ready = state.services.is_crl_ready();
    let overall_up = ca_ready && crl_ready;

    let ca_component = if ca_ready {
        json!({ "status": "UP" })
    } else {
        json!({
            "status": "DOWN",
            "details": { "reason": "CA certificates are not downloaded yet" }
        })
    };

    let crl_component = if crl_ready {
        json!({ "status": "UP" })
    } else {
        json!({
            "status": "DOWN",
            "details": { "reason": "CRL cache is not updated yet" }
        })
    };

    let status_code = if overall_up {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };

    let body = json!({
        "status": if overall_up { "UP" } else { "DOWN" },
        "components": {
            "ca": ca_component,
            "crl": crl_component
        }
    });

    (status_code, Json(body))
}

async fn openapi_json(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        (*state.openapi_json).clone(),
    )
}

async fn openapi_yaml(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.oai.openapi;charset=UTF-8"),
        )],
        (*state.openapi_yaml).clone(),
    )
}

async fn openapi_swagger_config(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(swagger_config_json(&state.config.swagger_relative_path))
}

// --- PKCS#12 ---

async fn pkcs12_aliases(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<Pkcs12InfoRequest>,
) -> Result<Json<Pkcs12AliasesResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .pkcs12_aliases(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn pkcs12_info(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<Pkcs12InfoRequest>,
) -> Result<Json<VerificationResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .pkcs12_info(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

// --- X.509 ---

async fn x509_info(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<X509InfoRequest>,
) -> Result<Json<VerificationResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .x509_info(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn x509_sign(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<SbaSignRequest>,
) -> Result<Json<SbaSignResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .x509_sign(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn x509_verify(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<SbaVerifyRequest>,
) -> Result<Json<VerificationResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .x509_verify(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

// --- CMS / CAdES ---

async fn cms_sign(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<CmsCreateRequest>,
) -> Result<Json<CmsResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .cms_sign(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn cms_sign_add(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<CmsCreateRequest>,
) -> Result<Json<CmsResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .cms_sign_add(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn cms_extend(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<CmsExtendRequest>,
) -> Result<Json<CmsResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .cms_extend(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn cms_verify(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<CmsVerifyRequest>,
) -> Result<Json<CmsVerificationResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .cms_verify(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn cms_extract(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<CmsVerifyRequest>,
) -> Result<Json<CmsDataResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .cms_extract(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

// --- XML / XAdES ---

async fn xml_sign(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<XmlSignRequest>,
) -> Result<Json<XmlSignResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .xml_sign(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn xml_verify(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<XmlVerifyRequest>,
) -> Result<Json<VerificationResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .xml_verify(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

// --- WSSE ---

async fn wsse_sign(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<WsseSignRequest>,
) -> Result<Json<XmlSignResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .wsse_sign(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn wsse_verify(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<XmlVerifyRequest>,
) -> Result<Json<VerificationResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .wsse_verify(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

// --- JWT ---

async fn jwt_encode(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<JwtEncodeRequest>,
) -> Result<Json<JwtEncodeResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .jwt_encode(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn jwt_decode(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<JwtDecodeRequest>,
) -> Result<Json<JwtDecodeResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .jwt_decode(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

// --- JWS ---

async fn jws_sign(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<JwsSignRequest>,
) -> Result<Json<JwsSignResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .jws_sign(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn jws_sign_add(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<JwsSignRequest>,
) -> Result<Json<JwsSignResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .jws_sign_add(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn jws_verify(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<JwsVerifyRequest>,
) -> Result<Json<JwsVerifyResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .jws_verify(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

// --- PDF / PAdES ---

async fn pdf_sign(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<PdfSignRequest>,
) -> Result<Json<PdfSignResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .pdf_sign(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn pdf_extend(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<PdfExtendRequest>,
) -> Result<Json<PdfSignResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    state
        .services
        .pdf_extend(req)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}

async fn pdf_verify(
    State(state): State<Arc<AppState>>,
    ValidJson(req): ValidJson<PdfVerifyRequest>,
) -> Result<Json<PdfVerificationResponse>, ApiError> {
    let detailed = state.config.system.detailed_errors;
    let at = state.services.now();
    state
        .services
        .pdf_verify(req, at)
        .await
        .map(Json)
        .map_err(|e| ApiError::from_app(e, detailed))
}
