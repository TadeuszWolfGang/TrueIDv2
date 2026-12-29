//! OIDC routes: public login/callback/status and admin configuration endpoints.

use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Redirect},
    Json,
};
use serde::de::{Error as _, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;

use crate::auth::{
    build_auth_cookie, build_csrf_cookie, create_access_token, extract_cookie_from_headers,
    generate_csrf_token, generate_random_hex, generate_refresh_token, COOKIE_NAME,
    REFRESH_TOKEN_TTL,
};
use crate::error::{self, ApiError};
use crate::helpers;
use crate::middleware::AuthUser;
use crate::oidc::{discover_document, load_oidc_config, OidcProvider};
use crate::AppState;
use trueid_common::db_auth::sha256_hex;
use trueid_common::model::UserRole;

const OIDC_STATE_COOKIE: &str = "trueid_oidc_state";
const OIDC_NONCE_COOKIE: &str = "trueid_oidc_nonce";

#[derive(Serialize)]
struct OidcStatusResponse {
    enabled: bool,
    provider_name: String,
    allow_local_login: bool,
}

#[derive(Deserialize)]
pub struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
struct OidcConfigResponse {
    enabled: bool,
    provider_name: String,
    issuer_url: String,
    client_id: String,
    redirect_uri: String,
    scopes: String,
    auto_create_users: bool,
    default_role: String,
    role_claim: String,
    role_mapping: String,
    allow_local_login: bool,
    has_client_secret: bool,
}

#[derive(Deserialize)]
pub struct UpdateOidcConfigRequest {
    enabled: bool,
    provider_name: String,
    issuer_url: String,
    client_id: String,
    client_secret: Option<String>,
    redirect_uri: String,
    scopes: String,
    auto_create_users: bool,
    default_role: String,
    role_claim: Option<String>,
    role_mapping: String,
    allow_local_login: bool,
}

/// Returns public OIDC status for login page rendering.
///
/// Parameters: `state` - app state.
/// Returns: OIDC enabled/provider flags.
pub async fn status(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let db = helpers::require_db(&state, "")?;
    let cfg = load_oidc_config(db).await.map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            error::INTERNAL_ERROR,
            "Failed to load OIDC config",
        )
    })?;
    Ok(Json(OidcStatusResponse {
        enabled: cfg.enabled,
        provider_name: cfg.provider_name,
        allow_local_login: cfg.allow_local_login,
    }))
}

/// Starts OIDC login by redirecting to provider authorization endpoint.
///
/// Parameters: `state` - app state.
/// Returns: 302 redirect response with anti-CSRF cookies.
pub async fn login(State(state): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let db = helpers::require_db(&state, "")?;
    let cfg = load_oidc_config(db).await.map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            error::INTERNAL_ERROR,
            "Failed to load OIDC config",
        )
    })?;
    if !cfg.enabled {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "OIDC is disabled",
        ));
    }
    let provider = OidcProvider::discover(db, &state.http_client, state.dev_mode)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                error::INTERNAL_ERROR,
                &format!("OIDC discovery failed: {e}"),
            )
        })?;
    let state_token = generate_random_hex(24);
    let nonce_token = generate_random_hex(24);
    let redirect = provider.authorization_url(&state_token, &nonce_token);
    let mut resp = Redirect::to(&redirect).into_response();
    append_cookie(
        &mut resp,
        OIDC_STATE_COOKIE,
        &state_token,
        300,
        state.jwt_config.dev_mode,
        true,
    );
    append_cookie(
        &mut resp,
        OIDC_NONCE_COOKIE,
        &nonce_token,
        300,
        state.jwt_config.dev_mode,
        true,
    );
    Ok(resp)
}

/// Handles OIDC callback, signs in/creates user, and issues TrueID session cookies.
///
/// Parameters: `state` - app state, `query` - callback query params, `headers` - request headers.
/// Returns: redirect to dashboard with local auth cookies.
pub async fn callback(
    State(state): State<AppState>,
    Query(query): Query<OidcCallbackQuery>,
    connect_info: Option<
        axum::extract::Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>,
    >,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(err) = query.error.as_deref() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            error::AUTH_REQUIRED,
            &format!("OIDC login failed: {err}"),
        ));
    }
    let code = query.code.as_deref().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "Missing OIDC code",
        )
    })?;
    let expected_state = cookie_value(&headers, OIDC_STATE_COOKIE).unwrap_or_default();
    let expected_nonce = cookie_value(&headers, OIDC_NONCE_COOKIE).unwrap_or_default();
    let provided_state = query.state.as_deref().unwrap_or_default();
    if expected_state.is_empty()
        || expected_nonce.is_empty()
        || !trueid_common::constant_time_eq(provided_state.as_bytes(), expected_state.as_bytes())
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "Invalid OIDC state",
        ));
    }

    let db = helpers::require_db(&state, "")?;
    let cfg = load_oidc_config(db).await.map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            error::INTERNAL_ERROR,
            "Failed to load OIDC config",
        )
    })?;
    if !cfg.enabled {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "OIDC is disabled",
        ));
    }
    let provider = OidcProvider::discover(db, &state.http_client, state.dev_mode)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                error::INTERNAL_ERROR,
                &format!("OIDC discovery failed: {e}"),
            )
        })?;
    let tokens = provider
        .exchange_code(code, &state.http_client)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                error::AUTH_REQUIRED,
                &format!("OIDC token exchange failed: {e}"),
            )
        })?;
    let claims = provider
        .validate_id_token(&tokens.id_token, &expected_nonce, &state.http_client)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                error::AUTH_REQUIRED,
                &format!("OIDC ID token invalid: {e}"),
            )
        })?;

    let role = resolve_role(&claims, &cfg)?;
    let username_seed = claims
        .preferred_username
        .clone()
        .or(claims.email.clone())
        .or(claims.name.clone())
        .unwrap_or_else(|| format!("oidc-{}", claims.sub));
    let username = normalize_username(&username_seed);

    let user = if let Some(existing) = db
        .get_user_by_oidc_subject(&claims.sub)
        .await
        .map_err(internal_db_error)?
    {
        let _ = db
            .update_oidc_identity(existing.id, role, &claims.sub, &cfg.provider_name)
            .await;
        db.get_user_by_id(existing.id)
            .await
            .map_err(internal_db_error)?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error::INTERNAL_ERROR,
                    "Failed to reload OIDC user",
                )
            })?
    } else {
        if !cfg.auto_create_users {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                error::FORBIDDEN,
                "OIDC user is not provisioned",
            ));
        }
        let mut candidate = username.clone();
        let mut suffix = 1_i64;
        while db
            .get_user_by_username(&candidate)
            .await
            .map_err(internal_db_error)?
            .is_some()
        {
            candidate = format!("{username}-{suffix}");
            suffix += 1;
        }
        db.create_oidc_user(&candidate, &claims.sub, &cfg.provider_name, role)
            .await
            .map_err(internal_db_error)?
    };

    let access_token = create_access_token(&state.jwt_config, &user).map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            error::INTERNAL_ERROR,
            "Token creation failed",
        )
    })?;
    let refresh_raw = generate_refresh_token();
    let refresh_hash = sha256_hex(&refresh_raw);
    let expires_at = chrono::Utc::now() + REFRESH_TOKEN_TTL;
    // Bind the OIDC session to the effective client IP and user-agent so the
    // standard middleware hardening applies to SSO logins as well.
    let peer = connect_info.as_deref().map(|ci| ci.0);
    let session_ip = crate::client_addr::effective_client_ip(
        &headers,
        peer,
        &state.trusted_proxies,
        state.dev_mode,
    )
    .to_string();
    let session_ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    db.create_session(
        user.id,
        &refresh_hash,
        session_ua.as_deref(),
        Some(session_ip.as_str()),
        expires_at,
    )
    .await
    .map_err(internal_db_error)?;
    let csrf_token = generate_csrf_token();

    let mut resp = Redirect::to("/").into_response();
    append_header_cookie(
        &mut resp,
        build_auth_cookie(COOKIE_NAME, &access_token, 900, state.jwt_config.dev_mode),
    );
    append_header_cookie(
        &mut resp,
        build_auth_cookie(
            crate::auth::REFRESH_COOKIE_NAME,
            &refresh_raw,
            604_800,
            state.jwt_config.dev_mode,
        ),
    );
    append_header_cookie(
        &mut resp,
        build_csrf_cookie(&csrf_token, state.jwt_config.dev_mode),
    );
    append_header_cookie(
        &mut resp,
        build_clear_cookie(OIDC_STATE_COOKIE, state.jwt_config.dev_mode),
    );
    append_header_cookie(
        &mut resp,
        build_clear_cookie(OIDC_NONCE_COOKIE, state.jwt_config.dev_mode),
    );
    Ok(resp)
}

/// Returns admin-readable OIDC config without secrets.
///
/// Parameters: `_auth` - authenticated admin user, `state` - app state.
/// Returns: sanitized config.
pub async fn get_config(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let db = helpers::require_db(&state, "")?;
    let cfg = load_oidc_config(db).await.map_err(internal_db_error)?;
    Ok(Json(OidcConfigResponse {
        enabled: cfg.enabled,
        provider_name: cfg.provider_name,
        issuer_url: cfg.issuer_url,
        client_id: cfg.client_id,
        redirect_uri: cfg.redirect_uri,
        scopes: cfg.scopes,
        auto_create_users: cfg.auto_create_users,
        default_role: cfg.default_role,
        role_claim: cfg.role_claim.unwrap_or_default(),
        role_mapping: cfg.role_mapping,
        allow_local_login: cfg.allow_local_login,
        has_client_secret: !cfg.client_secret.is_empty(),
    }))
}

/// Updates singleton OIDC configuration and encrypts client secret at rest.
///
/// Parameters: `_auth` - authenticated admin user, `state` - app state, `body` - new config.
/// Returns: HTTP 200 when saved.
pub async fn update_config(
    _auth: AuthUser,
    State(state): State<AppState>,
    Json(body): Json<UpdateOidcConfigRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let db = helpers::require_db(&state, "")?;
    let _default_role: UserRole = body.default_role.parse().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "default_role must be Admin/Operator/Viewer",
        )
    })?;
    parse_role_mapping(&body.role_mapping)
        .map_err(|message| ApiError::new(StatusCode::BAD_REQUEST, error::INVALID_INPUT, message))?;
    // Issuer must be HTTPS (loopback HTTP allowed only in dev mode).
    crate::oidc::validate_issuer_url(body.issuer_url.trim(), state.dev_mode).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            &format!("issuer_url invalid: {e}"),
        )
    })?;
    // Redirect URI must be an absolute HTTPS URL (loopback HTTP in dev mode).
    let redirect_ok = reqwest::Url::parse(body.redirect_uri.trim())
        .ok()
        .map(|u| match u.scheme() {
            "https" => true,
            "http" => {
                state.dev_mode
                    && u.host_str()
                        .map(|h| {
                            h == "localhost"
                                || h.parse::<std::net::IpAddr>()
                                    .map(|ip| ip.is_loopback())
                                    .unwrap_or(false)
                        })
                        .unwrap_or(false)
            }
            _ => false,
        })
        .unwrap_or(false);
    if !redirect_ok {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "redirect_uri must be an absolute HTTPS URL",
        ));
    }
    let existing = load_oidc_config(db).await.map_err(internal_db_error)?;
    let secret_plain = body
        .client_secret
        .as_deref()
        .map(str::trim)
        .unwrap_or_default()
        .to_string();
    let secret_enc = if secret_plain.is_empty() {
        if existing.client_secret.is_empty() {
            String::new()
        } else {
            db.encrypt_config_value(&existing.client_secret)
                .map_err(internal_db_error)?
        }
    } else {
        db.encrypt_config_value(&secret_plain)
            .map_err(internal_db_error)?
    };
    sqlx::query(
        "UPDATE oidc_config
         SET enabled = ?, provider_name = ?, issuer_url = ?, client_id = ?, client_secret_enc = ?,
             redirect_uri = ?, scopes = ?, auto_create_users = ?, default_role = ?, role_claim = ?,
             role_mapping = ?, allow_local_login = ?, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now')
         WHERE id = 1",
    )
    .bind(body.enabled)
    .bind(body.provider_name.trim())
    .bind(body.issuer_url.trim())
    .bind(body.client_id.trim())
    .bind(secret_enc)
    .bind(body.redirect_uri.trim())
    .bind(body.scopes.trim())
    .bind(body.auto_create_users)
    .bind(body.default_role.trim())
    .bind(body.role_claim.unwrap_or_default())
    .bind(body.role_mapping)
    .bind(body.allow_local_login)
    .execute(db.pool())
    .await
    .map_err(internal_db_error)?;
    Ok(StatusCode::OK)
}

/// Tests OIDC discovery against currently saved issuer URL.
///
/// Parameters: `_auth` - authenticated admin user, `state` - app state.
/// Returns: discovery status payload.
pub async fn test_discovery(
    _auth: AuthUser,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, ApiError> {
    let db = helpers::require_db(&state, "")?;
    let cfg = load_oidc_config(db).await.map_err(internal_db_error)?;
    if cfg.issuer_url.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "issuer_url is required",
        ));
    }
    let issuer = cfg.issuer_url.trim_end_matches('/').to_string();
    discover_document(&state.http_client, &issuer, state.dev_mode)
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                error::INTERNAL_ERROR,
                &format!("OIDC discovery failed: {e}"),
            )
        })?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "issuer_url": issuer
    })))
}

fn internal_db_error<E: std::fmt::Display>(e: E) -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        error::INTERNAL_ERROR,
        &format!("Database error: {e}"),
    )
}

fn cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    extract_cookie_from_headers(headers, name).map(ToString::to_string)
}

fn append_cookie(
    resp: &mut axum::response::Response,
    name: &str,
    value: &str,
    max_age: i64,
    dev_mode: bool,
    http_only: bool,
) {
    let secure = if dev_mode { "" } else { "; Secure" };
    let http_only_suffix = if http_only { "; HttpOnly" } else { "" };
    let cookie = format!(
        "{name}={value}; SameSite=Strict; Path=/; Max-Age={max_age}{http_only_suffix}{secure}"
    );
    append_header_cookie(resp, cookie);
}

fn append_header_cookie(resp: &mut axum::response::Response, cookie: String) {
    if let Ok(hv) = axum::http::HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
}

// The API and database store a JSON string. Bound it before parsing, and
// decode only one flat object, with no arbitrary JSON values or nested data.
const MAX_ROLE_MAPPING_BYTES: usize = 64 * 1024;

struct RoleMappingVisitor;

impl<'de> Visitor<'de> for RoleMappingVisitor {
    type Value = HashMap<String, UserRole>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a mapping of unique group names to TrueID roles")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Self::Value, A::Error> {
        let mut roles = HashMap::new();
        while let Some((group, role)) = entries.next_entry::<String, String>()? {
            if group.trim().is_empty() || group.chars().any(char::is_control) {
                return Err(A::Error::custom("invalid group name"));
            }
            let role = role
                .parse::<UserRole>()
                .map_err(|_| A::Error::custom("invalid role"))?;
            // A normal map deserializer would silently accept the last value.
            if roles.insert(group, role).is_some() {
                return Err(A::Error::custom("duplicate group name"));
            }
        }
        Ok(roles)
    }
}

fn parse_role_mapping(input: &str) -> Result<HashMap<String, UserRole>, &'static str> {
    if input.len() > MAX_ROLE_MAPPING_BYTES {
        return Err("role_mapping exceeds 64 KiB");
    }
    let mut parser = serde_json::Deserializer::from_str(input);
    let roles = parser.deserialize_map(RoleMappingVisitor).map_err(|_| {
        "role_mapping must be a JSON object mapping unique, nonempty groups to Admin, Operator or Viewer"
    })?;
    parser
        .end()
        .map_err(|_| "unexpected data after role_mapping")?;
    Ok(roles)
}

fn resolve_role(
    claims: &crate::oidc::IdTokenClaims,
    cfg: &crate::oidc::OidcConfig,
) -> Result<UserRole, ApiError> {
    let default_role = cfg.default_role.parse::<UserRole>().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            error::INVALID_INPUT,
            "Invalid OIDC default role",
        )
    })?;
    let role_claim = cfg.role_claim.as_deref().unwrap_or("").trim();
    if role_claim.is_empty() {
        return Ok(default_role);
    }
    role_for_claim(
        claims.extra.get(role_claim),
        &cfg.role_mapping,
        default_role,
    )
    .map_err(|_| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            error::INTERNAL_ERROR,
            "Invalid stored OIDC role mapping",
        )
    })
}

fn role_for_claim(
    claim: Option<&Value>,
    role_mapping: &str,
    default_role: UserRole,
) -> Result<UserRole, &'static str> {
    // Invalid legacy settings must not silently grant the default role.
    let roles = parse_role_mapping(role_mapping)?;
    let matched = match claim {
        Some(Value::String(group)) => roles.get(group),
        Some(Value::Array(groups)) => groups
            .iter()
            .filter_map(Value::as_str)
            .find_map(|group| roles.get(group)),
        _ => None,
    };
    Ok(matched.copied().unwrap_or(default_role))
}

fn normalize_username(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '@' {
            out.push('_');
        }
    }
    if out.is_empty() {
        "oidc_user".to_string()
    } else {
        out.chars().take(50).collect()
    }
}

fn build_clear_cookie(name: &str, dev_mode: bool) -> String {
    let secure = if dev_mode { "" } else { "; Secure" };
    format!("{name}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn oidc_mapping_preserves_group_names_and_claim_order() {
        let mapping = r#"{"Réseau Ops":"Operator","CN=Admins,OU=IT":"Admin","read":"Viewer"}"#;
        let groups = json!(["other", 17, "Réseau Ops", "CN=Admins,OU=IT"]);
        assert_eq!(
            role_for_claim(Some(&groups), mapping, UserRole::Viewer),
            Ok(UserRole::Operator)
        );
        assert_eq!(
            role_for_claim(Some(&json!("CN=Admins,OU=IT")), mapping, UserRole::Viewer),
            Ok(UserRole::Admin)
        );
        assert_eq!(
            role_for_claim(Some(&json!("read")), mapping, UserRole::Admin),
            Ok(UserRole::Viewer)
        );
        assert_eq!(
            role_for_claim(None, "{}", UserRole::Viewer),
            Ok(UserRole::Viewer)
        );
    }

    #[test]
    fn oidc_invalid_stored_mapping_never_grants_default_role() {
        for mapping in [
            "[]",
            "null",
            "{} {}",
            r#"{" ":"Admin"}"#,
            r#"{"bad\nname":"Operator"}"#,
            r#"{"ops":"Viewer","\u006fps":"Admin"}"#,
            r#"{"ops":"Unknown"}"#,
            r#"{"ops":{"Admin":null}}"#,
            r#"{"ops":["Admin"]}"#,
            r#"{"ops":false}"#,
        ] {
            assert!(role_for_claim(None, mapping, UserRole::Admin).is_err());
        }
    }

    #[test]
    fn oidc_mapping_enforces_byte_limit_before_parsing() {
        let mut mapping = format!("{{}}{}", " ".repeat(MAX_ROLE_MAPPING_BYTES - 2));
        assert!(parse_role_mapping(&mapping).is_ok());
        mapping.push(' ');
        assert!(parse_role_mapping(&mapping).is_err());
    }
}
