#[cfg(hostlens_embed_web)]
use axum::http::header;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

#[cfg(hostlens_embed_web)]
#[derive(rust_embed::Embed)]
#[folder = "../../web/dist"]
struct WebAssets;

/// Return whether the compiled frontend bundle (`web/dist`) was embedded into this binary.
pub fn has_embedded_frontend() -> bool {
    #[cfg(hostlens_embed_web)]
    {
        WebAssets::get("index.html").is_some()
    }
    #[cfg(not(hostlens_embed_web))]
    {
        false
    }
}

/// Fallback handler serving embedded SPA assets or returning JSON 404 for unknown `/api/*` paths.
pub async fn serve_spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');

    if path == "api" || path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": "API route not found",
                "message": format!("未找到接口路由 /{}", path)
            })),
        )
            .into_response();
    }

    #[cfg(hostlens_embed_web)]
    {
        // Reject any path traversal attempt even though rust-embed looks up exact keys.
        if path.contains("..") {
            return (StatusCode::BAD_REQUEST, "Invalid path").into_response();
        }

        let requested = if path.is_empty() { "index.html" } else { path };
        if let Some(asset) = WebAssets::get(requested) {
            return build_asset_response(requested, asset.data.into_owned());
        }

        // SPA client-side route fallback to index.html
        if let Some(index) = WebAssets::get("index.html") {
            return build_asset_response("index.html", index.data.into_owned());
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "app": "HostLens",
            "version": env!("CARGO_PKG_VERSION"),
            "status": "backend_ready",
            "embedded_web": false,
            "message": "Frontend bundle not embedded in this build. REST API is available under /api/*"
        })),
    )
        .into_response()
}

#[cfg(hostlens_embed_web)]
fn build_asset_response(path: &str, body: Vec<u8>) -> Response {
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache_control = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::CACHE_CONTROL, cache_control)
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
