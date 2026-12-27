//! The service behind `JackLayer`: only verified requests reach it.

use std::convert::Infallible;
use std::sync::Arc;

use ::mcp_jack::server::identity::VerifiedIdentity;
use bytes::Bytes;
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use serde_json::{json, Value};

use super::AuditLog;
use crate::mcp_jack::tools::{Caller, ToolSet};

/// Protocol revision answered when the caller names none.
const PROTOCOL_VERSION: &str = "2025-11-25";

const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const METHOD_NOT_FOUND: i64 = -32601;
const INVALID_PARAMS: i64 = -32602;

pub(super) struct Context {
    pub(super) tools: ToolSet,
    pub(super) audit: Arc<AuditLog>,
    pub(super) name: String,
    pub(super) version: String,
}

pub(super) async fn answer(
    context: Arc<Context>,
    request: Request<Full<Bytes>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let identity = request.extensions().get::<VerifiedIdentity>().cloned();
    let Some(identity) = identity else {
        return Ok(empty(StatusCode::UNAUTHORIZED));
    };
    if request.method() != Method::POST {
        return Ok(empty(StatusCode::METHOD_NOT_ALLOWED));
    }
    let caller = Caller::new(identity.kid(), identity.name(), identity.admin());
    let body = match request.into_body().collect().await {
        Ok(body) => body.to_bytes(),
        Err(never) => match never {},
    };
    let Ok(message) = serde_json::from_slice::<Value>(&body) else {
        return Ok(error(Value::Null, PARSE_ERROR, "the body is not JSON"));
    };
    let Some(method) = message.get("method").and_then(Value::as_str) else {
        return Ok(error(Value::Null, INVALID_REQUEST, "no method"));
    };
    // A notification has no id and gets no answer.
    let Some(id) = message.get("id").filter(|id| !id.is_null()).cloned() else {
        return Ok(empty(StatusCode::ACCEPTED));
    };
    let params = message.get("params").cloned().unwrap_or(Value::Null);
    let response = match method {
        "initialize" => {
            let version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(PROTOCOL_VERSION);
            result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": context.name, "version": context.version },
                }),
            )
        }
        "ping" => result(id, json!({})),
        "tools/list" => result(id, json!({ "tools": context.tools.listing(&caller) })),
        "tools/call" => call(context, caller, id, params).await,
        _ => error(id, METHOD_NOT_FOUND, "unknown method"),
    };
    Ok(response)
}

async fn call(
    context: Arc<Context>,
    caller: Caller,
    id: Value,
    params: Value,
) -> Response<Full<Bytes>> {
    let Some(name) = params
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return error(id, INVALID_PARAMS, "no tool name");
    };
    let Some(admin_only) = context
        .tools
        .get(&name)
        .map(crate::mcp_jack::tools::Tool::is_admin_only)
    else {
        return error(id, INVALID_PARAMS, "unknown tool");
    };
    let arguments = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(value @ Value::Object(_)) => value.clone(),
        Some(_) => return error(id, INVALID_PARAMS, "arguments must be an object"),
    };
    let task = {
        let context = Arc::clone(&context);
        let (caller, name) = (caller.clone(), name.clone());
        tokio::task::spawn_blocking(move || context.tools.call(&caller, &name, &arguments))
    };
    let outcome = match task.await {
        Ok(Some(outcome)) => outcome.map_err(|e| e.to_string()),
        Ok(None) => Err("unknown tool".to_owned()),
        Err(_) => Err("the tool stopped unexpectedly".to_owned()),
    };
    if admin_only {
        context.audit.tool_call(&caller, &name, outcome.is_ok());
    }
    let body = match outcome {
        Ok(value) => {
            // `structuredContent` is an object by definition.
            let value = if value.is_object() {
                value
            } else {
                json!({ "result": value })
            };
            json!({
                "content": [{ "type": "text", "text": value.to_string() }],
                "structuredContent": value,
                "isError": false,
            })
        }
        Err(message) => json!({
            "content": [{ "type": "text", "text": message }],
            "isError": true,
        }),
    };
    result(id, body)
}

fn result(id: Value, result: Value) -> Response<Full<Bytes>> {
    reply(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn error(id: Value, code: i64, message: &str) -> Response<Full<Bytes>> {
    reply(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    }))
}

fn reply(body: Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}
