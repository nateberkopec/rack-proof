// Minimal HTTP/1.x probe server backed by Rust `hyper` (using `httparse`).
// Speaks Rack Proof's file-based observation protocol (RACK_PROOF_LOG, RACK_PROOF_RESPOND,
// RACK_PROOF_PORT_FILE) using native HTTP observations (no Rack CGI mapping).

use std::env;
use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;

#[path = "../../protocol.rs"]
mod protocol;
use protocol::{from_hex, to_hex, HttpObs, Shared};

fn version_str(v: Version) -> &'static str {
    match v {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

async fn handle(
    shared: Arc<Shared>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let method = req.method().clone();
    let target = req.uri().to_string();
    let protocol = version_str(req.version()).to_string();

    if shared.sync(
        method.as_str().as_bytes(),
        target.as_bytes(),
        protocol.as_bytes(),
    ) {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/plain")
            .body(Full::new(Bytes::from_static(b"ok")))
            .unwrap());
    }

    let _guard = shared.begin();

    let host = req.uri().authority().map(|a| to_hex(a.as_str().as_bytes()));
    let fields: Vec<[String; 2]> = req
        .headers()
        .iter()
        .map(|(k, v)| [to_hex(k.as_str().as_bytes()), to_hex(v.as_bytes())])
        .collect();

    let directive = shared.next_respond_directive();
    let reads_body = directive
        .as_ref()
        .and_then(|d| d.reads_body)
        .unwrap_or(true);

    let body_bytes = if reads_body {
        match req.into_body().collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(e) => return Err(e),
        }
    } else {
        Bytes::new()
    };

    if let Some(ref d) = directive {
        if d.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(d.delay_ms)).await;
        }
    }

    let record = shared.record(
        HttpObs {
            method: to_hex(method.as_str().as_bytes()),
            target: to_hex(target.as_bytes()),
            protocol: to_hex(protocol.as_bytes()),
            host,
            fields,
        },
        &body_bytes,
    );

    let status_num = directive.as_ref().and_then(|d| d.status).unwrap_or(200);
    let status = match StatusCode::from_u16(status_num) {
        Ok(s) => s,
        Err(_) => {
            return Ok(Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::new()))
                .unwrap());
        }
    };

    let mut builder = Response::builder().status(status);
    if let Some(ref d) = directive {
        for pair in &d.headers {
            let Some(name_bytes) = from_hex(&pair[0]) else {
                return Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            };
            let Some(val_bytes) = from_hex(&pair[1]) else {
                return Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            };
            let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(&name_bytes),
                HeaderValue::from_bytes(&val_bytes),
            ) else {
                return Ok(Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::new()))
                    .unwrap());
            };
            builder = builder.header(name, val);
        }
    } else {
        builder = builder.header("content-type", "application/json");
    }

    let resp_body = if method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status.is_informational()
    {
        Bytes::new()
    } else if let Some(ref d) = directive {
        if let Some(ref hex_body) = d.body {
            Bytes::from(from_hex(hex_body).unwrap_or_default())
        } else {
            Bytes::from(record)
        }
    } else {
        Bytes::from(record)
    };

    let response = match builder.body(Full::new(resp_body)) {
        Ok(r) => r,
        Err(_) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::new()))
            .unwrap(),
    };
    Ok(response)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().collect();
    let mut port: u16 = 0;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            port = args[i + 1].parse().unwrap_or(0);
            i += 2;
        } else {
            i += 1;
        }
    }

    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let listener = TcpListener::bind(addr).await.expect("bind failed");
    let actual_port = listener.local_addr().expect("local_addr failed").port();

    if let Ok(port_file) = env::var("RACK_PROOF_PORT_FILE") {
        let tmp = format!("{}.tmp", port_file);
        let _ = fs::write(&tmp, format!("{}\n", actual_port));
        let _ = fs::rename(&tmp, &port_file);
    }

    let shared = Arc::new(Shared::new());

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            accept_res = listener.accept() => {
                let Ok((stream, _)) = accept_res else { continue };
                let io = TokioIo::new(stream);
                let shared = shared.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| handle(shared.clone(), req));
                    let _ = http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        }
    }
}
