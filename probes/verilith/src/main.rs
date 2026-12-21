// Verilith owns the HTTP/1.x connection, parsing, and response framing.
use std::env;
use std::sync::Arc;
use std::time::Duration;

use verilith_server::{serve, Config, Field, Request, Response};

#[path = "../../protocol.rs"]
mod protocol;
use protocol::{from_hex, to_hex, HttpObs, RespondDirective, Shared};

fn respond(res: &mut Response, directive: RespondDirective, record: String) -> Option<()> {
    let mut headers = Vec::new();
    for [name, value] in directive.headers {
        let name = from_hex(&name)?;
        // Response::send computes framing from the body and rejects these fields.
        if name.eq_ignore_ascii_case(b"content-length")
            || name.eq_ignore_ascii_case(b"transfer-encoding")
        {
            continue;
        }
        headers.push((name, from_hex(&value)?));
    }
    let fields: Vec<_> = headers
        .iter()
        .map(|(name, value)| Field { name, value })
        .collect();
    let body = match directive.body {
        Some(hex) => from_hex(&hex)?,
        None => record.into_bytes(),
    };
    res.send(directive.status.unwrap_or(200), &fields, &body)
        .ok()
}

fn handle(shared: &Shared, req: &Request, res: &mut Response) {
    let protocol = format!("HTTP/1.{}", req.minor);
    if shared.sync(req.method, req.target, protocol.as_bytes()) {
        let _ = res.send(200, &[], b"ok");
        return;
    }

    let _guard = shared.begin();
    let directive = shared.next_respond_directive();
    // Verilith buffers and decodes the full body before calling the handler.
    let body = match &directive {
        Some(d) if d.reads_body == Some(false) => &[][..],
        _ => req.body,
    };
    if let Some(d) = &directive {
        if d.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(d.delay_ms));
        }
    }

    let record = shared.record(
        HttpObs {
            method: to_hex(req.method),
            target: to_hex(req.target),
            protocol: to_hex(protocol.as_bytes()),
            host: None, // Host is included in the ordered field lines.
            fields: req.headers().map(|(n, v)| [to_hex(n), to_hex(v)]).collect(),
        },
        body,
    );
    if let Some(d) = directive {
        if respond(res, d, record).is_none() {
            res.error(500);
        }
    } else {
        let json = Field {
            name: b"Content-Type",
            value: b"application/json",
        };
        let _ = res.send(200, &[json], record.as_bytes());
    }
}

fn main() -> std::io::Result<()> {
    // serve() binds its own sockets, so use the port reserved by Rack Proof.
    let port = env::args()
        .skip_while(|arg| arg != "--port")
        .nth(1)
        .expect("missing --port")
        .parse()
        .expect("invalid port");
    let config = Config {
        addr: [127, 0, 0, 1],
        port,
        ..Config::default()
    };
    let shared = Shared::new();
    let handler = move |req: &Request, res: &mut Response| handle(&shared, req, res);
    serve(config, Arc::new(handler))
}
