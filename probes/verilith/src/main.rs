use std::sync::Arc;
use std::time::Duration;

use rack_proof_probe::{to_hex, HttpObs, Probe};
use verilith_server::{serve, Config, Field, Request, Response};

fn handle(probe: &Probe, req: &Request, res: &mut Response) {
    let protocol = format!("HTTP/1.{}", req.minor);
    if probe.sync(req.method, req.target, protocol.as_bytes()) {
        let _ = res.send(200, &[], b"ok");
        return;
    }

    let _guard = probe.begin();
    let directive = probe.next_respond_directive();
    let mut body = req.body;
    if let Some(d) = &directive {
        if d.reads_body == Some(false) {
            body = &[];
        }
        if d.delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(d.delay_ms));
        }
    }

    let record = probe.record(
        HttpObs {
            method: to_hex(req.method),
            target: to_hex(req.target),
            protocol: to_hex(protocol.as_bytes()),
            host: None,
            fields: req.headers().map(|(k, v)| [to_hex(k), to_hex(v)]).collect(),
        },
        body,
    );

    let Some(d) = directive else {
        let json = Field {
            name: b"Content-Type",
            value: b"application/json",
        };
        let _ = res.send(200, &[json], record.as_bytes());
        return;
    };
    let Some(headers) = d.decoded_headers() else {
        res.error(500);
        return;
    };
    let fields: Vec<_> = headers
        .iter()
        .filter(|(name, _)| {
            !name.eq_ignore_ascii_case(b"content-length")
                && !name.eq_ignore_ascii_case(b"transfer-encoding")
        })
        .map(|(name, value)| Field { name, value })
        .collect();
    if res
        .send(d.status.unwrap_or(200), &fields, &d.response_body(record))
        .is_err()
    {
        res.error(500);
    }
}

fn main() -> std::io::Result<()> {
    let config = Config {
        port: rack_proof_probe::port(),
        ..Config::default()
    };
    let probe = Probe::from_env();
    serve(
        config,
        Arc::new(move |req: &Request, res: &mut Response| handle(&probe, req, res)),
    )
}
