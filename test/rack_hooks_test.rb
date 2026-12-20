# frozen_string_literal: true

require "time"
require_relative "test_helper"

# Unit tests for exceptions raised across Rack lifecycle hooks:
# partial hijack, body#to_path, rack.early_hints, rack.response_finished,
# rack.protocol upgrade streaming body, and pipelined body#close.
class RackHooksTest < Minitest::Test
  include RackProofTest

  Exchange = RackProof::Client::Exchange

  GOOD_ENV = {
    "REQUEST_METHOD" => "GET",
    "SCRIPT_NAME" => "",
    "PATH_INFO" => "/",
    "QUERY_STRING" => "",
    "SERVER_NAME" => "127.0.0.1",
    "SERVER_PORT" => "80",
    "SERVER_PROTOCOL" => "HTTP/1.1",
    "HTTP_HOST" => "example.com"
  }.freeze

  GOOD_FACTS = {
    "env.hash" => "true",
    "env.frozen" => "false",
    "env.string_keys" => "true",
    "cgi.binary" => "true",
    "rack.input.responds" => "each,gets,read",
    "rack.input.encoding" => "ASCII-8BIT",
    "rack.input.gets_at_eof" => "nil",
    "rack.input.read_length_at_eof" => "nil",
    "rack.input.read_at_eof" => "\"\"",
    "rack.errors.responds" => "flush,puts,write",
    "cgi.strings" => "true",
    "rack.keys" => "rack.errors,rack.input,rack.url_scheme"
  }.freeze

  STREAM_METHODS = "<<,close,close_read,close_write,closed?,flush,read,write"

  def exchange(raw = "", closed: true)
    Exchange.new(raw: raw.b, closed: closed, timed_out: false, write_error: nil)
  end

  def record(env, body = "", facts: GOOD_FACTS)
    JSON.generate(
      "env" => env.merge("rack.url_scheme" => "http").transform_values { |v| RackProof::Bytes.hex(v) },
      "body" => RackProof::Bytes.hex(body),
      "facts" => facts.transform_values { |v| RackProof::Bytes.hex(v) }
    )
  end

  def check(input, raw, records, closed: true, respond: nil)
    verdict = oracle.judge(input, respond: respond)
    checker = RackProof::Checker.new(
      ->(id) { oracle.requirements.fetch(id).level == :must },
      input: input, respond: respond, oracle: oracle
    )
    checker.check(verdict, exchange(raw, closed: closed), records).first
  end

  def req_env(path = "/", extra = {})
    GOOD_ENV.merge("PATH_INFO" => path, "QUERY_STRING" => "", "HTTP_HOST" => "example.com").merge(extra)
  end

  def test_hijack_partial_raises_accepts_partial_bytes_and_rejects_trailing_500
    req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    spec = RackProof::Response.new(
      status: 200,
      headers: [["content-type", "text/plain"]],
      body: "partial hijack",
      body_kind: "hijack_partial_raises"
    )
    hijack_rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "hijack" => "partial",
        "hijack.stream.responds" => STREAM_METHODS,
        "body.calls" => "close"
      )
    )

    good_raw = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\npartial hijack"
    assert_empty check(req, good_raw, [hijack_rec], respond: spec, closed: true)

    trailing_500 = "#{good_raw}HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror"
    findings = check(req, trailing_500, [hijack_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "SEC-BODY-ERROR-NOT-COMPLETED"

    # A server that framed partial hijack as chunked and wrote the terminating chunk after raise fails.
    completed_chunked = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\ne\r\npartial hijack\r\n0\r\n\r\n"
    findings = check(req, completed_chunked, [hijack_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "SEC-BODY-ERROR-NOT-COMPLETED"

    # A server that does not support partial hijack serves the fallback response.
    unsupported_rec = record(req_env, "", facts: GOOD_FACTS.merge("hijack" => "unsupported"))
    fallback_raw = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 14\r\n\r\npartial hijack"
    assert_empty check(req, fallback_raw, [unsupported_rec], respond: spec, closed: true)
  end

  def test_hijack_partial_raises_empty_rejects_trailing_500
    req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    spec = RackProof::Response.new(
      status: 200,
      headers: [["content-type", "text/plain"]],
      body: "",
      body_kind: "hijack_partial_raises"
    )
    hijack_rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "hijack" => "partial",
        "hijack.stream.responds" => STREAM_METHODS,
        "body.calls" => "close"
      )
    )

    good_raw = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"
    assert_empty check(req, good_raw, [hijack_rec], respond: spec, closed: true)

    trailing_500 = "#{good_raw}HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror"
    findings = check(req, trailing_500, [hijack_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "SEC-BODY-ERROR-NOT-COMPLETED"
  end

  def test_to_path_raises_accepts_500_or_each_fallback_and_requires_close
    req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    spec = RackProof::Response.new(
      status: 200,
      headers: [["content-type", "text/plain"]],
      body: "fallback",
      body_kind: "to_path_raises",
      response_finished: true
    )

    # Server calls to_path, catches exception, closes body, runs response_finished with error, returns 500.
    err_rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "body.calls" => "to_path,close",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "exception,exception",
        "response_finished.order" => "second,first"
      )
    )
    err_raw = "HTTP/1.1 500 Internal Server Error\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror"
    assert_empty check(req, err_raw, [err_rec], respond: spec, closed: true)

    # Server ignores to_path, uses each, closes body, runs response_finished with nil, returns 200.
    each_rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "body.calls" => "each,close",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "nil,nil",
        "response_finished.order" => "second,first"
      )
    )
    ok_raw = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 8\r\n\r\nfallback"
    assert_empty check(req, ok_raw, [each_rec], respond: spec, closed: true)

    # Server forgets to close body after to_path raises.
    unclosed_rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "body.calls" => "to_path",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "exception,exception",
        "response_finished.order" => "second,first"
      )
    )
    findings = check(req, err_raw, [unclosed_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "RACK-BODY-CLOSED"
  end

  def test_early_hints_raises_accepts_103_then_500_or_clean_close_and_rejects_hang
    req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    spec = RackProof::Response.new(
      status: 200,
      headers: [["content-type", "text/html"]],
      body: "ok",
      early_hints: [[["link", "</style.css>; rel=preload; as=style"]]],
      body_kind: "early_hints_raises",
      response_finished: true
    )
    rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "exception,exception",
        "response_finished.order" => "second,first"
      )
    )

    hint = "HTTP/1.1 103 Early Hints\r\nlink: </style.css>; rel=preload; as=style\r\n\r\n"
    err_500 = "HTTP/1.1 500 Internal Server Error\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror"

    # 103 followed by 500: conforms.
    assert_empty check(req, "#{hint}#{err_500}", [rec], respond: spec, closed: true)

    # 103 followed by clean close: conforms.
    assert_empty check(req, hint, [rec], respond: spec, closed: true)

    # 103 followed by hang (connection left open): fails.
    findings = check(req, hint, [rec], respond: spec, closed: false)
    assert_includes findings.map(&:requirement), "SEC-BODY-ERROR-NOT-COMPLETED"

    # 103 followed by bogus 200: fails.
    bogus_200 = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nok"
    findings = check(req, "#{hint}#{bogus_200}", [rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "SEC-BODY-ERROR-NOT-COMPLETED"
  end

  def test_response_finished_raises_runs_remaining_callbacks_and_forbids_trailing_500
    req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    spec = RackProof::Response.new(
      status: 200,
      headers: [["content-type", "text/plain"], ["content-length", "2"]],
      body: "ok",
      body_kind: "response_finished_raises",
      response_finished: true
    )
    good_rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "nil,nil",
        "response_finished.order" => "second,first"
      )
    )
    ok_raw = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"

    assert_empty check(req, ok_raw, [good_rec], respond: spec, closed: true)

    # Trailing 500 after 200 is rejected.
    trailing_500 = "#{ok_raw}HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror"
    refute_empty check(req, trailing_500, [good_rec], respond: spec, closed: true)

    # Aborting after the first raising callback (only 1 call) is rejected.
    only_one_rec = record(
      req_env,
      "",
      facts: GOOD_FACTS.merge(
        "response_finished.calls" => "1",
        "response_finished.args" => "4",
        "response_finished.error" => "nil"
      )
    )
    findings = check(req, ok_raw, [only_one_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "RACK-RESPONSE-FINISHED"
  end

  def test_protocol_upgrade_raises_forbids_trailing_500_after_101
    req = "GET /chat HTTP/1.1\r\nHost: example.com\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
    spec = RackProof::Response.new(
      status: 200,
      headers: [["content-type", "text/plain"]],
      body: "upgraded",
      body_kind: "protocol_upgrade_raises",
      protocol: "websocket"
    )
    rec = record(
      req_env("/chat", "HTTP_CONNECTION" => "upgrade", "HTTP_UPGRADE" => "websocket"),
      "",
      facts: GOOD_FACTS.merge("protocol" => "offered", "body.calls" => "call,close")
    )

    good_101 = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\nupgraded"
    assert_empty check(req, good_101, [rec], respond: spec, closed: true)

    trailing_500 = "#{good_101}HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror"
    findings = check(req, trailing_500, [rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "SEC-BODY-ERROR-NOT-COMPLETED"

    # Forgetting to close the upgrade body when call raises is rejected.
    unclosed_rec = record(
      req_env("/chat", "HTTP_CONNECTION" => "upgrade", "HTTP_UPGRADE" => "websocket"),
      "",
      facts: GOOD_FACTS.merge("protocol" => "offered", "body.calls" => "call")
    )
    findings = check(req, good_101, [unclosed_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "RACK-BODY-CLOSED"
  end

  def test_close_raises_pipelined_forbids_bogus_500_and_corrupted_second_response
    req = "GET /first HTTP/1.1\r\nHost: example.com\r\n\r\nGET /second HTTP/1.1\r\nHost: example.com\r\n\r\n"
    specs = [
      RackProof::Response.new(
        status: 200,
        headers: [["content-type", "text/plain"], ["content-length", "5"]],
        body: "first",
        body_kind: "close_raises",
        response_finished: true
      ),
      RackProof::Response.new(
        status: 200,
        headers: [["content-type", "text/plain"], ["content-length", "6"]],
        body: "second"
      )
    ]
    rec1 = record(
      req_env("/first"),
      "",
      facts: GOOD_FACTS.merge(
        "body.calls" => "each,close",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "exception,exception",
        "response_finished.order" => "second,first"
      )
    )
    rec2 = record(req_env("/second"))
    resp1 = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nfirst"
    resp2 = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 6\r\n\r\nsecond"
    bogus_500 = "HTTP/1.1 500 Internal Server Error\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: close\r\n\r\nerror"

    # Option A: server keeps connection open and answers both requests cleanly.
    assert_empty check(req, "#{resp1}#{resp2}", [rec1, rec2], respond: specs, closed: true)

    # Option B: server closes cleanly after request 1's 200 without answering request 2.
    assert_empty check(req, resp1, [rec1], respond: specs, closed: true)

    # Buggy: server writes a bogus 500 after request 1's 200 (instead of request 2).
    refute_empty check(req, "#{resp1}#{bogus_500}", [rec1], respond: specs, closed: true)

    # Buggy: server writes a bogus 500 between request 1 and request 2.
    refute_empty check(req, "#{resp1}#{bogus_500}#{resp2}", [rec1, rec2], respond: specs, closed: true)
  end
end
