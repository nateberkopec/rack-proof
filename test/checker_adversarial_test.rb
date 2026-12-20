# frozen_string_literal: true

require "time"
require_relative "test_helper"

# Adversarial soundness tests for `formal/RackProof/Rack/Check.lean`.
#
# Takes conforming transcripts across response framing, status, method,
# refusal, hijack, and error-handling classes, verifies each baseline passes
# with zero findings, and injects adversarial trailing bytes to ensure the
# Lean checker rejects every single one.
class CheckerAdversarialTest < Minitest::Test
  include RackProofTest

  Exchange = RackProof::Client::Exchange

  GOOD_ENV = {
    "REQUEST_METHOD" => "GET",
    "SCRIPT_NAME" => "",
    "PATH_INFO" => "/p",
    "QUERY_STRING" => "q",
    "SERVER_NAME" => "h",
    "SERVER_PORT" => "8080",
    "SERVER_PROTOCOL" => "HTTP/1.1",
    "HTTP_HOST" => "h"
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

  def now_httpdate
    Time.now.httpdate
  end

  def record(env, body = "", facts: GOOD_FACTS)
    JSON.generate(
      "env" => env.merge("rack.url_scheme" => "http").transform_values { |v| RackProof::Bytes.hex(v) },
      "body" => RackProof::Bytes.hex(body),
      "facts" => facts.transform_values { |v| RackProof::Bytes.hex(v) }
    )
  end

  def ok_response(body, close: false, content_type: "application/json")
    conn = close ? "connection: close\r\n" : ""
    "HTTP/1.1 200 OK\r\ndate: #{now_httpdate}\r\ncontent-type: #{content_type}\r\n" \
      "content-length: #{body.bytesize}\r\n#{conn}\r\n#{body}"
  end

  def chunked_ok_response(body, close: false, content_type: "application/json")
    conn = close ? "connection: close\r\n" : ""
    encoded = body.empty? ? "0\r\n\r\n" : "#{body.bytesize.to_s(16)}\r\n#{body}\r\n0\r\n\r\n"
    "HTTP/1.1 200 OK\r\ndate: #{now_httpdate}\r\ncontent-type: #{content_type}\r\n" \
      "transfer-encoding: chunked\r\n#{conn}\r\n#{encoded}"
  end

  def check_transcript(input:, raw:, records:, closed:, respond: nil)
    now = Time.now.to_i
    ex = Exchange.new(raw: raw.b, closed: closed, timed_out: false, write_error: nil, from: now, to: now)
    findings, unsupported = oracle.check(input: input.b, exchange: ex, records: records, respond: respond,
                                         judge_written: true)
    refute unsupported, "expected transcript to be supported"
    findings
  end

  def mandatory_findings(findings)
    findings.select { |f| oracle.requirements.fetch(f.requirement).level == :must }
  end

  # Adversarial byte sequences injected after a conforming transcript.
  def adversarial_injections
    {
      "trailing_500" => "HTTP/1.1 500 Internal Server Error\r\ndate: #{now_httpdate}\r\n" \
                        "content-type: text/plain\r\ncontent-length: 5\r\nconnection: close\r\n\r\nerror",
      "trailing_200" => "HTTP/1.1 200 OK\r\ndate: #{now_httpdate}\r\n" \
                        "content-type: text/plain\r\ncontent-length: 2\r\n\r\nhi",
      "trailing_garbage" => "GARBAGE\r\n",
      "idle_408_no_close" => "HTTP/1.1 408 Request Timeout\r\ndate: #{now_httpdate}\r\n" \
                             "content-type: text/plain\r\ncontent-length: 16\r\n\r\nRequest Timeout\n"
    }
  end

  # Build each conforming baseline transcript.
  def build_transcript(name)
    case name
    when "200_persistent_single"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      rec = record(GOOD_ENV)
      { input: req, raw: ok_response(rec), records: [rec], closed: false, respond: nil }
    when "200_close_single"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
      rec = record(GOOD_ENV.merge("HTTP_CONNECTION" => "close"))
      { input: req, raw: ok_response(rec, close: true), records: [rec], closed: true, respond: nil }
    when "200_chunked_persistent"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello",
                                     body_kind: "enumerable")
      rec = record(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,close"))
      { input: req, raw: chunked_ok_response("hello", content_type: "text/plain"),
        records: [rec], closed: false, respond: spec }
    when "200_persistent_pipelined"
      req1 = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      req2 = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      rec = record(GOOD_ENV)
      { input: req1 + req2, raw: ok_response(rec) + ok_response(rec), records: [rec, rec], closed: false, respond: nil }
    when "200_close_pipelined"
      req1 = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      req2 = "GET /p?q HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
      rec1 = record(GOOD_ENV)
      rec2 = record(GOOD_ENV.merge("HTTP_CONNECTION" => "close"))
      { input: req1 + req2, raw: ok_response(rec1) + ok_response(rec2, close: true),
        records: [rec1, rec2], closed: true, respond: nil }
    when "204_no_content"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 204, headers: [], body: "")
      rec = record(GOOD_ENV)
      raw = "HTTP/1.1 204 No Content\r\ndate: #{now_httpdate}\r\n\r\n"
      { input: req, raw: raw, records: [rec], closed: false, respond: spec }
    when "304_not_modified"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 304, headers: [%w[etag "v1"]], body: "")
      rec = record(GOOD_ENV)
      raw = "HTTP/1.1 304 Not Modified\r\ndate: #{now_httpdate}\r\netag: \"v1\"\r\n\r\n"
      { input: req, raw: raw, records: [rec], closed: false, respond: spec }
    when "head"
      req = "HEAD /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], %w[content-length 5]],
                                     body: "hello")
      rec = record(GOOD_ENV.merge("REQUEST_METHOD" => "HEAD"))
      raw = "HTTP/1.1 200 OK\r\ndate: #{now_httpdate}\r\ncontent-type: text/plain\r\ncontent-length: 5\r\n\r\n"
      { input: req, raw: raw, records: [rec], closed: false, respond: spec }
    when "400_refusal"
      req = "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n"
      raw = "HTTP/1.1 400 Bad Request\r\ndate: #{now_httpdate}\r\ncontent-type: text/plain\r\n" \
            "content-length: 12\r\nconnection: close\r\n\r\nBad Request\n"
      { input: req, raw: raw, records: [], closed: true, respond: nil }
    when "hijack_full"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hijacked",
                                     body_kind: "hijack_full")
      rec = record(GOOD_ENV, "", facts: GOOD_FACTS.merge("hijack" => "full", "hijack.io" => "true"))
      raw = RackProof::ProbeApp.hijack_octets(200, { "content-type" => "text/plain" }, "hijacked")
      { input: req, raw: raw, records: [rec], closed: true, respond: spec }
    when "hijack_full_raises"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hijacked",
                                     body_kind: "hijack_full_raises")
      rec = record(GOOD_ENV, "", facts: GOOD_FACTS.merge("hijack" => "full", "hijack.io" => "true"))
      raw = RackProof::ProbeApp.hijack_octets(200, { "content-type" => "text/plain" }, "hijacked")
      { input: req, raw: raw, records: [rec], closed: true, respond: spec }
    when "hijack_partial"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "streamed",
                                     body_kind: "hijack_partial")
      rec = record(GOOD_ENV, "", facts: GOOD_FACTS.merge(
        "hijack" => "partial",
        "hijack.stream.responds" => "<<,close,close_read,close_write,closed?,flush,read,write"
      ))
      raw = "HTTP/1.1 200 OK\r\ndate: #{now_httpdate}\r\ncontent-type: text/plain\r\n" \
            "connection: close\r\n\r\nstreamed"
      { input: req, raw: raw, records: [rec], closed: true, respond: spec }
    when "hijack_partial_content_length"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], %w[content-length 8]],
                                     body: "streamed", body_kind: "hijack_partial")
      rec = record(GOOD_ENV, "", facts: GOOD_FACTS.merge(
        "hijack" => "partial",
        "hijack.stream.responds" => "<<,close,close_read,close_write,closed?,flush,read,write"
      ))
      raw = "HTTP/1.1 200 OK\r\ndate: #{now_httpdate}\r\ncontent-type: text/plain\r\n" \
            "content-length: 8\r\nconnection: close\r\n\r\nstreamed"
      { input: req, raw: raw, records: [rec], closed: true, respond: spec }
    when "close_raises_persistent"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], %w[content-length 2]],
                                     body: "ok", body_kind: "close_raises", response_finished: true)
      rec = record(GOOD_ENV, "", facts: GOOD_FACTS.merge(
        "body.calls" => "each,close",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "exception,exception",
        "response_finished.order" => "second,first"
      ))
      { input: req, raw: ok_response("ok", content_type: "text/plain"), records: [rec], closed: false, respond: spec }
    when "close_raises_close"
      req = "GET /p?q HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
      spec = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], %w[content-length 2]],
                                     body: "ok", body_kind: "close_raises", response_finished: true)
      rec = record(GOOD_ENV.merge("HTTP_CONNECTION" => "close"), "", facts: GOOD_FACTS.merge(
        "body.calls" => "each,close",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "exception,exception",
        "response_finished.order" => "second,first"
      ))
      { input: req, raw: ok_response("ok", close: true, content_type: "text/plain"),
        records: [rec], closed: true, respond: spec }
    else
      raise ArgumentError, "unknown transcript #{name}"
    end
  end

  TRANSCRIPTS = %w[
    200_persistent_single
    200_close_single
    200_chunked_persistent
    200_persistent_pipelined
    200_close_pipelined
    204_no_content
    304_not_modified
    head
    400_refusal
    hijack_full
    hijack_full_raises
    hijack_partial
    hijack_partial_content_length
    close_raises_persistent
    close_raises_close
  ].freeze

  TRANSCRIPTS.each do |name|
    define_method("test_baseline_conforms_#{name}") do
      tx = build_transcript(name)
      findings = check_transcript(**tx)
      assert_empty findings, "baseline #{name} should conform, got: #{findings.inspect}"
    end

    %w[trailing_500 trailing_200 trailing_garbage idle_408_no_close].each do |injection|
      define_method("test_rejects_#{injection}_after_#{name}") do
        tx = build_transcript(name)
        extra = adversarial_injections.fetch(injection)

        # Test with the baseline's closed flag AND (if persistent) when the
        # server closes the connection after emitting the adversarial bytes.
        closed_variants = tx[:closed] ? [true] : [false, true]
        closed_variants.each do |closed|
          findings = check_transcript(**tx.merge(raw: tx[:raw] + extra, closed: closed))
          refute_empty findings,
                       "expected Check.lean to reject #{injection} after #{name} (closed: #{closed}), got no findings"
          if injection == "idle_408_no_close"
            reqs = findings.map(&:requirement)
            assert(mandatory_findings(findings).any? || reqs.include?("HTTP-RESPONSE-408-CLOSE"),
                   "expected mandatory finding or HTTP-RESPONSE-408-CLOSE for #{injection} after #{name} " \
                   "(closed: #{closed}), got: #{findings.inspect}")
          else
            must = mandatory_findings(findings)
            refute_empty must,
                         "expected Check.lean to reject #{injection} after #{name} (closed: #{closed}) " \
                         "with a mandatory finding, got: #{findings.inspect}"
          end
        end
      end
    end
  end
end
