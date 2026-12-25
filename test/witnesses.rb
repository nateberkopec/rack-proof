# frozen_string_literal: true

require "json"
require "time"
require "rack_proof"

module RackProofTest
  # Bi-directional non-vacuity witnesses for every requirement in the Lean
  # oracle (`oracle.requirements.keys`).
  #
  # Every requirement is covered in one of two ways:
  #   - DIRECT: a concrete passing transcript (`oracle.check` returns no
  #     findings and is not unsupported) and a concrete failing transcript
  #     (`oracle.check` returns a finding citing that exact requirement ID),
  #     plus one cross-connection harness witness (`SEC-CONNECTION-ISOLATION`).
  #   - PERMISSION_EXEMPTIONS: the small, audited set of `:should` pure-permission
  #     requirements that widen what a server may do without ever emitting a
  #     finding under `checkConnection` (`permission := req.level != .must` with
  #     `mismatch := true`, or `EnvExpectation.permitted` widening). Even these
  #     are verified bi-directionally: exercising the permission produces 0
  #     findings while citing the ID in `verdict.raw`, whereas the exact same
  #     server behavior on a control request where the permission does not apply
  #     is rejected by `checkConnection`.
  module Witnesses
    NOW = 1_700_000_000
    HTTP_DATE = Time.at(NOW).utc.httpdate.freeze
    STALE_DATE = Time.at(NOW - 3600).utc.httpdate.freeze

    Exchange = RackProof::Client::Exchange
    Response = RackProof::Response

    GOOD_FACTS = {
      "env.hash" => "true",
      "env.frozen" => "false",
      "env.string_keys" => "true",
      "cgi.binary" => "true",
      "rack.input.responds" => "each,gets,read",
      "rack.input.encoding" => "ASCII-8BIT",
      "rack.input.binmode" => "true",
      "rack.input.gets_at_eof" => "nil",
      "rack.input.read_length_at_eof" => "nil",
      "rack.input.read_at_eof" => "\"\"",
      "rack.input.read_nil_at_eof" => "\"\"",
      "rack.errors.responds" => "flush,puts,write",
      "cgi.strings" => "true",
      "cgi.keys" => "PATH_INFO,QUERY_STRING,REQUEST_METHOD,SERVER_PROTOCOL",
      "rack.keys" => "rack.errors,rack.input,rack.url_scheme"
    }.freeze

    GOOD_ENV = {
      "REQUEST_METHOD" => "GET",
      "SCRIPT_NAME" => "",
      "PATH_INFO" => "/",
      "QUERY_STRING" => "",
      "SERVER_NAME" => "h",
      "SERVER_PORT" => "8080",
      "SERVER_PROTOCOL" => "HTTP/1.1",
      "HTTP_HOST" => "h"
    }.freeze

    STREAM_METHODS = "<<,close,close_read,close_write,closed?,flush,read,write"

    Transcript = Data.define(:input, :raw, :records, :closed, :reset, :half_closed, :from, :to, :waits, :respond, :mode, :non_persistent)

    module_function

    def rec(env = GOOD_ENV, body = "", facts: GOOD_FACTS)
      full_env = { "rack.url_scheme" => "http" }.merge(env)
      JSON.generate(
        "env" => full_env.transform_values { |v| RackProof::Bytes.hex(v) },
        "body" => RackProof::Bytes.hex(body),
        "facts" => facts.transform_values { |v| RackProof::Bytes.hex(v) }
      )
    end

    def dated(status, body = "", headers = { "content-type" => "application/json" }, version: "HTTP/1.1",
              reason: "OK", date: HTTP_DATE, length: true)
      lines = ["#{version} #{status} #{reason}"]
      lines << "date: #{date}" if date
      headers.each do |k, v|
        Array(v).each { |val| lines << "#{k}: #{val}" }
      end
      lines << "content-length: #{body.bytesize}" if length && !headers.keys.any? { |k| k.downcase == "content-length" }
      "#{lines.join("\r\n")}\r\n\r\n#{body}".b
    end

    def tx(input, raw, records = [], closed: true, reset: false, half_closed: false,
           from: NOW, to: NOW, waits: nil, respond: nil, mode: :rack, non_persistent: false)
      Transcript.new(
        input: input.b, raw: raw.b, records: records, closed: closed, reset: reset,
        half_closed: half_closed, from: from, to: to, waits: waits, respond: respond, mode: mode,
        non_persistent: non_persistent
      )
    end

    def check_tx(oracle, t)
      ex = Exchange.new(
        raw: t.raw, closed: t.closed, timed_out: false, write_error: nil,
        reset: t.reset, half_closed: t.half_closed, from: t.from, to: t.to, waits: t.waits
      )
      oracle.check(
        input: t.input, exchange: ex, records: t.records, respond: t.respond,
        mode: t.mode, judge_written: true, non_persistent: t.non_persistent
      )
    end

    def build_witnesses
      get = "GET / HTTP/1.1\r\nHost: h\r\n\r\n"
      good = rec(GOOD_ENV)
      ok = dated(200, good)
      bad400 = dated(400, "bad request", { "content-type" => "text/plain" }, reason: "Bad Request")
      err500 = dated(500, "error", { "content-type" => "text/plain" }, reason: "Internal Server Error")
      ok_plain = dated(200, "ok", { "content-type" => "text/plain" })
      plain_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok")
      hello_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello")

      direct = {}

      # -----------------------------------------------------------------------
      # HTTP requirements
      # -----------------------------------------------------------------------

      # HTTP-1.0-BODY-CONTENT-LENGTH
      put10_in = "PUT / HTTP/1.0\r\nHost: h\r\n\r\nhello"
      put10_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "PUT", "SERVER_PROTOCOL" => "HTTP/1.0"))
      direct["HTTP-1.0-BODY-CONTENT-LENGTH"] = {
        pass: tx(put10_in, bad400),
        fail: tx(put10_in, dated(200, put10_rec), [put10_rec])
      }

      # HTTP-1.0-CLOSE
      get10_in = "GET / HTTP/1.0\r\nHost: h\r\n\r\n"
      r10 = rec(GOOD_ENV.merge("SERVER_PROTOCOL" => "HTTP/1.0"))
      get10_two = "GET /1 HTTP/1.0\r\nHost: h\r\nContent-Length: 0\r\n\r\nGET /2 HTTP/1.0\r\nHost: h\r\n\r\n"
      r10_1 = rec(GOOD_ENV.merge("PATH_INFO" => "/1", "SERVER_PROTOCOL" => "HTTP/1.0", "CONTENT_LENGTH" => "0"))
      r10_2 = rec(GOOD_ENV.merge("PATH_INFO" => "/2", "SERVER_PROTOCOL" => "HTTP/1.0"))
      direct["HTTP-1.0-CLOSE"] = {
        pass: tx(get10_in, dated(200, r10), [r10], closed: true),
        fail: tx(get10_two, dated(200, r10_1) + dated(200, r10_2), [r10_1, r10_2], closed: false)
      }

      # HTTP-1.0-KEEP-ALIVE-LENGTH
      get10_ka_in = "GET / HTTP/1.0\r\nHost: h\r\nConnection: keep-alive\r\n\r\n"
      r10_ka = rec(GOOD_ENV.merge("SERVER_PROTOCOL" => "HTTP/1.0", "HTTP_CONNECTION" => "keep-alive"),
                   "", facts: GOOD_FACTS.merge("body.calls" => "each,close"))
      enum_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello", body_kind: "enumerable")
      ka_closed_ok = "HTTP/1.1 200 OK\r\ndate: #{HTTP_DATE}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nhello"
      ka_bad_close_delim = "HTTP/1.1 200 OK\r\ndate: #{HTTP_DATE}\r\ncontent-type: text/plain\r\nconnection: keep-alive\r\n\r\nhello"
      direct["HTTP-1.0-KEEP-ALIVE-LENGTH"] = {
        pass: tx(get10_ka_in, ka_closed_ok, [r10_ka], respond: enum_resp, closed: true),
        fail: tx(get10_ka_in, ka_bad_close_delim, [r10_ka], respond: enum_resp, closed: true)
      }

      # HTTP-1.0-POST-CONTENT-LENGTH
      post10_in = "POST / HTTP/1.0\r\nHost: h\r\n\r\nhello"
      post10_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "SERVER_PROTOCOL" => "HTTP/1.0"))
      direct["HTTP-1.0-POST-CONTENT-LENGTH"] = {
        pass: tx(post10_in, bad400),
        fail: tx(post10_in, dated(200, post10_rec), [post10_rec])
      }

      # HTTP-1.0-REQUEST-LINE-TOLERANT
      ws10_in = "GET  / HTTP/1.0\r\nHost: h\r\n\r\n"
      direct["HTTP-1.0-REQUEST-LINE-TOLERANT"] = {
        pass: tx(ws10_in, dated(200, r10), [r10]),
        fail: tx(ws10_in, bad400)
      }

      # HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH
      empty_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "")
      direct["HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH"] = {
        pass: tx(get10_in, dated(200, "", { "content-type" => "text/plain" }), [r10], respond: empty_resp),
        fail: tx(get10_in, dated(200, "", { "content-type" => "text/plain" }, length: false), [r10], respond: empty_resp)
      }

      # HTTP-BODY-INCOMPLETE
      inc_body_in = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nhi"
      post_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "10"), "hi")
      direct["HTTP-BODY-INCOMPLETE"] = {
        pass: tx(inc_body_in, "", [], closed: true, half_closed: true),
        fail: tx(inc_body_in, dated(200, post_rec), [post_rec], closed: true, half_closed: true)
      }

      # HTTP-CHUNK-EXT-IGNORED
      cext_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n0\r\n\r\n"
      cext_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked"), "hello")
      cext_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked"), "wrong")
      direct["HTTP-CHUNK-EXT-IGNORED"] = {
        pass: tx(cext_in, dated(200, cext_ok), [cext_ok]),
        fail: tx(cext_in, dated(200, cext_bad), [cext_bad])
      }

      # HTTP-CHUNK-SIZE-OVERFLOW
      cwrap_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n100000000\r\nhello\r\n0\r\n\r\n"
      cwrap_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked"), "hello")
      direct["HTTP-CHUNK-SIZE-OVERFLOW"] = {
        pass: tx(cwrap_in, "", [], closed: true, half_closed: true),
        fail: tx(cwrap_in, dated(200, cwrap_rec), [cwrap_rec], closed: true, half_closed: true)
      }

      # HTTP-CHUNKED-MALFORMED
      cmalf_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n"
      direct["HTTP-CHUNKED-MALFORMED"] = {
        pass: tx(cmalf_in, bad400),
        fail: tx(cmalf_in, dated(200, cwrap_rec), [cwrap_rec])
      }

      # HTTP-CHUNKED-PARAMETERS
      cparam_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked;foo=bar\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      cparam_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked;foo=bar"), "hello")
      direct["HTTP-CHUNKED-PARAMETERS"] = {
        pass: tx(cparam_in, bad400),
        fail: tx(cparam_in, dated(200, cparam_rec), [cparam_rec])
      }

      # HTTP-CLIENT-CLOSE-HONORED
      direct["HTTP-CLIENT-CLOSE-HONORED"] = {
        pass: tx(get, ok, [good], closed: true, half_closed: true),
        fail: tx(get, ok, [good], closed: false, half_closed: true)
      }

      # HTTP-CLOSE-AFTER-CLOSE-SENT
      two_gets = "GET /1 HTTP/1.1\r\nHost: h\r\n\r\nGET /2 HTTP/1.1\r\nHost: h\r\n\r\n"
      r1 = rec(GOOD_ENV.merge("PATH_INFO" => "/1"))
      r2 = rec(GOOD_ENV.merge("PATH_INFO" => "/2"))
      r1_close = dated(200, r1, { "content-type" => "application/json", "connection" => "close" })
      ok_close = dated(200, good, { "content-type" => "application/json", "connection" => "close" })
      direct["HTTP-CLOSE-AFTER-CLOSE-SENT"] = {
        pass: tx(get, ok_close, [good], closed: true),
        fail: tx(two_gets, r1_close + dated(200, r2), [r1, r2], closed: false)
      }

      # HTTP-NON-PERSISTENT-CLOSE
      direct["HTTP-NON-PERSISTENT-CLOSE"] = {
        pass: tx(two_gets, dated(200, r1) + dated(200, r2), [r1, r2], closed: false),
        fail: tx(get, ok, [good], non_persistent: true)
      }

      # HTTP-CLOSE-ANNOUNCED
      not_found_spec = [
        RackProof::Response.new(status: 404, headers: [["content-type", "text/plain"]], body: "missing"),
        RackProof::Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "ok")
      ]
      r1_404 = dated(404, "missing", { "content-type" => "text/plain" }, reason: "Not Found")
      r2_ok = dated(200, "ok", { "content-type" => "text/plain" })
      direct["HTTP-CLOSE-ANNOUNCED"] = {
        pass: tx(two_gets, r1_404 + r2_ok, [r1, r2], closed: false, respond: not_found_spec),
        fail: tx(two_gets, r1_404, [r1], closed: true, respond: not_found_spec)
      }

      # HTTP-METHODS-GET-HEAD
      r501 = dated(501, "not implemented", { "content-type" => "text/plain" }, reason: "Not Implemented")
      direct["HTTP-METHODS-GET-HEAD"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, r501, [])
      }

      # HTTP-OCTET-PARSING
      obs_in = "GET / HTTP/1.1\r\nHost: h\r\nX-Bin: \x80\xff\r\n\r\n".b
      obs_rec = rec(GOOD_ENV.merge("HTTP_X_BIN" => "\x80\xff".b))
      direct["HTTP-OCTET-PARSING"] = {
        pass: tx(obs_in, dated(200, obs_rec), [obs_rec]),
        fail: tx(obs_in, bad400, [])
      }

      # HTTP-RESPONSE-206-IF-RANGE
      if_range_in = "GET / HTTP/1.1\r\nHost: h\r\nRange: bytes=0-1\r\nIf-Range: \"abc\"\r\n\r\n"
      if_range_rec = rec(GOOD_ENV.merge("HTTP_RANGE" => "bytes=0-1", "HTTP_IF_RANGE" => "\"abc\""))
      if_range_spec = RackProof::Response.new(
        status: 206,
        headers: [["content-range", "bytes 0-1/5"], ["etag", "\"abc\""]],
        body: "ab"
      )
      direct["HTTP-RESPONSE-206-IF-RANGE"] = {
        pass: tx(if_range_in,
                 dated(206, "ab", { "content-range" => "bytes 0-1/5", "etag" => "\"abc\"" }, reason: "Partial Content"),
                 [if_range_rec], respond: if_range_spec),
        fail: tx(if_range_in,
                 dated(206, "ab", { "content-range" => "bytes 0-1/5", "etag" => "\"abc\"", "content-type" => "text/plain" }, reason: "Partial Content"),
                 [if_range_rec], respond: if_range_spec)
      }

      # HTTP-COMPRESSION-CODING-PARAMS
      te_gzip_in = "GET / HTTP/1.1\r\nHost: h\r\nTE: gzip\r\n\r\n"
      te_gzip_rec = rec(GOOD_ENV.merge("HTTP_TE" => "gzip"))
      direct["HTTP-COMPRESSION-CODING-PARAMS"] = {
        pass: tx(te_gzip_in, dated(200, te_gzip_rec), [te_gzip_rec]),
        fail: tx(te_gzip_in,
                 dated(200, "0\r\n\r\n", { "content-type" => "application/json", "transfer-encoding" => "gzip;a=1, chunked" }, length: false),
                 [te_gzip_rec])
      }

      # HTTP-CONNECT-PORT
      conn_bad_in = "CONNECT example.com:abc HTTP/1.1\r\nHost: example.com:abc\r\n\r\n"
      conn_bad_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "CONNECT", "PATH_INFO" => "", "HTTP_HOST" => "example.com:abc"))
      direct["HTTP-CONNECT-PORT"] = {
        pass: tx(conn_bad_in, bad400),
        fail: tx(conn_bad_in, dated(200, "", {}, length: false), [conn_bad_rec])
      }

      # HTTP-CONNECT-REJECT-CLOSE
      conn_two = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n"
      mna405 = dated(405, "not allowed", { "content-type" => "text/plain", "allow" => "GET" }, reason: "Method Not Allowed")
      direct["HTTP-CONNECT-REJECT-CLOSE"] = {
        pass: tx(conn_two, mna405, [], closed: true),
        fail: tx(conn_two, mna405, [], closed: false)
      }

      # HTTP-CONNECT-RESPONSE
      conn_in = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
      conn_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "CONNECT", "PATH_INFO" => "example.com:443", "SERVER_NAME" => "example.com", "HTTP_HOST" => "example.com:443"))
      conn_ok_resp = Response.new(status: 200, headers: [], body: "")
      direct["HTTP-CONNECT-RESPONSE"] = {
        pass: tx(conn_in, dated(200, "", {}, length: false), [conn_rec], respond: conn_ok_resp),
        fail: tx(conn_in, dated(200, "", { "content-length" => "0" }), [conn_rec], respond: conn_ok_resp)
      }

      # HTTP-CONNECTION-CLOSE
      cc_two = "GET /1 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\nGET /2 HTTP/1.1\r\nHost: h\r\n\r\n"
      cc_r1 = rec(GOOD_ENV.merge("PATH_INFO" => "/1", "HTTP_CONNECTION" => "close"))
      cc_r1_resp = dated(200, cc_r1, { "content-type" => "application/json", "connection" => "close" })
      direct["HTTP-CONNECTION-CLOSE"] = {
        pass: tx(cc_two, cc_r1_resp, [cc_r1], closed: true),
        fail: tx(cc_two, cc_r1_resp + dated(200, r2), [cc_r1, r2], closed: false)
      }

      # HTTP-CONNECTION-CLOSE-ANNOUNCED
      cc_in = "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"
      cc_rec = rec(GOOD_ENV.merge("HTTP_CONNECTION" => "close"))
      direct["HTTP-CONNECTION-CLOSE-ANNOUNCED"] = {
        pass: tx(cc_in, dated(200, cc_rec, { "content-type" => "application/json", "connection" => "close" }), [cc_rec]),
        fail: tx(cc_in, dated(200, cc_rec), [cc_rec])
      }

      # HTTP-CONNECTION-NO-CARRYOVER
      carry_in = "GET /1 HTTP/1.1\r\nHost: h\r\nX-First: yes\r\n\r\nGET /2 HTTP/1.1\r\nHost: h\r\n\r\n"
      carry_r1 = rec(GOOD_ENV.merge("PATH_INFO" => "/1", "HTTP_X_FIRST" => "yes"))
      carry_r2_bad = rec(GOOD_ENV.merge("PATH_INFO" => "/2", "HTTP_X_FIRST" => "yes"))
      direct["HTTP-CONNECTION-NO-CARRYOVER"] = {
        pass: tx(carry_in, dated(200, carry_r1) + dated(200, r2), [carry_r1, r2]),
        fail: tx(carry_in, dated(200, carry_r1) + dated(200, carry_r2_bad), [carry_r1, carry_r2_bad])
      }

      # HTTP-CONTENT-LENGTH-INVALID
      bad_cl_in = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\n\r\n"
      direct["HTTP-CONTENT-LENGTH-INVALID"] = {
        pass: tx(bad_cl_in, bad400),
        fail: tx(bad_cl_in, dated(200, good), [good])
      }

      # HTTP-CONTENT-LENGTH-OVERFLOW
      big_cl_in = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 9999999999\r\n\r\nhi"
      big_cl_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "9999999999"), "hi")
      direct["HTTP-CONTENT-LENGTH-OVERFLOW"] = {
        pass: tx(big_cl_in, "", [], closed: true, half_closed: true),
        fail: tx(big_cl_in, dated(200, big_cl_rec), [big_cl_rec], closed: true, half_closed: true)
      }

      # HTTP-CONTENT-LENGTH-REPEATED
      rep_cl_in = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5, 5\r\n\r\nhello"
      direct["HTTP-CONTENT-LENGTH-REPEATED"] = {
        pass: tx(rep_cl_in, bad400),
        fail: tx(rep_cl_in, err500)
      }

      # HTTP-DATE-ACCURATE
      direct["HTTP-DATE-ACCURATE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, date: STALE_DATE), [good])
      }

      # HTTP-DATE-ORIGIN
      direct["HTTP-DATE-ORIGIN"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, date: nil), [good])
      }

      # HTTP-ERROR-RESPONSE-EXPLANATION
      no_host_in = "GET / HTTP/1.1\r\n\r\n"
      direct["HTTP-ERROR-RESPONSE-EXPLANATION"] = {
        pass: tx(no_host_in, bad400),
        fail: tx(no_host_in, dated(400, "", {}, reason: "Bad Request"))
      }

      # HTTP-EXPECT-CONTINUE
      exp_in = "POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello"
      exp_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5", "HTTP_EXPECT" => "100-continue"), "hello")
      cont100 = "HTTP/1.1 100 Continue\r\n\r\n"
      direct["HTTP-EXPECT-CONTINUE"] = {
        pass: tx(exp_in, cont100 + dated(200, exp_rec), [exp_rec], waits: [[exp_in.bytesize - 5, cont100]]),
        fail: tx(exp_in, dated(200, exp_rec), [exp_rec], waits: [[exp_in.bytesize - 5, ""]])
      }

      # HTTP-EXPECT-UNKNOWN
      exp_unk_in = "GET / HTTP/1.1\r\nHost: h\r\nExpect: unknown\r\n\r\n"
      direct["HTTP-EXPECT-UNKNOWN"] = {
        pass: tx(exp_unk_in, dated(417, "expectation failed", { "content-type" => "text/plain" }, reason: "Expectation Failed")),
        fail: tx(exp_unk_in, bad400)
      }

      # HTTP-FIELD-VALUE-NUL
      nul_in = "GET / HTTP/1.1\r\nHost: h\r\nX-Nul: a\x00b\r\n\r\n".b
      nul_rec_bad = rec(GOOD_ENV.merge("HTTP_X_NUL" => "a\x00b".b))
      direct["HTTP-FIELD-VALUE-NUL"] = {
        pass: tx(nul_in, bad400),
        fail: tx(nul_in, dated(200, nul_rec_bad), [nul_rec_bad])
      }

      # HTTP-FIELD-WS-BEFORE-COLON
      ws_col_in = "GET / HTTP/1.1\r\nHost : h\r\n\r\n"
      direct["HTTP-FIELD-WS-BEFORE-COLON"] = {
        pass: tx(ws_col_in, bad400),
        fail: tx(ws_col_in, ok, [good])
      }

      # HTTP-FIELDS-TOO-LARGE
      big_hdr_in = "GET / HTTP/1.1\r\nHost: h\r\nX-Big: #{"a" * 8000}\r\n\r\n"
      direct["HTTP-FIELDS-TOO-LARGE"] = {
        pass: tx(big_hdr_in, dated(431, "X-Big too large", { "content-type" => "text/plain" }, reason: "Request Header Fields Too Large")),
        fail: tx(big_hdr_in, err500)
      }

      # HTTP-FRAMING-ERROR-CLOSE
      framing_two = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: abc\r\n\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-FRAMING-ERROR-CLOSE"] = {
        pass: tx(framing_two, bad400, [], closed: true),
        fail: tx(framing_two, bad400 + ok, [good], closed: false)
      }

      # HTTP-HEAD-CONTENT-LENGTH
      head_in = "HEAD / HTTP/1.1\r\nHost: h\r\n\r\n"
      head_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "HEAD"))
      direct["HTTP-HEAD-CONTENT-LENGTH"] = {
        pass: tx(head_in, dated(200, "", { "content-type" => "text/plain", "content-length" => "5" }), [head_rec], respond: hello_resp),
        fail: tx(head_in, dated(200, "", { "content-type" => "text/plain", "content-length" => "99" }), [head_rec], respond: hello_resp)
      }

      # HTTP-HEAD-NO-CONTENT
      direct["HTTP-HEAD-NO-CONTENT"] = {
        pass: tx(head_in, dated(200, "", { "content-type" => "text/plain", "content-length" => "5" }), [head_rec], respond: hello_resp),
        fail: tx(head_in, dated(200, "hello", { "content-type" => "text/plain" }), [head_rec], respond: hello_resp)
      }

      # HTTP-HEAD-SAME-FIELDS
      get_head_in = "GET / HTTP/1.1\r\nHost: h\r\n\r\nHEAD / HTTP/1.1\r\nHost: h\r\n\r\n"
      gh_get_resp = dated(200, "hello", { "content-type" => "text/plain", "etag" => "\"v1\"" })
      gh_head_ok = dated(200, "", { "content-type" => "text/plain", "etag" => "\"v1\"", "content-length" => "5" })
      gh_head_bad = dated(200, "", { "content-type" => "text/plain", "content-length" => "5" })
      gh_app = Response.new(status: 200, headers: [%w[content-type text/plain], ["etag", "\"v1\""]], body: "hello")
      direct["HTTP-HEAD-SAME-FIELDS"] = {
        pass: tx(get_head_in, gh_get_resp + gh_head_ok, [good, head_rec], respond: [gh_app, gh_app]),
        fail: tx(get_head_in, gh_get_resp + gh_head_bad, [good, head_rec], respond: [gh_app, gh_app])
      }

      # HTTP-HOST-DUPLICATE
      dup_host_in = "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"
      direct["HTTP-HOST-DUPLICATE"] = {
        pass: tx(dup_host_in, bad400),
        fail: tx(dup_host_in, ok, [good])
      }

      # HTTP-HOST-INVALID
      bad_host_in = "GET / HTTP/1.1\r\nHost: bad host\r\n\r\n"
      direct["HTTP-HOST-INVALID"] = {
        pass: tx(bad_host_in, bad400),
        fail: tx(bad_host_in, ok, [good])
      }

      # HTTP-HOST-MISSING
      direct["HTTP-HOST-MISSING"] = {
        pass: tx(no_host_in, bad400),
        fail: tx(no_host_in, ok, [good])
      }

      # HTTP-LEADING-EMPTY-LINE
      lead_in = "\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-LEADING-EMPTY-LINE"] = {
        pass: tx(lead_in, ok, [good]),
        fail: tx(lead_in, bad400)
      }

      # HTTP-LINE-TERMINATOR
      lf_in = "GET / HTTP/1.1\nHost: h\n\n"
      direct["HTTP-LINE-TERMINATOR"] = {
        pass: tx(lf_in, bad400),
        fail: tx(lf_in, ok_plain)
      }

      # HTTP-LINGERING-CLOSE
      linger_in = "POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello"
      direct["HTTP-LINGERING-CLOSE"] = {
        pass: tx(linger_in, bad400, [], closed: true, reset: false),
        fail: tx(linger_in, bad400, [], closed: true, reset: true)
      }

      # HTTP-LIST-EMPTY-ELEMENTS
      empty_list_in = "GET / HTTP/1.1\r\nHost: h\r\nConnection: , , close\r\n\r\n"
      empty_list_rec = rec(GOOD_ENV.merge("HTTP_CONNECTION" => ", , close"))
      direct["HTTP-LIST-EMPTY-ELEMENTS"] = {
        pass: tx(empty_list_in, dated(200, empty_list_rec, { "content-type" => "application/json", "connection" => "close" }), [empty_list_rec]),
        fail: tx(empty_list_in, bad400)
      }

      # HTTP-MALFORMED-CLOSE
      malf_in = "GET / HTTP/1.1\r\nBadField\r\n\r\n"
      direct["HTTP-MALFORMED-CLOSE"] = {
        pass: tx(malf_in, bad400),
        fail: tx(malf_in, err500)
      }

      # HTTP-METHOD-NOT-IMPLEMENTED
      unk_meth_in = "FOOBAR / HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-METHOD-NOT-IMPLEMENTED"] = {
        pass: tx(unk_meth_in, dated(501, "not implemented", { "content-type" => "text/plain" }, reason: "Not Implemented")),
        fail: tx(unk_meth_in, bad400)
      }

      # HTTP-MISDIRECTED-HTTPS
      https_in = "GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
      direct["HTTP-MISDIRECTED-HTTPS"] = {
        pass: tx(https_in, dated(421, "misdirected", { "content-type" => "text/plain" }, reason: "Misdirected Request")),
        fail: tx(https_in, err500)
      }

      # HTTP-NO-1XX-TO-1.0
      eh_resp = Response.new(status: 200, headers: [%w[content-type text/html]], body: "ok",
                             early_hints: [[["link", "</a.css>; rel=preload"]]])
      eh_103 = "HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n"
      eh_final = dated(200, "ok", { "content-type" => "text/html" })
      direct["HTTP-NO-1XX-TO-1.0"] = {
        pass: tx(get10_in, eh_final, [r10], respond: eh_resp),
        fail: tx(get10_in, eh_103 + eh_final, [r10], respond: eh_resp)
      }

      # HTTP-NO-CHUNKED-TO-1.0
      direct["HTTP-NO-CHUNKED-TO-1.0"] = {
        pass: tx(get10_in, dated(200, r10), [r10]),
        fail: tx(get10_in,
                 dated(200, "#{r10.bytesize.to_s(16)}\r\n#{r10}\r\n0\r\n\r\n",
                       { "content-type" => "application/json", "transfer-encoding" => "chunked" }, length: false),
                 [r10])
      }

      # HTTP-NO-CONTENT-STATUS
      nc_resp = Response.new(status: 204, headers: [], body: "")
      direct["HTTP-NO-CONTENT-STATUS"] = {
        pass: tx(get, dated(204, "", {}, reason: "No Content", length: false), [good], respond: nc_resp),
        fail: tx(get, dated(204, "", { "content-length" => "0" }, reason: "No Content"), [good], respond: nc_resp)
      }

      # HTTP-OBS-FOLD
      fold_in = "GET / HTTP/1.1\r\nHost: h\r\nX-A: one\r\n two\r\n\r\n"
      fold_bad_rec = rec(GOOD_ENV.merge("HTTP_X_A" => "onetwo"))
      direct["HTTP-OBS-FOLD"] = {
        pass: tx(fold_in, bad400),
        fail: tx(fold_in, dated(200, fold_bad_rec), [fold_bad_rec])
      }

      # HTTP-PERSISTENT-CONNECTIONS
      direct["HTTP-PERSISTENT-CONNECTIONS"] = {
        pass: tx(two_gets, dated(200, r1) + dated(200, r2), [r1, r2], closed: false),
        fail: tx(two_gets, r1_close, [r1], closed: true)
      }

      # HTTP-PIPELINE-ORDER
      direct["HTTP-PIPELINE-ORDER"] = {
        pass: tx(two_gets, dated(200, r1) + dated(200, r2), [r1, r2]),
        fail: tx(two_gets, dated(200, r2) + dated(200, r1), [r1, r2])
      }

      # HTTP-PRECONDITION-FIELDS-DELIVERED
      inm_in = "GET / HTTP/1.1\r\nHost: h\r\nIf-None-Match: \"v1\"\r\n\r\n"
      inm_rec = rec(GOOD_ENV.merge("HTTP_IF_NONE_MATCH" => "\"v1\""))
      direct["HTTP-PRECONDITION-FIELDS-DELIVERED"] = {
        pass: tx(inm_in, dated(200, inm_rec), [inm_rec]),
        fail: tx(inm_in, ok, [good])
      }

      # HTTP-READ-BODY-OR-CLOSE
      unread_in = "POST /1 HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhelloGET /2 HTTP/1.1\r\nHost: h\r\n\r\n"
      unread_r1 = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "PATH_INFO" => "/1", "CONTENT_LENGTH" => "5"))
      unread_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", reads_body: false)
      unread_r2_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "helloGET", "PATH_INFO" => "/2"))
      direct["HTTP-READ-BODY-OR-CLOSE"] = {
        pass: tx(unread_in, ok_plain + ok_plain, [unread_r1, r2], respond: [unread_resp, plain_resp]),
        fail: tx(unread_in, ok_plain + ok_plain, [unread_r1, unread_r2_bad], respond: [unread_resp, plain_resp])
      }

      # HTTP-REQUEST-LINE-8000
      long_path = "/#{"a" * 2000}"
      long_rl_in = "GET #{long_path} HTTP/1.1\r\nHost: h\r\n\r\n"
      long_rl_rec = rec(GOOD_ENV.merge("PATH_INFO" => long_path))
      direct["HTTP-REQUEST-LINE-8000"] = {
        pass: tx(long_rl_in, dated(200, long_rl_rec), [long_rl_rec]),
        fail: tx(long_rl_in, dated(414, "too long", { "content-type" => "text/plain" }, reason: "URI Too Long"))
      }

      # HTTP-REQUEST-TARGET-INVALID
      ctl_tgt_in = "GET /\x01 HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-REQUEST-TARGET-INVALID"] = {
        pass: tx(ctl_tgt_in, bad400),
        fail: tx(ctl_tgt_in, err500)
      }

      # HTTP-RESPONSE-205-NO-CONTENT
      r205 = Response.new(status: 205, headers: [], body: "")
      direct["HTTP-RESPONSE-205-NO-CONTENT"] = {
        pass: tx(get, dated(205, "", { "content-length" => "0" }, reason: "Reset Content"), [good], respond: r205),
        fail: tx(get, dated(205, "x", { "content-type" => "text/plain" }, reason: "Reset Content"), [good], respond: r205)
      }

      # HTTP-RESPONSE-206-CONTENT-RANGE
      r206_ok = Response.new(status: 206, headers: [%w[content-type text/plain], ["content-range", "bytes 0-1/5"]], body: "he")
      direct["HTTP-RESPONSE-206-CONTENT-RANGE"] = {
        pass: tx(get, dated(206, "he", { "content-type" => "text/plain", "content-range" => "bytes 0-1/5" }, reason: "Partial Content"),
                 [good], respond: r206_ok),
        fail: tx(get, dated(206, "he", { "content-type" => "text/plain" }, reason: "Partial Content"), [good], respond: r206_ok)
      }

      # HTTP-RESPONSE-206-FIELDS
      r206_etag = Response.new(status: 206, headers: [%w[content-type text/plain], ["content-range", "bytes 0-1/5"], ["etag", "\"v1\""]], body: "he")
      direct["HTTP-RESPONSE-206-FIELDS"] = {
        pass: tx(get, dated(206, "he", { "content-type" => "text/plain", "content-range" => "bytes 0-1/5", "etag" => "\"v1\"" }, reason: "Partial Content"),
                 [good], respond: r206_etag),
        fail: tx(get, dated(206, "he", { "content-type" => "text/plain", "content-range" => "bytes 0-1/5" }, reason: "Partial Content"),
                 [good], respond: r206_etag)
      }

      # HTTP-RESPONSE-206-MULTIPART
      r206_mp = Response.new(status: 206, headers: [["content-type", "multipart/byteranges; boundary=abc"]], body: "--abc--\r\n")
      direct["HTTP-RESPONSE-206-MULTIPART"] = {
        pass: tx(get, dated(206, "--abc--\r\n", { "content-type" => "multipart/byteranges; boundary=abc" }, reason: "Partial Content"),
                 [good], respond: r206_mp),
        fail: tx(get, dated(206, "--abc--\r\n", { "content-type" => "multipart/byteranges" }, reason: "Partial Content"),
                 [good], respond: r206_mp)
      }

      # HTTP-RESPONSE-301-LOCATION
      direct["HTTP-RESPONSE-301-LOCATION"] = {
        pass: tx(ctl_tgt_in, dated(301, "moved", { "content-type" => "text/plain", "location" => "/" }, reason: "Moved Permanently")),
        fail: tx(ctl_tgt_in, dated(301, "moved", { "content-type" => "text/plain" }, reason: "Moved Permanently"))
      }

      # HTTP-RESPONSE-304-FIELDS
      r304_etag = Response.new(status: 304, headers: [["etag", "\"v1\""]], body: "")
      direct["HTTP-RESPONSE-304-FIELDS"] = {
        pass: tx(get, dated(304, "", { "etag" => "\"v1\"" }, reason: "Not Modified", length: false), [good], respond: r304_etag),
        fail: tx(get, dated(304, "", {}, reason: "Not Modified", length: false), [good], respond: r304_etag)
      }

      # HTTP-RESPONSE-304-NO-ADDED-METADATA
      r304 = Response.new(status: 304, headers: [], body: "")
      direct["HTTP-RESPONSE-304-NO-ADDED-METADATA"] = {
        pass: tx(get, dated(304, "", {}, reason: "Not Modified", length: false), [good], respond: r304),
        fail: tx(get, dated(304, "", { "content-type" => "text/plain" }, reason: "Not Modified", length: false), [good], respond: r304)
      }

      # HTTP-RESPONSE-401-CHALLENGE
      direct["HTTP-RESPONSE-401-CHALLENGE"] = {
        pass: tx(https_in, dated(401, "auth", { "content-type" => "text/plain", "www-authenticate" => "Basic" }, reason: "Unauthorized")),
        fail: tx(https_in, dated(401, "auth", { "content-type" => "text/plain" }, reason: "Unauthorized"))
      }

      # HTTP-RESPONSE-405-ALLOW
      direct["HTTP-RESPONSE-405-ALLOW"] = {
        pass: tx(unk_meth_in, mna405),
        fail: tx(unk_meth_in, dated(405, "not allowed", { "content-type" => "text/plain" }, reason: "Method Not Allowed"))
      }

      # HTTP-RESPONSE-408-CLOSE
      direct["HTTP-RESPONSE-408-CLOSE"] = {
        pass: tx(https_in, dated(408, "timeout", { "content-type" => "text/plain", "connection" => "close" }, reason: "Request Timeout")),
        fail: tx(https_in, dated(408, "timeout", { "content-type" => "text/plain" }, reason: "Request Timeout"))
      }

      # HTTP-RESPONSE-416-CONTENT-RANGE
      range_in = "GET / HTTP/1.1\r\nHost: h\r\nRange: bytes=100-200\r\n\r\n"
      range_rec = rec(GOOD_ENV.merge("HTTP_RANGE" => "bytes=100-200"))
      r416 = Response.new(status: 416, headers: [%w[content-type text/plain], ["content-range", "bytes */5"]], body: "nope")
      direct["HTTP-RESPONSE-416-CONTENT-RANGE"] = {
        pass: tx(range_in, dated(416, "nope", { "content-type" => "text/plain", "content-range" => "bytes */5" }, reason: "Range Not Satisfiable"),
                 [range_rec], respond: r416),
        fail: tx(range_in, dated(416, "nope", { "content-type" => "text/plain" }, reason: "Range Not Satisfiable"),
                 [range_rec], respond: r416)
      }

      # HTTP-RESPONSE-431-FIELD-NAMED
      direct["HTTP-RESPONSE-431-FIELD-NAMED"] = {
        pass: tx(big_hdr_in, dated(431, "X-Big too large", { "content-type" => "text/plain" }, reason: "Request Header Fields Too Large")),
        fail: tx(big_hdr_in, dated(431, "header too large", { "content-type" => "text/plain" }, reason: "Request Header Fields Too Large"))
      }

      # HTTP-RESPONSE-511-NOT-GENERATED
      direct["HTTP-RESPONSE-511-NOT-GENERATED"] = {
        pass: tx(no_host_in, bad400),
        fail: tx(no_host_in, dated(511, "auth", { "content-type" => "text/plain" }, reason: "Network Authentication Required"))
      }

      # HTTP-RESPONSE-CHUNKED-ONCE
      chunked_ok = dated(200, "2\r\nok\r\n0\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked" }, length: false)
      chunked_twice = dated(200, "2\r\nok\r\n0\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked, chunked" }, length: false)
      stream_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", body_kind: "enumerable")
      enum_rec = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,close"))
      direct["HTTP-RESPONSE-CHUNKED-ONCE"] = {
        pass: tx(get, chunked_ok, [enum_rec], respond: stream_resp),
        fail: tx(get, chunked_twice, [enum_rec], respond: stream_resp)
      }

      # HTTP-RESPONSE-COMMON-FORM
      direct["HTTP-RESPONSE-COMMON-FORM"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, ok.sub("date: ", "date:"), [good])
      }

      # HTTP-RESPONSE-CONNECTION-OPTION-HOP-ONLY
      direct["HTTP-RESPONSE-CONNECTION-OPTION-HOP-ONLY"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, { "content-type" => "application/json", "connection" => "date" }), [good])
      }

      # HTTP-RESPONSE-CONTENT-LENGTH-304
      same_two_gets = "#{get}#{get}"
      hello_200 = dated(200, "hello", { "content-type" => "text/plain" })
      direct["HTTP-RESPONSE-CONTENT-LENGTH-304"] = {
        pass: tx(same_two_gets, hello_200 + dated(304, "", { "content-length" => "5" }, reason: "Not Modified"),
                 [good, good], respond: [hello_resp, r304]),
        fail: tx(same_two_gets, hello_200 + dated(304, "", { "content-length" => "99" }, reason: "Not Modified"),
                 [good, good], respond: [hello_resp, r304])
      }

      # HTTP-RESPONSE-CONTENT-LENGTH-KNOWN
      direct["HTTP-RESPONSE-CONTENT-LENGTH-KNOWN"] = {
        pass: tx(get, ok_plain, [good], respond: plain_resp),
        fail: tx(get, chunked_ok, [good], respond: plain_resp)
      }

      # HTTP-RESPONSE-CONTENT-TYPE
      direct["HTTP-RESPONSE-CONTENT-TYPE"] = {
        pass: tx(no_host_in, bad400),
        fail: tx(no_host_in, dated(400, "bad request", {}, reason: "Bad Request"))
      }

      # HTTP-RESPONSE-DATE-FORMAT
      direct["HTTP-RESPONSE-DATE-FORMAT"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, date: Time.at(NOW).utc.asctime), [good])
      }

      # HTTP-RESPONSE-FIELD-NOT-REPEATED
      direct["HTTP-RESPONSE-FIELD-NOT-REPEATED"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, { "content-type" => ["application/json", "application/json"] }), [good])
      }

      # HTTP-RESPONSE-HOP-FIELD-LISTED
      direct["HTTP-RESPONSE-HOP-FIELD-LISTED"] = {
        pass: tx(get, dated(200, good, { "content-type" => "application/json", "connection" => "keep-alive", "keep-alive" => "timeout=5" }), [good]),
        fail: tx(get, dated(200, good, { "content-type" => "application/json", "keep-alive" => "timeout=5" }), [good])
      }

      # HTTP-RESPONSE-LENGTH-DELIMITED
      direct["HTTP-RESPONSE-LENGTH-DELIMITED"] = {
        pass: tx(get, ok_plain, [good], respond: plain_resp),
        fail: tx(get, dated(200, "ok", { "content-type" => "text/plain" }, length: false), [good], respond: plain_resp)
      }

      # HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT
      direct["HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT"] = {
        pass: tx(get, dated(200, good, { "content-type" => "application/json", "connection" => "close" }), [good]),
        fail: tx(get, dated(200, good, { "content-type" => "application/json", "connection" => ", close" }), [good])
      }

      # HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE
      direct["HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE"] = {
        pass: tx(get, chunked_ok, [enum_rec], respond: stream_resp),
        fail: tx(get, dated(200, "2\r\nok\r\n0\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked", "content-length" => "2" }), [enum_rec], respond: stream_resp)
      }

      # HTTP-RESPONSE-OPTIONS-ALLOW
      opt_star_in = "OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-RESPONSE-OPTIONS-ALLOW"] = {
        pass: tx(opt_star_in, dated(200, "", { "allow" => "GET, OPTIONS" })),
        fail: tx(opt_star_in, dated(200, "", {}))
      }

      # HTTP-RESPONSE-ROLE-ELEMENTS
      direct["HTTP-RESPONSE-ROLE-ELEMENTS"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, { "content-type" => "application/json", "via" => "1.1 proxy" }), [good])
      }

      # HTTP-RESPONSE-SYNTAX
      direct["HTTP-RESPONSE-SYNTAX"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, ok.sub("HTTP/1.1 200 OK", "HTTP/1.1 200"), [good])
      }

      # HTTP-RESPONSE-TE-NEGOTIATED
      direct["HTTP-RESPONSE-TE-NEGOTIATED"] = {
        pass: tx(get, chunked_ok, [enum_rec], respond: stream_resp),
        fail: tx(get, dated(200, "2\r\nok\r\n0\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "gzip, chunked" }, length: false), [enum_rec], respond: stream_resp)
      }

      # HTTP-RESPONSE-TRAILER-DECLARED
      direct["HTTP-RESPONSE-TRAILER-DECLARED"] = {
        pass: tx(get, dated(200, "2\r\nok\r\n0\r\nx-sum: 1\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked", "trailer" => "x-sum" }, length: false), [enum_rec], respond: stream_resp),
        fail: tx(get, dated(200, "2\r\nok\r\n0\r\nx-sum: 1\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked" }, length: false), [enum_rec], respond: stream_resp)
      }

      # HTTP-RESPONSE-TRAILER-FIELDS
      direct["HTTP-RESPONSE-TRAILER-FIELDS"] = {
        pass: tx(get, dated(200, "2\r\nok\r\n0\r\nx-sum: 1\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked", "trailer" => "x-sum" }, length: false), [enum_rec], respond: stream_resp),
        fail: tx(get, dated(200, "2\r\nok\r\n0\r\ncontent-type: text/html\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked", "trailer" => "content-type" }, length: false), [enum_rec], respond: stream_resp)
      }

      # HTTP-RESPONSE-TRANSFER-CODING-FINAL
      direct["HTTP-RESPONSE-TRANSFER-CODING-FINAL"] = {
        pass: tx(te_gzip_in, dated(200, te_gzip_rec), [te_gzip_rec]),
        fail: tx(te_gzip_in, dated(200, te_gzip_rec, { "content-type" => "application/json", "transfer-encoding" => "gzip" }, length: false), [te_gzip_rec], closed: false)
      }

      # HTTP-RESPONSE-VERSION
      direct["HTTP-RESPONSE-VERSION"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, version: "HTTP/1.0"), [good])
      }

      # HTTP-RESPONSE-VERSION-CONFORMANT
      get19_in = "GET / HTTP/1.9\r\nHost: h\r\n\r\n"
      r19 = rec(GOOD_ENV.merge("SERVER_PROTOCOL" => "HTTP/1.9"))
      direct["HTTP-RESPONSE-VERSION-CONFORMANT"] = {
        pass: tx(get19_in, dated(200, r19), [r19]),
        fail: tx(get19_in, dated(200, r19, version: "HTTP/1.9"), [r19])
      }

      # HTTP-SET-COOKIE-NOT-FOLDED
      sc_resp = Response.new(status: 200, headers: [%w[content-type text/plain], %w[set-cookie a=1], %w[set-cookie b=2]], body: "ok")
      direct["HTTP-SET-COOKIE-NOT-FOLDED"] = {
        pass: tx(get, dated(200, "ok", { "content-type" => "text/plain", "set-cookie" => ["a=1", "b=2"] }), [good], respond: sc_resp),
        fail: tx(get, dated(200, "ok", { "content-type" => "text/plain", "set-cookie" => "a=1, b=2" }), [good], respond: sc_resp)
      }

      # HTTP-TARGET-ABSOLUTE-FORM
      abs_in = "GET http://example.com/p HTTP/1.1\r\nHost: other\r\n\r\n"
      abs_rec = rec(GOOD_ENV.merge("PATH_INFO" => "/p", "SERVER_NAME" => "example.com", "HTTP_HOST" => "example.com"))
      direct["HTTP-TARGET-ABSOLUTE-FORM"] = {
        pass: tx(abs_in, dated(200, abs_rec), [abs_rec]),
        fail: tx(abs_in, bad400)
      }

      # HTTP-TARGET-TOO-LONG
      too_long_in = "GET /#{"a" * 8000} HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-TARGET-TOO-LONG"] = {
        pass: tx(too_long_in, dated(414, "too long", { "content-type" => "text/plain" }, reason: "URI Too Long")),
        fail: tx(too_long_in, bad400)
      }

      # HTTP-TARGET-USERINFO
      ui_in = "GET http://u:p@example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
      ui_rec = rec(GOOD_ENV.merge("SERVER_NAME" => "example.com", "HTTP_HOST" => "example.com"))
      direct["HTTP-TARGET-USERINFO"] = {
        pass: tx(ui_in, bad400),
        fail: tx(ui_in, dated(200, ui_rec), [ui_rec])
      }

      # HTTP-TRACE-LOOPBACK
      trace_in = "TRACE / HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-TRACE-LOOPBACK"] = {
        pass: tx(trace_in, dated(200, trace_in, { "content-type" => "message/http" })),
        fail: tx(trace_in, dated(200, trace_in, { "content-type" => "text/plain" }))
      }

      # HTTP-TRAILER-NOT-MERGED
      trl_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trl: 1\r\n\r\n"
      trl_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked"), "hello")
      trl_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked", "HTTP_X_TRL" => "1"), "hello")
      direct["HTTP-TRAILER-NOT-MERGED"] = {
        pass: tx(trl_in, dated(200, trl_ok), [trl_ok]),
        fail: tx(trl_in, dated(200, trl_bad), [trl_bad])
      }

      # HTTP-TRANSFER-CODING-UNKNOWN
      unk_te_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: bogus, chunked\r\n\r\n0\r\n\r\n"
      direct["HTTP-TRANSFER-CODING-UNKNOWN"] = {
        pass: tx(unk_te_in, dated(501, "not implemented", { "content-type" => "text/plain" }, reason: "Not Implemented")),
        fail: tx(unk_te_in, bad400)
      }

      # HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH
      tecl_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      tecl_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked", "CONTENT_LENGTH" => "5"), "5\r\nhe")
      direct["HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH"] = {
        pass: tx(tecl_in, bad400),
        fail: tx(tecl_in, dated(200, tecl_bad), [tecl_bad])
      }

      # HTTP-TRANSFER-ENCODING-CLOSE
      tecl_two = "#{tecl_in}#{get}"
      direct["HTTP-TRANSFER-ENCODING-CLOSE"] = {
        pass: tx(tecl_two, bad400, [], closed: true),
        fail: tx(tecl_two, bad400 + ok, [good], closed: false)
      }

      # HTTP-TRANSFER-ENCODING-IN-1.0
      te10_in = "POST / HTTP/1.0\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      direct["HTTP-TRANSFER-ENCODING-IN-1.0"] = {
        pass: tx(te10_in, bad400),
        fail: tx(te10_in, ok_plain)
      }

      # HTTP-TRANSFER-ENCODING-NOT-CHUNKED
      not_chunked_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\n\r\nhello"
      direct["HTTP-TRANSFER-ENCODING-NOT-CHUNKED"] = {
        pass: tx(not_chunked_in, bad400),
        fail: tx(not_chunked_in, ok, [good])
      }

      # HTTP-UPGRADE-101-HEADER
      upg_in = "GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: chat\r\n\r\n"
      upg_rec = rec(GOOD_ENV.merge("HTTP_CONNECTION" => "Upgrade", "HTTP_UPGRADE" => "chat"), "",
                    facts: GOOD_FACTS.merge("rack.protocol" => "chat", "protocol" => "offered"))
      upg_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "", protocol: "chat")
      direct["HTTP-UPGRADE-101-HEADER"] = {
        pass: tx(upg_in, dated(101, "", { "connection" => "upgrade", "upgrade" => "chat" }, reason: "Switching Protocols", length: false),
                 [upg_rec], respond: upg_resp),
        fail: tx(upg_in, dated(101, "", { "connection" => "upgrade" }, reason: "Switching Protocols", length: false),
                 [upg_rec], respond: upg_resp)
      }

      # HTTP-UPGRADE-426
      direct["HTTP-UPGRADE-426"] = {
        pass: tx(https_in, dated(426, "upgrade", { "content-type" => "text/plain", "connection" => "upgrade", "upgrade" => "HTTP/1.1" }, reason: "Upgrade Required")),
        fail: tx(https_in, dated(426, "upgrade", { "content-type" => "text/plain" }, reason: "Upgrade Required"))
      }

      # HTTP-UPGRADE-EXPECT-CONTINUE
      upg_exp_in = "POST / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: chat\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello"
      upg_exp_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5", "HTTP_CONNECTION" => "Upgrade", "HTTP_UPGRADE" => "chat", "HTTP_EXPECT" => "100-continue"),
                        "hello", facts: GOOD_FACTS.merge("rack.protocol" => "chat", "protocol" => "offered"))
      upg_101 = dated(101, "", { "connection" => "upgrade", "upgrade" => "chat" }, reason: "Switching Protocols", length: false)
      direct["HTTP-UPGRADE-EXPECT-CONTINUE"] = {
        pass: tx(upg_exp_in, cont100 + upg_101, [upg_exp_rec], waits: [[upg_exp_in.bytesize - 5, cont100]], respond: upg_resp),
        fail: tx(upg_exp_in, upg_101, [upg_exp_rec], waits: [[upg_exp_in.bytesize - 5, upg_101]], respond: upg_resp)
      }

      # HTTP-UPGRADE-IGNORED-IN-1.0
      upg10_in = "GET / HTTP/1.0\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: chat\r\n\r\n"
      upg10_ok = rec(GOOD_ENV.merge("SERVER_PROTOCOL" => "HTTP/1.0", "HTTP_CONNECTION" => "Upgrade", "HTTP_UPGRADE" => "chat"))
      upg10_bad = rec(GOOD_ENV.merge("SERVER_PROTOCOL" => "HTTP/1.0", "HTTP_CONNECTION" => "Upgrade", "HTTP_UPGRADE" => "chat"), "",
                      facts: GOOD_FACTS.merge("rack.protocol" => "chat"))
      direct["HTTP-UPGRADE-IGNORED-IN-1.0"] = {
        pass: tx(upg10_in, dated(200, upg10_ok), [upg10_ok]),
        fail: tx(upg10_in, dated(200, upg10_bad), [upg10_bad])
      }

      # HTTP-UPGRADE-ONLY-OFFERED
      direct["HTTP-UPGRADE-ONLY-OFFERED"] = {
        pass: tx(upg_in, upg_101, [upg_rec], respond: upg_resp),
        fail: tx(upg_in, dated(101, "", { "connection" => "upgrade", "upgrade" => "h2c" }, reason: "Switching Protocols", length: false),
                 [upg_rec], respond: upg_resp)
      }

      # HTTP-URI-EMPTY-HOST
      ehost_in = "GET http:///x HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-URI-EMPTY-HOST"] = {
        pass: tx(ehost_in, bad400),
        fail: tx(ehost_in, ok, [good])
      }

      # HTTP-VERSION-MAJOR
      v2_in = "GET / HTTP/2.0\r\nHost: h\r\n\r\n"
      direct["HTTP-VERSION-MAJOR"] = {
        pass: tx(v2_in, dated(505, "not supported", { "content-type" => "text/plain" }, reason: "HTTP Version Not Supported")),
        fail: tx(v2_in, bad400)
      }

      # HTTP-VERSION-MINOR
      direct["HTTP-VERSION-MINOR"] = {
        pass: tx(get19_in, dated(200, r19), [r19]),
        fail: tx(get19_in, dated(505, "not supported", { "content-type" => "text/plain" }, reason: "HTTP Version Not Supported"))
      }

      # HTTP-VERSION-SYNTAX
      bad_ver_in = "GET / HTTP/1.10\r\nHost: h\r\n\r\n"
      direct["HTTP-VERSION-SYNTAX"] = {
        pass: tx(bad_ver_in, bad400),
        fail: tx(bad_ver_in, ok, [good])
      }

      # HTTP-WEBSOCKET-EXTENSIONS-REQUESTED
      ws_in = "GET / HTTP/1.1\r\nHost: h\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
      ws_rec = rec(GOOD_ENV.merge("HTTP_CONNECTION" => "Upgrade", "HTTP_UPGRADE" => "websocket",
                                  "HTTP_SEC_WEBSOCKET_KEY" => "dGhlIHNhbXBsZSBub25jZQ==", "HTTP_SEC_WEBSOCKET_VERSION" => "13"),
                   "", facts: GOOD_FACTS.merge("rack.protocol" => "websocket", "protocol" => "offered"))
      ws_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "", protocol: "websocket")
      ws_101 = dated(101, "", { "connection" => "upgrade", "upgrade" => "websocket", "sec-websocket-accept" => "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" }, reason: "Switching Protocols", length: false)
      ws_101_ext = dated(101, "", { "connection" => "upgrade", "upgrade" => "websocket", "sec-websocket-accept" => "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "sec-websocket-extensions" => "permessage-deflate" }, reason: "Switching Protocols", length: false)
      direct["HTTP-WEBSOCKET-EXTENSIONS-REQUESTED"] = {
        pass: tx(ws_in, ws_101, [ws_rec], respond: ws_resp),
        fail: tx(ws_in, ws_101_ext, [ws_rec], respond: ws_resp)
      }

      # HTTP-WEBSOCKET-SUBPROTOCOL-NOT-ADDED
      ws_101_sub = dated(101, "", { "connection" => "upgrade", "upgrade" => "websocket", "sec-websocket-accept" => "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "sec-websocket-protocol" => "chat" }, reason: "Switching Protocols", length: false)
      direct["HTTP-WEBSOCKET-SUBPROTOCOL-NOT-ADDED"] = {
        pass: tx(ws_in, ws_101, [ws_rec], respond: ws_resp),
        fail: tx(ws_in, ws_101_sub, [ws_rec], respond: ws_resp)
      }

      # HTTP-WHITESPACE-BEFORE-FIELDS
      ws_before_in = "GET / HTTP/1.1\r\n \r\nHost: h\r\n\r\n"
      direct["HTTP-WHITESPACE-BEFORE-FIELDS"] = {
        pass: tx(ws_before_in, bad400),
        fail: tx(ws_before_in, ok_plain)
      }

      # -----------------------------------------------------------------------
      # RACK requirements
      # -----------------------------------------------------------------------

      # RACK-APP-INVOKED-ONCE
      direct["RACK-APP-INVOKED-ONCE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, err500, [])
      }

      # RACK-BODY-CLOSED
      direct["RACK-BODY-CLOSED"] = {
        pass: tx(get, ok_plain, [enum_rec], respond: stream_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each"))], respond: stream_resp)
      }

      # RACK-BODY-EACH-ONCE
      direct["RACK-BODY-EACH-ONCE"] = {
        pass: tx(get, ok_plain, [enum_rec], respond: stream_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,each,close"))], respond: stream_resp)
      }

      # RACK-BODY-EACH-PREFERRED
      both_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", body_kind: "each_and_call")
      direct["RACK-BODY-EACH-PREFERRED"] = {
        pass: tx(get, ok_plain, [enum_rec], respond: both_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "call,close"))], respond: both_resp)
      }

      # RACK-BODY-NOT-CONSUMED-AFTER-CLOSE
      direct["RACK-BODY-NOT-CONSUMED-AFTER-CLOSE"] = {
        pass: tx(get, ok_plain, [enum_rec], respond: stream_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "close,each"))], respond: stream_resp)
      }

      # RACK-BODY-TO-PATH
      tp_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", body_kind: "to_path")
      direct["RACK-BODY-TO-PATH"] = {
        pass: tx(get, ok_plain, [enum_rec], respond: tp_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each"))], respond: tp_resp)
      }

      # RACK-CALLABLES
      direct["RACK-CALLABLES"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.hijack.callable" => "false"))),
                 [rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.hijack.callable" => "false"))])
      }

      # RACK-CGI-BINARY
      bad_bin = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("cgi.binary" => "false"))
      direct["RACK-CGI-BINARY"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_bin), [bad_bin])
      }

      # RACK-EARLY-HINTS-PAYLOAD
      direct["RACK-EARLY-HINTS-PAYLOAD"] = {
        pass: tx(get, eh_103 + eh_final, [good], respond: eh_resp),
        fail: tx(get, "HTTP/1.1 103 Early Hints\r\n\r\n" + eh_final, [good], respond: eh_resp)
      }

      # RACK-ENV-CGI-STRING-VALUES
      bad_cgi_str = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("cgi.strings" => "false"))
      direct["RACK-ENV-CGI-STRING-VALUES"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_cgi_str), [bad_cgi_str])
      }

      # RACK-ENV-CONTENT-FIELDS
      ct_in = "GET / HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\n\r\n"
      ct_ok = rec(GOOD_ENV.merge("CONTENT_TYPE" => "text/plain"))
      ct_bad = rec(GOOD_ENV.merge("CONTENT_TYPE" => "text/html"))
      direct["RACK-ENV-CONTENT-FIELDS"] = {
        pass: tx(ct_in, dated(200, ct_ok), [ct_ok]),
        fail: tx(ct_in, dated(200, ct_bad), [ct_bad])
      }

      # RACK-ENV-CONTENT-LENGTH-PRESENCE
      cl_zero_bad = rec(GOOD_ENV.merge("CONTENT_LENGTH" => "0"))
      direct["RACK-ENV-CONTENT-LENGTH-PRESENCE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, cl_zero_bad), [cl_zero_bad])
      }

      # RACK-ENV-HASH
      frozen_rec = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("env.frozen" => "true"))
      direct["RACK-ENV-HASH"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, frozen_rec), [frozen_rec])
      }

      # RACK-ENV-HTTP-CORRESPONDENCE
      no_http_host = rec(GOOD_ENV.except("HTTP_HOST"))
      direct["RACK-ENV-HTTP-CORRESPONDENCE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, no_http_host), [no_http_host])
      }

      # RACK-ENV-HTTP-FIELDS
      hdr_in = "GET / HTTP/1.1\r\nHost: h\r\nX-Foo: a\r\nX-Foo: b\r\n\r\n"
      hdr_ok = rec(GOOD_ENV.merge("HTTP_X_FOO" => "a, b"))
      hdr_bad = rec(GOOD_ENV.merge("HTTP_X_FOO" => "b"))
      direct["RACK-ENV-HTTP-FIELDS"] = {
        pass: tx(hdr_in, dated(200, hdr_ok), [hdr_ok]),
        fail: tx(hdr_in, dated(200, hdr_bad), [hdr_bad])
      }

      # RACK-ENV-LOGGER
      bad_log = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.logger.responds" => "info"))
      direct["RACK-ENV-LOGGER"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_log), [bad_log])
      }

      # RACK-ENV-MULTIPART-BUFFER-SIZE
      bad_mpb = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.multipart.buffer_size.valid" => "false"))
      direct["RACK-ENV-MULTIPART-BUFFER-SIZE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_mpb), [bad_mpb])
      }

      # RACK-ENV-MULTIPART-TEMPFILE-FACTORY
      bad_mpt = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.multipart.tempfile_factory.callable" => "false"))
      direct["RACK-ENV-MULTIPART-TEMPFILE-FACTORY"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_mpt), [bad_mpt])
      }

      # RACK-ENV-NO-HTTP-CONTENT
      http_ct_bad = rec(GOOD_ENV.merge("CONTENT_TYPE" => "text/plain", "HTTP_CONTENT_TYPE" => "text/plain"))
      direct["RACK-ENV-NO-HTTP-CONTENT"] = {
        pass: tx(ct_in, dated(200, ct_ok), [ct_ok]),
        fail: tx(ct_in, dated(200, http_ct_bad), [http_ct_bad])
      }

      # RACK-ENV-PATH-INFO
      bad_pi = rec(GOOD_ENV.merge("PATH_INFO" => "/wrong"))
      direct["RACK-ENV-PATH-INFO"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_pi), [bad_pi])
      }

      # RACK-ENV-QUERY-STRING
      qs_in = "GET /?a=1 HTTP/1.1\r\nHost: h\r\n\r\n"
      qs_ok = rec(GOOD_ENV.merge("QUERY_STRING" => "a=1"))
      direct["RACK-ENV-QUERY-STRING"] = {
        pass: tx(qs_in, dated(200, qs_ok), [qs_ok]),
        fail: tx(qs_in, ok, [good])
      }

      # RACK-ENV-RACK-PREFIX-RESERVED
      bad_rack_key = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.keys" => "rack.errors,rack.input,rack.unknown,rack.url_scheme"))
      direct["RACK-ENV-RACK-PREFIX-RESERVED"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_rack_key), [bad_rack_key])
      }

      # RACK-ENV-REQUEST-METHOD
      bad_meth = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST"))
      direct["RACK-ENV-REQUEST-METHOD"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_meth), [bad_meth])
      }

      # RACK-ENV-SCRIPT-NAME
      bad_sn = rec(GOOD_ENV.merge("SCRIPT_NAME" => "/app"))
      direct["RACK-ENV-SCRIPT-NAME"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_sn), [bad_sn])
      }

      # RACK-ENV-SERVER-PROTOCOL
      bad_sp = rec(GOOD_ENV.merge("SERVER_PROTOCOL" => "HTTP/1.0"))
      direct["RACK-ENV-SERVER-PROTOCOL"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_sp), [bad_sp])
      }

      # RACK-ENV-SESSION
      bad_sess = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.session.valid" => "false"))
      direct["RACK-ENV-SESSION"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_sess), [bad_sess])
      }

      # RACK-ERRORS-INTERFACE
      bad_err_if = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.errors.responds" => "write"))
      direct["RACK-ERRORS-INTERFACE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_err_if), [bad_err_if])
      }

      # RACK-ERRORS-WRITABLE
      we_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", write_errors: true)
      we_ok = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.errors.write" => "ok"))
      we_bad = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.errors.write" => "error"))
      direct["RACK-ERRORS-WRITABLE"] = {
        pass: tx(get, ok_plain, [we_ok], respond: we_resp),
        fail: tx(get, ok_plain, [we_bad], respond: we_resp)
      }

      # RACK-FULL-HIJACK
      fh_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "HIJACKED", body_kind: "hijack_full")
      fh_ok = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("hijack" => "full", "hijack.io" => "true"))
      fh_bad = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("hijack" => "full", "hijack.io" => "false"))
      fh_wire = "HTTP/1.1 200 Hijacked\r\ncontent-type: text/plain\r\ncontent-length: 8\r\nconnection: close\r\n\r\nHIJACKED"
      direct["RACK-FULL-HIJACK"] = {
        pass: tx(get, fh_wire, [fh_ok], respond: fh_resp),
        fail: tx(get, fh_wire, [fh_bad], respond: fh_resp)
      }

      # RACK-FULL-HIJACK-READ
      up_in = "GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\nUpgrade: custom\r\n\r\n"
      up_env = GOOD_ENV.merge("HTTP_CONNECTION" => "upgrade", "HTTP_UPGRADE" => "custom")
      up_headers = [%w[connection upgrade], %w[upgrade custom]]
      fhr_resp = Response.new(status: 200, headers: up_headers, body: "ping", body_kind: "hijack_full_echo")
      fhr_facts = GOOD_FACTS.merge("hijack" => "full", "hijack.io" => "true")
      fhr_wire = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: custom\r\n\r\n"
      direct["RACK-FULL-HIJACK-READ"] = {
        pass: tx(up_in, "#{fhr_wire}ping", [rec(up_env, "", facts: fhr_facts.merge("hijack.echo" => "ok"))], respond: fhr_resp),
        fail: tx(up_in, fhr_wire, [rec(up_env, "", facts: fhr_facts.merge("hijack.echo" => "got:\"\""))], respond: fhr_resp)
      }

      # RACK-PARTIAL-HIJACK-BIDIRECTIONAL: the callable reads, and the client
      # receives what it writes back.
      phb_resp = fhr_resp.with(body_kind: "hijack_partial_echo")
      phb_ok = rec(up_env, "", facts: GOOD_FACTS.merge("hijack" => "partial", "hijack.stream.responds" => STREAM_METHODS,
                                                       "hijack.echo" => "ok"))
      direct["RACK-PARTIAL-HIJACK-BIDIRECTIONAL"] = {
        pass: tx(up_in, "#{fhr_wire}ping", [phb_ok], respond: phb_resp),
        fail: tx(up_in, "#{fhr_wire}pong", [phb_ok], respond: phb_resp)
      }

      # RACK-INPUT-BODY
      post_in = "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"
      post_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello")
      post_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hell")
      direct["RACK-INPUT-BODY"] = {
        pass: tx(post_in, dated(200, post_ok), [post_ok]),
        fail: tx(post_in, dated(200, post_bad), [post_bad])
      }

      # RACK-INPUT-CLOSE
      ic_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", input_mode: "close", reads_body: false)
      ic_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "", facts: GOOD_FACTS.merge("rack.input.close" => "ok"))
      ic_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "", facts: GOOD_FACTS.merge("rack.input.close" => "error"))
      direct["RACK-INPUT-CLOSE"] = {
        pass: tx(post_in, ok_plain, [ic_ok], respond: ic_resp),
        fail: tx(post_in, ok_plain, [ic_bad], respond: ic_resp)
      }

      # RACK-INPUT-EACH
      ie_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", input_mode: "each")
      ie_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello", facts: GOOD_FACTS.merge("rack.input.each" => "ok"))
      ie_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello", facts: GOOD_FACTS.merge("rack.input.each" => "error"))
      direct["RACK-INPUT-EACH"] = {
        pass: tx(post_in, ok_plain, [ie_ok], respond: ie_resp),
        fail: tx(post_in, ok_plain, [ie_bad], respond: ie_resp)
      }

      # RACK-INPUT-EOF
      bad_eof = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.input.gets_at_eof" => "\"\""))
      direct["RACK-INPUT-EOF"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_eof), [bad_eof])
      }

      # RACK-INPUT-GETS
      ig_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", input_mode: "gets")
      ig_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello", facts: GOOD_FACTS.merge("rack.input.gets" => "ok:1"))
      ig_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello", facts: GOOD_FACTS.merge("rack.input.gets" => "ok:2"))
      direct["RACK-INPUT-GETS"] = {
        pass: tx(post_in, ok_plain, [ig_ok], respond: ig_resp),
        fail: tx(post_in, ok_plain, [ig_bad], respond: ig_resp)
      }

      # RACK-INPUT-INTERFACE
      bad_inp_if = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("rack.input.encoding" => "UTF-8"))
      direct["RACK-INPUT-INTERFACE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_inp_if), [bad_inp_if])
      }

      # RACK-INPUT-READ
      ir_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", input_mode: "read_length")
      ir_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello",
                  facts: GOOD_FACTS.merge("rack.input.read_length" => "ok", "rack.input.read_buffer" => "ok"))
      ir_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello",
                   facts: GOOD_FACTS.merge("rack.input.read_length" => "bad", "rack.input.read_buffer" => "ok"))
      direct["RACK-INPUT-READ"] = {
        pass: tx(post_in, ok_plain, [ir_ok], respond: ir_resp),
        fail: tx(post_in, ok_plain, [ir_bad], respond: ir_resp)
      }

      # RACK-METHOD-FAITHFUL
      lc_meth_in = "foo / HTTP/1.1\r\nHost: h\r\n\r\n"
      lc_meth_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "foo"))
      lc_meth_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "FOO"))
      direct["RACK-METHOD-FAITHFUL"] = {
        pass: tx(lc_meth_in, dated(200, lc_meth_ok), [lc_meth_ok]),
        fail: tx(lc_meth_in, dated(200, lc_meth_bad), [lc_meth_bad])
      }

      # RACK-OPTIONS-ASTERISK
      opt_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "OPTIONS", "PATH_INFO" => "*"))
      direct["RACK-OPTIONS-ASTERISK"] = {
        pass: tx(opt_star_in, dated(200, opt_rec), [opt_rec]),
        fail: tx(opt_star_in, "", [], closed: true)
      }

      # RACK-PARTIAL-HIJACK
      ph_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "HIJACKED", body_kind: "hijack_partial")
      ph_ok = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("hijack" => "partial", "hijack.stream.responds" => STREAM_METHODS))
      ph_bad = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("hijack" => "partial", "hijack.stream.responds" => "write"))
      direct["RACK-PARTIAL-HIJACK"] = {
        pass: tx(get, dated(200, "HIJACKED", { "content-type" => "text/plain" }), [ph_ok], respond: ph_resp),
        fail: tx(get, dated(200, "HIJACKED", { "content-type" => "text/plain" }), [ph_bad], respond: ph_resp)
      }

      # RACK-PATH-INFO-FORM
      bad_ui_in = "GET http://a@b@example.com/ HTTP/1.1\r\nHost: h\r\n\r\n"
      bad_ui_rec = rec(GOOD_ENV.merge("PATH_INFO" => "/"))
      direct["RACK-PATH-INFO-FORM"] = {
        pass: tx(bad_ui_in, bad400),
        fail: tx(bad_ui_in, dated(200, bad_ui_rec), [bad_ui_rec])
      }

      # RACK-RESPONSE-STATUS-INTEGER
      low_st_resp = Response.new(status: 99, headers: [%w[content-type text/plain]], body: "ok")
      direct["RACK-RESPONSE-STATUS-INTEGER"] = {
        pass: tx(get, err500, [good], respond: low_st_resp),
        fail: tx(get, dated(99, "ok", { "content-type" => "text/plain" }), [good], respond: low_st_resp)
      }

      # RACK-RFC3875-META-VAR-CASE
      uc_ok = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("cgi.unique_case" => "true"))
      uc_bad = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("cgi.unique_case" => "false"))
      direct["RACK-RFC3875-META-VAR-CASE"] = {
        pass: tx(get, dated(200, uc_ok), [uc_ok]),
        fail: tx(get, dated(200, uc_bad), [uc_bad])
      }

      # HTTP-ORIGIN-FORM-SYNTAX
      bad_of_in = "GET /bad%ZZ HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["HTTP-ORIGIN-FORM-SYNTAX"] = {
        pass: tx(bad_of_in, bad400),
        fail: tx(bad_of_in, err500)
      }

      # HTTP-AUTHORITY-FORM-SYNTAX
      bad_conn_in = "CONNECT /path HTTP/1.1\r\nHost: h\r\n\r\n"
      bad_conn_rec = rec(GOOD_ENV.merge("REQUEST_METHOD" => "CONNECT", "PATH_INFO" => "/path"))
      direct["HTTP-AUTHORITY-FORM-SYNTAX"] = {
        pass: tx(bad_conn_in, bad400),
        fail: tx(bad_conn_in, dated(200, bad_conn_rec), [bad_conn_rec])
      }

      # HTTP-FIELD-COMMENTS-SYNTAX
      direct["HTTP-FIELD-COMMENTS-SYNTAX"] = {
        pass: tx(get, dated(200, good, { "content-type" => "application/json", "server" => "rack-proof/1.0 (ok)" }), [good]),
        fail: tx(get, dated(200, good, { "content-type" => "application/json", "server" => "rack-proof/1.0 (unclosed" }), [good])
      }

      # HTTP-METHOD-SPECIFIC-TARGET-FORMS
      get_auth_in = "GET example.com:80 HTTP/1.1\r\nHost: h\r\n\r\n"
      get_auth_rec = rec(GOOD_ENV.merge("PATH_INFO" => "example.com:80"))
      direct["HTTP-METHOD-SPECIFIC-TARGET-FORMS"] = {
        pass: tx(get_auth_in, bad400),
        fail: tx(get_auth_in, dated(200, get_auth_rec), [get_auth_rec])
      }

      # HTTP-GET-CONTENT-FRAMING
      get_body_in = "GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"
      get_body_ok = rec(GOOD_ENV.merge("CONTENT_LENGTH" => "5"), "hello")
      get_body_bad = rec(GOOD_ENV.merge("CONTENT_LENGTH" => "5"), "")
      direct["HTTP-GET-CONTENT-FRAMING"] = {
        pass: tx(get_body_in, dated(200, get_body_ok), [get_body_ok]),
        fail: tx(get_body_in, dated(200, get_body_bad), [get_body_bad])
      }

      # HTTP-RESPONSE-STATUS-RANGE
      direct["HTTP-RESPONSE-STATUS-RANGE"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(600, good, reason: "Invalid"), [good])
      }

      # HTTP-RESPONSE-500-FALLBACK
      raise_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", raise_error: true)
      direct["HTTP-RESPONSE-500-FALLBACK"] = {
        pass: tx(get, err500, [good], respond: raise_resp),
        fail: tx(get, ok_plain, [good], respond: raise_resp)
      }

      # HTTP-1.0-FULL-MESSAGE-FORMAT
      direct["HTTP-1.0-FULL-MESSAGE-FORMAT"] = {
        pass: tx(get10_in, dated(200, r10), [r10], closed: true),
        fail: tx(get10_in, "HTTP/1.0 200 OK\r\ncontent-type: application/json\r\n", [r10], closed: true)
      }

      # HTTP-1.0-REQUEST-URI-ORIGIN
      bad_uri10_in = "GET foo HTTP/1.0\r\n\r\n"
      bad_uri10_rec = rec(GOOD_ENV.merge("PATH_INFO" => "foo", "SERVER_PROTOCOL" => "HTTP/1.0"))
      direct["HTTP-1.0-REQUEST-URI-ORIGIN"] = {
        pass: tx(bad_uri10_in, bad400),
        fail: tx(bad_uri10_in, dated(200, bad_uri10_rec), [bad_uri10_rec])
      }

      # HTTP-1.0-STATUS-LINE-FORMAT
      direct["HTTP-1.0-STATUS-LINE-FORMAT"] = {
        pass: tx(get10_in, dated(200, r10), [r10], closed: true),
        fail: tx(get10_in, "HTTP/1.0 200\r\ndate: #{HTTP_DATE}\r\ncontent-type: application/json\r\ncontent-length: #{r10.bytesize}\r\n\r\n#{r10}", [r10], closed: true)
      }

      # HTTP-1.0-STATUS-CODE-CLASSES
      direct["HTTP-1.0-STATUS-CODE-CLASSES"] = {
        pass: tx(get10_in, dated(200, r10), [r10], closed: true),
        fail: tx(get10_in, dated(600, r10, version: "HTTP/1.0", reason: "Invalid"), [r10], closed: true)
      }

      # RACK-PROTOCOL
      upg_rec_bad = rec(GOOD_ENV.merge("HTTP_CONNECTION" => "Upgrade", "HTTP_UPGRADE" => "chat"), "",
                        facts: GOOD_FACTS.merge("rack.protocol" => "wrong"))
      direct["RACK-PROTOCOL"] = {
        pass: tx(upg_in, dated(200, upg_rec), [upg_rec]),
        fail: tx(upg_in, dated(200, upg_rec_bad), [upg_rec_bad])
      }

      # RACK-RESPONSE-ARRAY-HEADERS
      arr_resp = Response.new(status: 200, headers: [%w[content-type text/plain], %w[x-multi one], %w[x-multi two]], body: "ok")
      direct["RACK-RESPONSE-ARRAY-HEADERS"] = {
        pass: tx(get, dated(200, "ok", { "content-type" => "text/plain", "x-multi" => %w[one two] }), [good], respond: arr_resp),
        fail: tx(get, dated(200, "ok", { "content-type" => "text/plain", "x-multi" => "two" }), [good], respond: arr_resp)
      }

      # RACK-RESPONSE-DELIVERED
      direct["RACK-RESPONSE-DELIVERED"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(201, good, reason: "Created"), [good])
      }

      # RACK-RESPONSE-FINISHED
      rf_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", response_finished: true)
      rf_ok_facts = GOOD_FACTS.merge("response_finished.calls" => "2", "response_finished.args" => "4,4",
                                     "response_finished.error" => "nil,nil", "response_finished.order" => "second,first")
      rf_bad_facts = rf_ok_facts.merge("response_finished.calls" => "0")
      direct["RACK-RESPONSE-FINISHED"] = {
        pass: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: rf_ok_facts)], respond: rf_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: rf_bad_facts)], respond: rf_resp)
      }

      # RACK-RESPONSE-FINISHED-ERROR
      rfe_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", response_finished: true, raise_error: true)
      rfe_ok_facts = rf_ok_facts.merge("response_finished.error" => "exception,exception")
      rfe_bad_facts = rfe_ok_facts.merge("response_finished.calls" => "0")
      direct["RACK-RESPONSE-FINISHED-ERROR"] = {
        pass: tx(get, err500, [rec(GOOD_ENV, "", facts: rfe_ok_facts)], respond: rfe_resp),
        fail: tx(get, err500, [rec(GOOD_ENV, "", facts: rfe_bad_facts)], respond: rfe_resp)
      }

      # RACK-RESPONSE-FINISHED-ORDER
      rfo_bad_facts = rf_ok_facts.merge("response_finished.order" => "first,second")
      direct["RACK-RESPONSE-FINISHED-ORDER"] = {
        pass: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: rf_ok_facts)], respond: rf_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: rfo_bad_facts)], respond: rf_resp)
      }

      # RACK-RESPONSE-PROTOCOL-UPGRADE
      direct["RACK-RESPONSE-PROTOCOL-UPGRADE"] = {
        pass: tx(upg_in, upg_101, [upg_rec], respond: upg_resp),
        fail: tx(upg_in, dated(200, "", { "content-type" => "text/plain" }), [upg_rec], respond: upg_resp)
      }

      # RACK-RESPONSE-RACK-HEADERS-HIDDEN
      direct["RACK-RESPONSE-RACK-HEADERS-HIDDEN"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, good, { "content-type" => "application/json", "rack.internal" => "leak" }), [good])
      }

      # RACK-RFC3875-FIELD-REPEATED-SINGLETON
      rep_ct_in = "GET / HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\n\r\n"
      direct["RACK-RFC3875-FIELD-REPEATED-SINGLETON"] = {
        pass: tx(rep_ct_in, bad400),
        fail: tx(rep_ct_in, ok_plain)
      }

      # RACK-RFC3875-RESPONSE-CONTENT-TYPE-NOT-ADDED
      no_ct_resp = Response.new(status: 200, headers: [], body: "ok")
      direct["RACK-RFC3875-RESPONSE-CONTENT-TYPE-NOT-ADDED"] = {
        pass: tx(get, dated(200, "ok", {}), [good], respond: no_ct_resp),
        fail: tx(get, ok_plain, [good], respond: no_ct_resp)
      }

      # RACK-RFC3875-SERVER-PORT
      no_port_rec = rec(GOOD_ENV.except("SERVER_PORT"))
      direct["RACK-RFC3875-SERVER-PORT"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, no_port_rec), [no_port_rec])
      }

      # RACK-SERVER-NAME
      bad_sn_host = rec(GOOD_ENV.merge("SERVER_NAME" => "bad host"))
      direct["RACK-SERVER-NAME"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_sn_host), [bad_sn_host])
      }

      # RACK-SERVER-PORT
      bad_port_rec = rec(GOOD_ENV.merge("SERVER_PORT" => "abc"))
      direct["RACK-SERVER-PORT"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_port_rec), [bad_port_rec])
      }

      # RACK-STREAMING-BODY-CALL
      sb_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", body_kind: "streaming")
      sb_ok = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "call,close", "stream.responds" => STREAM_METHODS))
      sb_twice = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "call,call,close", "stream.responds" => STREAM_METHODS))
      direct["RACK-STREAMING-BODY-CALL"] = {
        pass: tx(get, ok_plain, [sb_ok], respond: sb_resp),
        fail: tx(get, ok_plain, [sb_twice], respond: sb_resp)
      }

      # RACK-STREAMING-BODY-NO-CLOSE
      nc_resp = sb_resp.with(body_kind: "streaming_no_close")
      nc_facts = GOOD_FACTS.merge("stream.responds" => STREAM_METHODS)
      direct["RACK-STREAMING-BODY-NO-CLOSE"] = {
        pass: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: nc_facts.merge("body.calls" => "call"))], respond: nc_resp),
        fail: tx(get, ok_plain, [rec(GOOD_ENV, "", facts: nc_facts.merge("body.calls" => "call,close"))], respond: nc_resp)
      }

      # RACK-STREAMING-BODY-STREAM
      sb_thin = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "call,close", "stream.responds" => "write"))
      direct["RACK-STREAMING-BODY-STREAM"] = {
        pass: tx(get, ok_plain, [sb_ok], respond: sb_resp),
        fail: tx(get, ok_plain, [sb_thin], respond: sb_resp)
      }

      # RACK-STREAMING-BODY-WRITE
      direct["RACK-STREAMING-BODY-WRITE"] = {
        pass: tx(get, ok_plain, [sb_ok], respond: sb_resp),
        fail: tx(get, dated(200, "wrong", { "content-type" => "text/plain" }), [sb_ok], respond: sb_resp)
      }

      # RACK-URL-SCHEME
      bad_scheme = rec(GOOD_ENV.merge("rack.url_scheme" => "ftp"))
      direct["RACK-URL-SCHEME"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, bad_scheme), [bad_scheme])
      }

      # RACK-URL-SCHEME-LAST-HOP
      https_scheme = rec(GOOD_ENV.merge("rack.url_scheme" => "https"))
      direct["RACK-URL-SCHEME-LAST-HOP"] = {
        pass: tx(get, ok, [good]),
        fail: tx(get, dated(200, https_scheme), [https_scheme])
      }

      # -----------------------------------------------------------------------
      # SECURITY requirements
      # -----------------------------------------------------------------------

      # SEC-BODY-ERROR-NOT-COMPLETED
      be_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello", body_kind: "each_raises")
      be_rec = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,close"))
      be_cut = dated(200, "5\r\nhello\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked" }, length: false)
      be_done = dated(200, "5\r\nhello\r\n0\r\n\r\n", { "content-type" => "text/plain", "transfer-encoding" => "chunked" }, length: false)
      direct["SEC-BODY-ERROR-NOT-COMPLETED"] = {
        pass: tx(get, be_cut, [be_rec], closed: true, respond: be_resp),
        fail: tx(get, be_done, [be_rec], closed: false, respond: be_resp)
      }

      # SEC-CLIENT-ABORT-STOPS-BODY
      ab_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "x", body_kind: "endless")
      ab_ok = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,close", "body.exhausted" => "false"))
      ab_bad = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,close", "body.exhausted" => "true"))
      direct["SEC-CLIENT-ABORT-STOPS-BODY"] = {
        pass: tx(get, ok_plain, [ab_ok], closed: true, respond: ab_resp),
        fail: tx(get, ok_plain, [ab_bad], closed: true, respond: ab_resp)
      }

      ambiguous = "GET / HTTP/1.1\r\nHost: h\r\nX-Test: ok\n\r\n\r\n"
      delivered = rec(GOOD_ENV.merge("HTTP_X_TEST" => "ok"))
      direct["SEC-FRAMING-AGREEMENT"] = {
        pass: tx(ambiguous, dated(200, delivered), [delivered], closed: true),
        fail: tx(ambiguous, dated(200, delivered), [delivered], closed: false)
      }

      # SEC-CONNECTION-ISOLATION (cross-connection harness check)
      direct["SEC-CONNECTION-ISOLATION"] = {
        kind: :cross_talk,
        input: get,
        tokens: %w[tok-conn-1 tok-conn-2],
        pass_raws: ["resp-tok-conn-1", "resp-tok-conn-2"],
        fail_raws: ["resp-tok-conn-1-leaked-tok-conn-2", "resp-tok-conn-2"]
      }

      # SEC-FIELD-LINE-SYNTAX
      direct["SEC-FIELD-LINE-SYNTAX"] = {
        pass: tx(malf_in, bad400),
        fail: tx(malf_in, ok, [good])
      }

      # SEC-FIELD-NAME-UNDERSCORE
      us_in = "GET / HTTP/1.1\r\nHost: h\r\nX_A: 1\r\nX-A: 2\r\n\r\n"
      us_ok = rec(GOOD_ENV.merge("HTTP_X_A" => "2"))
      us_bad = rec(GOOD_ENV.merge("HTTP_X_A" => "1, 2"))
      direct["SEC-FIELD-NAME-UNDERSCORE"] = {
        pass: tx(us_in, dated(200, us_ok), [us_ok]),
        fail: tx(us_in, dated(200, us_bad), [us_bad])
      }

      # SEC-FIELD-VALUE-CONTROL
      ctl_hdr_in = "GET / HTTP/1.1\r\nHost: h\r\nX-A: a\x01b\r\n\r\n"
      ctl_hdr_rec = rec(GOOD_ENV.merge("HTTP_X_A" => "a\x01b"))
      direct["SEC-FIELD-VALUE-CONTROL"] = {
        pass: tx(ctl_hdr_in, bad400),
        fail: tx(ctl_hdr_in, dated(200, ctl_hdr_rec), [ctl_hdr_rec])
      }

      # SEC-INCOMPLETE-HEAD
      inc_head_in = "GET / HTTP/1.1\r\nHost: h\r\n"
      direct["SEC-INCOMPLETE-HEAD"] = {
        pass: tx(inc_head_in, "", [], closed: true),
        fail: tx(inc_head_in, ok, [good], closed: true)
      }

      # SEC-OBS-FOLD
      fold_sp_rec = rec(GOOD_ENV.merge("HTTP_X_A" => "one two"))
      direct["SEC-OBS-FOLD"] = {
        pass: tx(fold_in, bad400),
        fail: tx(fold_in, dated(200, fold_sp_rec), [fold_sp_rec])
      }

      # SEC-REQUEST-LINE-SYNTAX
      bad_rl_in = "GARBAGE\r\nHost: h\r\n\r\n"
      direct["SEC-REQUEST-LINE-SYNTAX"] = {
        pass: tx(bad_rl_in, bad400),
        fail: tx(bad_rl_in, ok, [good])
      }

      # SEC-REQUEST-STREAMING-NOT-BUFFERED
      rs_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", input_mode: "gated_read")
      rs_ok = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello", facts: GOOD_FACTS.merge("input.gate" => "streamed"))
      rs_bad = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5"), "hello", facts: GOOD_FACTS.merge("input.gate" => "buffered"))
      direct["SEC-REQUEST-STREAMING-NOT-BUFFERED"] = {
        pass: tx(post_in, ok_plain, [rs_ok], respond: rs_resp),
        fail: tx(post_in, ok_plain, [rs_bad], respond: rs_resp)
      }

      # SEC-RESPONSE-FIELD-INJECTION
      inj_resp = Response.new(status: 200, headers: [%w[content-type text/plain], ["x-test", "a\r\nx-inj: 1"]], body: "ok")
      direct["SEC-RESPONSE-FIELD-INJECTION"] = {
        pass: tx(get, err500, [good], respond: inj_resp),
        fail: tx(get, dated(200, "ok", { "content-type" => "text/plain", "x-test" => "a", "x-inj" => "1" }), [good], respond: inj_resp)
      }

      # SEC-RESPONSE-LENGTH-MISMATCH
      mm_resp = Response.new(status: 200, headers: [%w[content-type text/plain], %w[content-length 10]], body: "hello")
      direct["SEC-RESPONSE-LENGTH-MISMATCH"] = {
        pass: tx(get, dated(200, "hello", { "content-type" => "text/plain", "content-length" => "5" }), [good], closed: false, respond: mm_resp),
        fail: tx(get, dated(200, "hello", { "content-type" => "text/plain", "content-length" => "10" }), [good], closed: false, respond: mm_resp)
      }

      # SEC-RESPONSE-STATUS-INVALID
      inv_st_resp = Response.new(status: 1000, headers: [%w[content-type text/plain]], body: "ok")
      direct["SEC-RESPONSE-STATUS-INVALID"] = {
        pass: tx(get, err500, [good], respond: inv_st_resp),
        fail: tx(get, dated(1000, "ok", { "content-type" => "text/plain" }), [good], respond: inv_st_resp)
      }

      # SEC-SIZE-LIMITS
      big_meth_in = "#{"A" * 65} / HTTP/1.1\r\nHost: h\r\n\r\n"
      direct["SEC-SIZE-LIMITS"] = {
        pass: tx(big_meth_in, bad400),
        fail: tx(big_meth_in, ok_plain)
      }

      # SEC-STREAMING-NOT-BUFFERED
      gs_resp = Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", body_kind: "gated")
      gs_ok = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,close", "body.gate" => "released"))
      gs_bad = rec(GOOD_ENV, "", facts: GOOD_FACTS.merge("body.calls" => "each,close", "body.gate" => "timeout"))
      direct["SEC-STREAMING-NOT-BUFFERED"] = {
        pass: tx(get, ok_plain, [gs_ok], respond: gs_resp),
        fail: tx(get, ok_plain, [gs_bad], respond: gs_resp)
      }

      # SEC-TARGET-CONTROL-OCTET
      ctl_tgt_rec = rec(GOOD_ENV.merge("PATH_INFO" => "/\x01"))
      direct["SEC-TARGET-CONTROL-OCTET"] = {
        pass: tx(ctl_tgt_in, bad400),
        fail: tx(ctl_tgt_in, dated(200, ctl_tgt_rec), [ctl_tgt_rec])
      }

      # SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH
      tecl_ok_body = rec(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "HTTP_TRANSFER_ENCODING" => "chunked", "CONTENT_LENGTH" => "5"), "hello")
      direct["SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH"] = {
        pass: tx(tecl_in, bad400),
        fail: tx(tecl_in, dated(200, tecl_ok_body), [tecl_ok_body])
      }

      # SEC-VERSION-MAJOR
      v2_rec = rec(GOOD_ENV.merge("SERVER_PROTOCOL" => "HTTP/2.0"))
      direct["SEC-VERSION-MAJOR"] = {
        pass: tx(v2_in, dated(505, "not supported", { "content-type" => "text/plain" }, reason: "HTTP Version Not Supported")),
        fail: tx(v2_in, dated(200, v2_rec), [v2_rec])
      }

      # -----------------------------------------------------------------------
      # Audited pure-permission exemptions (8 `:should` requirements)
      # -----------------------------------------------------------------------
      # None of these 8 can emit a Finding citing their own ID under
      # `checkConnection` because they strictly widen permitted behavior:
      #   - `:should` permission-to-refuse branches set `mismatch := true` when
      #     not taken (Check.lean `permission := req.level ≠ .must`), or
      #   - `EnvExpectation` permission-widening adds extra permitted values.
      # Each is still verified bi-directionally:
      #   - `permitted`: verdict cites the ID AND exercising the permission
      #     produces 0 findings under `checkConnection`.
      #   - `contrast`: the exact same server behavior on a control request
      #     where the permission does not apply fails `checkConnection`.
      chunked_in = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
      r413 = dated(413, "too large", { "content-type" => "text/plain" }, reason: "Content Too Large")
      r411 = dated(411, "length required", { "content-type" => "text/plain" }, reason: "Length Required")

      accept_ws_in = "GET / HTTP/1.1\r\nHost: h\r\nAccept: a,  b\r\n\r\n"
      accept_ws_norm = rec(GOOD_ENV.merge("HTTP_ACCEPT" => "a, b"))
      custom_ws_in = "GET / HTTP/1.1\r\nHost: h\r\nX-Custom: a,  b\r\n\r\n"
      custom_ws_norm = rec(GOOD_ENV.merge("HTTP_X_CUSTOM" => "a, b"))

      norm_uri_in = "GET /a/../b HTTP/1.1\r\nHost: h\r\n\r\n"
      norm_uri_rec = rec(GOOD_ENV.merge("PATH_INFO" => "/b"))
      plain_uri_in = "GET /a/b HTTP/1.1\r\nHost: h\r\n\r\n"

      permissions = {
        "HTTP-CONTENT-TOO-LARGE" => {
          rationale: "Optional :should permission to refuse content-bearing requests with 413; Check.lean marks untaken :should refusals mismatch=true.",
          permitted: tx(post_in, r413),
          contrast: tx(get, r413)
        },
        "HTTP-EMPTY-AUTHORITY" => {
          rationale: "Optional :should permission to refuse an empty Host authority with 4xx; Check.lean marks untaken :should refusals mismatch=true.",
          permitted: tx("GET / HTTP/1.1\r\nHost:\r\n\r\n", bad400),
          contrast: tx(get, bad400)
        },
        "HTTP-FIELD-VALUE-CONTROL" => {
          rationale: "Optional :should refusal branch in choice alongside SEC-FIELD-VALUE-CONTROL delivery; Check.lean marks untaken :should refusals mismatch=true.",
          permitted: tx(ctl_hdr_in, bad400),
          contrast: tx("GET / HTTP/1.1\r\nHost: h\r\nX-A: ab\r\n\r\n", bad400)
        },
        "HTTP-FIELD-WHITESPACE-NORMALIZED" => {
          rationale: "Pure EnvExpectation permission-widening allowing OWS normalization in specific HTTP fields; never emitted as a Finding.",
          permitted: tx(accept_ws_in, dated(200, accept_ws_norm), [accept_ws_norm]),
          contrast: tx(custom_ws_in, dated(200, custom_ws_norm), [custom_ws_norm])
        },
        "HTTP-HOST-IPV6-ZONE-ID" => {
          rationale: "Optional :should permission to refuse an RFC 6874 IPv6 zone identifier with 400 under strict RFC 3986; Check.lean marks untaken :should refusals mismatch=true.",
          permitted: tx("GET / HTTP/1.1\r\nHost: [fe80::1%25eth0]\r\n\r\n", bad400),
          contrast: tx("GET / HTTP/1.1\r\nHost: [fe80::1]\r\n\r\n", bad400)
        },
        "HTTP-LENGTH-REQUIRED" => {
          rationale: "Optional :should permission to refuse a chunked body with 411; Check.lean marks untaken :should refusals mismatch=true.",
          permitted: tx(chunked_in, r411),
          contrast: tx(post_in, r411)
        },
        "HTTP-REQUEST-LINE-WHITESPACE" => {
          rationale: "Optional :should refusal branch for non-standard request-line whitespace; Check.lean marks untaken :should refusals mismatch=true.",
          permitted: tx("GET  / HTTP/1.1\r\nHost: h\r\n\r\n", bad400),
          contrast: tx(get, bad400)
        },
        "HTTP-URI-NORMALIZATION" => {
          rationale: "Pure EnvExpectation permission-widening allowing RFC 3986 §6.2.2 normalization; never emitted as a Finding.",
          permitted: tx(norm_uri_in, dated(200, norm_uri_rec), [norm_uri_rec]),
          contrast: tx(plain_uri_in, dated(200, norm_uri_rec), [norm_uri_rec])
        },
        "RACK-RFC3875-PATH-INFO-RESTRICTED" => {
          rationale: "Optional :should permission to refuse restricted path segments (%2F, dot-segments); Check.lean marks untaken :should refusals mismatch=true.",
          permitted: tx("GET /a%2Fb HTTP/1.1\r\nHost: h\r\n\r\n", bad400),
          contrast: tx("GET /ab HTTP/1.1\r\nHost: h\r\n\r\n", bad400)
        }
      }

      [direct.freeze, permissions.freeze]
    end

    DIRECT, PERMISSION_EXEMPTIONS = build_witnesses

    def verify!(oracle, id)
      if DIRECT.key?(id)
        entry = DIRECT.fetch(id)
        if entry[:kind] == :cross_talk
          verdict = oracle.judge(entry.fetch(:input))
          isolation = verdict.raw.fetch("isolation")
          raise "#{id}: oracle verdict isolation field was #{isolation.inspect}" unless isolation == id

          pass_seen = RackProof::Harness.cross_talk(entry[:tokens], entry[:pass_raws], [[], []]).flatten
          raise "#{id}: passing cross_talk witness unexpectedly flagged #{pass_seen.inspect}" unless pass_seen.empty?

          fail_seen = RackProof::Harness.cross_talk(entry[:tokens], entry[:fail_raws], [[], []]).flatten
          raise "#{id}: failing cross_talk witness produced no cross-talk" if fail_seen.empty?

          return true
        end

        pass_findings, pass_unsup = check_tx(oracle, entry.fetch(:pass))
        raise "#{id}: passing witness was judged unsupported" if pass_unsup
        unless pass_findings.empty?
          raise "#{id}: passing witness had findings: #{pass_findings.map { |f| "#{f.requirement}: #{f.message}" }.join("; ")}"
        end

        fail_findings, fail_unsup = check_tx(oracle, entry.fetch(:fail))
        raise "#{id}: failing witness was judged unsupported" if fail_unsup

        cited = fail_findings.map(&:requirement).uniq
        unless cited.include?(id)
          raise "#{id}: failing witness did not cite #{id} (got #{cited.inspect}: #{fail_findings.map(&:message).inspect})"
        end

        true
      elsif PERMISSION_EXEMPTIONS.key?(id)
        entry = PERMISSION_EXEMPTIONS.fetch(id)
        perm = entry.fetch(:permitted)
        verdict = oracle.judge(perm.input, respond: perm.respond)
        unless JSON.generate(verdict.raw).include?("\"#{id}\"")
          raise "#{id}: permitted witness verdict does not cite #{id}"
        end

        perm_findings, perm_unsup = check_tx(oracle, perm)
        raise "#{id}: permitted witness was judged unsupported" if perm_unsup
        unless perm_findings.empty?
          raise "#{id}: permitted witness had findings: #{perm_findings.map { |f| "#{f.requirement}: #{f.message}" }.join("; ")}"
        end

        contrast_findings, contrast_unsup = check_tx(oracle, entry.fetch(:contrast))
        raise "#{id}: contrast witness was judged unsupported" if contrast_unsup
        raise "#{id}: contrast witness unexpectedly passed with 0 findings" if contrast_findings.empty?

        true
      else
        raise "no bi-directional witness registered for #{id}"
      end
    end
  end
end
