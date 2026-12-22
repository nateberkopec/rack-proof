# frozen_string_literal: true

require "time"
require_relative "test_helper"
require "tempfile"
require "stringio"

# Tests of the harness's own machinery, independent of any real server.
class HarnessTest < Minitest::Test
  include RackProofTest

  Exchange = RackProof::Client::Exchange

  # What a client saw: +raw+ is every octet the server sent.
  def exchange(raw = "", closed: true)
    Exchange.new(raw: raw.b, closed: closed, timed_out: false, write_error: nil)
  end

  # A response as the probe application's default answer would produce it.
  def response(status, body = "", headers = { "content-type" => "application/json" })
    fields = headers.merge("content-length" => body.bytesize.to_s).map { |k, v| "#{k}: #{v}\r\n" }.join
    "HTTP/1.1 #{status} X\r\n#{fields}\r\n#{body}"
  end

  def checker(input = "", respond: nil)
    RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must },
                           input: input, respond: respond, oracle: oracle)
  end

  # What a conforming server's environment looks like beyond its string values.
  GOOD_FACTS = { "env.hash" => "true", "env.frozen" => "false", "env.string_keys" => "true", "cgi.binary" => "true",
                 "rack.input.responds" => "each,gets,read", "rack.input.encoding" => "ASCII-8BIT",
                 "rack.input.gets_at_eof" => "nil", "rack.input.read_length_at_eof" => "nil",
                 "rack.input.read_at_eof" => "\"\"", "rack.errors.responds" => "flush,puts,write",
                 "cgi.strings" => "true",
                 "rack.keys" => "rack.errors,rack.input,rack.url_scheme" }.freeze

  def record(env, body = "", facts: GOOD_FACTS)
    JSON.generate("env" => env.merge("rack.url_scheme" => "http").transform_values { |v| RackProof::Bytes.hex(v) },
                  "body" => RackProof::Bytes.hex(body), "facts" => facts.transform_values { |v| RackProof::Bytes.hex(v) })
  end

  # Findings for +input+ when the server sent +raw+ and the application logged
  # +records+.
  def check(input, raw, records, closed: true, respond: nil)
    input = crlf(input) unless input.include?("\r")
    verdict = oracle.judge(input, respond: respond)
    checker(input, respond: respond).check(verdict, exchange(raw, closed: closed), records).first
  end

  # Findings with every response also judged as written.
  def check_written(input, raw, records, closed: true, respond: nil)
    input = crlf(input) unless input.include?("\r")
    verdict = oracle.judge(input, respond: respond)
    checker = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must }, input: input,
                                     respond: respond, judge_response: oracle.method(:check_response))
    checker.check(verdict, exchange(raw, closed: closed), records).first.map(&:requirement)
  end

  def dated(response) = response.sub("\r\n", "\r\ndate: #{Time.now.httpdate}\r\n")

  def test_a_response_is_judged_as_written
    good = record(GOOD_ENV)

    assert_empty check_written(REQUEST, dated(response(200, good)), [good])
    assert_includes check_written(REQUEST, response(200, good), [good]), "HTTP-DATE-ORIGIN"
    asctime = response(200, good).sub("\r\n", "\r\ndate: #{Time.now.utc.asctime}\r\n")
    assert_includes check_written(REQUEST, asctime, [good]), "HTTP-RESPONSE-DATE-FORMAT"
    assert_includes check_written(REQUEST, dated(response(200, good)).sub("HTTP/1.1 200 X", "HTTP/1.1 200"), [good]),
                    "HTTP-RESPONSE-SYNTAX"
  end

  MISMATCH = "SEC-RESPONSE-LENGTH-MISMATCH"

  def mismatched(length, body)
    RackProof::Response.new(headers: [%w[content-type text/plain], ["content-length", length]], body: body)
  end

  # What a server wrote for an application response of +body+ under +fields+.
  def app_response(body, fields)
    "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\n#{fields}\r\n#{body}"
  end

  def test_a_body_shorter_than_its_content_length_must_end_the_connection
    good = record(GOOD_ENV)
    respond = mismatched("10", "hello")
    as_declared = app_response("hello", "content-length: 10\r\n")

    # Sent as declared and closed: the client sees the response is incomplete.
    assert_empty check_written(REQUEST, as_declared, [good], respond: respond)
    # Sent as declared on a connection left open: the client waits, or
    # takes the next response for the missing octets.
    assert_equal [MISMATCH], check_written(REQUEST, as_declared, [good], closed: false, respond: respond).uniq
    # Framing corrected.
    assert_empty check_written(REQUEST, app_response("hello", "content-length: 5\r\n"), [good], closed: false, respond: respond)
    chunked = app_response("5\r\nhello\r\n0\r\n\r\n", "transfer-encoding: chunked\r\n")
    assert_empty check_written(REQUEST, chunked, [good], closed: false, respond: respond)
    # Refused.
    error = "HTTP/1.1 500 Internal Server Error\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\n" \
            "content-length: 6\r\n\r\nerror\n"
    assert_empty check_written(REQUEST, error, [good], closed: false, respond: respond)
    # Padding the body out is none of these.
    padded = app_response("hello\0\0\0\0\0", "content-length: 10\r\n")
    assert_includes check_written(REQUEST, padded, [good], closed: false, respond: respond), MISMATCH
  end

  def test_a_short_response_is_still_a_syntax_error_from_an_honest_application
    good = record(GOOD_ENV)
    honest = RackProof::Response.new(headers: [%w[content-type text/plain], %w[content-length 10]], body: "helloworld")
    short = app_response("hello", "content-length: 10\r\n")

    assert_includes check_written(REQUEST, short, [good], respond: honest), "HTTP-RESPONSE-SYNTAX"
  end

  def test_a_body_longer_than_its_content_length_must_not_overrun_it
    good = record(GOOD_ENV)
    respond = mismatched("5", "helloworld")
    two = REQUEST + REQUEST
    second = dated(response(200, good))

    # Exactly the declared octets, then the next response.
    truncated = app_response("hello", "content-length: 5\r\n")
    assert_empty check_written(REQUEST, truncated, [good], closed: false, respond: respond)
    # Every octet under the shorter length: the surplus precedes whatever follows.
    overrun = app_response("helloworld", "content-length: 5\r\n")
    assert_includes check_written(REQUEST, overrun, [good], closed: false, respond: respond), MISMATCH
    assert_includes check_written(REQUEST, overrun, [good], respond: respond), MISMATCH
    assert_includes check_written(two, overrun + second, [good, good], closed: false, respond: [respond, RackProof::Response.new(body: good, headers: [%w[content-type application/json]])]), MISMATCH
    # Abandoned before the declared length, and closed.
    abandoned = app_response("hel", "content-length: 5\r\n")
    assert_empty check_written(REQUEST, abandoned, [good], respond: respond)
    assert_empty check_written(REQUEST, app_response("", "content-length: 5\r\n"), [good], respond: respond)
    assert_equal [MISMATCH], check_written(REQUEST, abandoned, [good], closed: false, respond: respond).uniq
    # Framing corrected.
    assert_empty check_written(REQUEST, app_response("helloworld", "content-length: 10\r\n"), [good], closed: false, respond: respond)
  end

  def test_a_surplus_that_reads_as_a_response_is_still_a_surplus
    good = record(GOOD_ENV)
    smuggled = "HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nevil"
    respond = mismatched("2", "ok#{smuggled}")
    overrun = app_response("ok#{smuggled}", "content-length: 2\r\n")

    assert_includes check_written(REQUEST, overrun, [good], closed: false, respond: respond), MISMATCH
  end

  def test_a_refusal_the_server_writes_itself_is_judged_as_its_own
    refusal = "HTTP/1.1 400 Bad Request\r\ndate: #{Time.now.httpdate}\r\ncontent-length: 0\r\n\r\n"

    assert_equal ["HTTP-ERROR-RESPONSE-EXPLANATION"], check_written("GET / HTTP/1.1\nAccept: */*\n\n", refusal, [])
  end

  GOOD_ENV = { "REQUEST_METHOD" => "GET", "SCRIPT_NAME" => "", "PATH_INFO" => "/p", "QUERY_STRING" => "q",
               "SERVER_NAME" => "h", "SERVER_PORT" => "8080", "SERVER_PROTOCOL" => "HTTP/1.1", "HTTP_HOST" => "h" }.freeze
  REQUEST = "GET /p?q HTTP/1.1\nHost: h\n\n"

  def test_a_permitted_observation_has_no_findings
    good = record(GOOD_ENV)

    assert_empty check(REQUEST, response(200, good), [good])
  end

  def test_an_empty_script_name_may_be_omitted
    good = record(GOOD_ENV.except("SCRIPT_NAME"))

    assert_empty check(REQUEST, response(200, good), [good])
  end

  def test_a_wrong_value_is_reported_under_its_requirement
    bad = record(GOOD_ENV.merge("QUERY_STRING" => ""))
    findings = check(REQUEST, response(200, bad), [bad])

    assert_equal ["RACK-ENV-QUERY-STRING"], findings.map(&:requirement)
    assert_equal "\"q\"", findings.first.expected
    assert_equal "\"\"", findings.first.observed
  end

  def test_a_missing_header_variable_is_a_recommendation_not_a_failure
    record = record(GOOD_ENV.except("HTTP_HOST"))
    findings = check(REQUEST, response(200, record), [record])

    assert_equal ["RACK-ENV-HTTP-CORRESPONDENCE"], findings.map(&:requirement)
    assert_equal :should, oracle.requirements.fetch(findings.first.requirement).level
  end

  def test_an_unexpected_header_variable_is_a_recommendation
    record = record(GOOD_ENV.merge("HTTP_VERSION" => "HTTP/1.1"))
    findings = check(REQUEST, response(200, record), [record])

    assert_equal ["RACK-ENV-HTTP-CORRESPONDENCE"], findings.map(&:requirement)
  end

  def test_accept_requires_exactly_one_invocation
    good = record(GOOD_ENV)

    assert_equal ["RACK-APP-INVOKED-ONCE"], check(REQUEST, response(500), []).map(&:requirement)
    assert_includes check(REQUEST, response(200, good), [good, good]).map(&:requirement), "RACK-APP-INVOKED-ONCE"
  end

  def test_accept_requires_the_applications_response
    good = record(GOOD_ENV)

    assert_equal ["RACK-RESPONSE-DELIVERED"], check(REQUEST, response(200, "other"), [good]).map(&:requirement)
    assert_equal ["RACK-RESPONSE-DELIVERED"], check(REQUEST, "", [good]).map(&:requirement)
    assert_equal ["RACK-RESPONSE-DELIVERED"], check(REQUEST, response(201, good), [good]).map(&:requirement)
  end

  def test_reject_forbids_invocation_and_constrains_the_response
    missing_host = "GET / HTTP/1.1\n\n"

    assert_empty check(missing_host, response(400), [])
    assert_equal 1, check(missing_host, response(404), []).length
    assert_equal 1, check(missing_host, "", []).length
    assert_equal 2, check(missing_host, response(200, "x"), [record(GOOD_ENV)]).length
  end

  def test_grammar_rejections_recommend_400_but_permit_any_error_or_a_closed_connection
    no_version = "GET /\nHost: h\n\n"

    assert_empty check(no_version, response(400), [])
    assert_equal ["HTTP-MALFORMED-CLOSE"], check(no_version, response(505), []).map(&:requirement)
    assert_equal ["HTTP-MALFORMED-CLOSE"], check(no_version, "", []).map(&:requirement)
    # Silence on an open connection is no refusal, and leaves the advised
    # close undone.
    assert_equal %w[HTTP-MALFORMED-CLOSE SEC-REQUEST-LINE-SYNTAX],
                 check(no_version, "", [], closed: false).map(&:requirement).sort
    # RFC 9112 §3.2 recommends 400 or a 301 redirect for an invalid request
    # line.
    assert_empty check("GET  /p?q HTTP/1.1\nHost: h\n\n", response(301), [])
  end

  def explained(status)
    "HTTP/1.1 #{status} X\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\ncontent-length: 3\r\n\r\nbad"
  end

  # Each alternative judges the same written response on its own: the
  # 400-only alternative's objection to a 500 must not carry into the
  # alternative that permits it.
  def test_one_alternatives_objection_does_not_leak_into_another
    assert_equal ["HTTP-MALFORMED-CLOSE"], check_written("GET /\nHost: h\n\n", explained(500), [])
  end

  # A server's answer to a request that never completed is still its own
  # response, held to the rules for responses.
  def test_an_answer_to_an_incomplete_request_is_judged_as_written
    assert_includes check_written("GET / HTTP/1.1\r\nHost: h\r\n", response(408), []), "HTTP-DATE-ORIGIN"
  end

  # With nothing after the refused head, an invocation can only have been
  # for the refused request itself.
  def test_an_invocation_with_nothing_after_a_refused_head_breaks_the_refusal
    assert_includes check("GET /\nHost: h\n\n", response(400), ["{}"]).map(&:requirement), "SEC-REQUEST-LINE-SYNTAX"
  end

  # A refusal that leaves the connection open and then serves the next
  # request breaks only the recommendation to close: that reading passes, and
  # passing readings win over failing ones.
  def test_a_refusal_followed_by_the_next_request_is_read_as_the_refusal
    input = "GET /p?q HTTP/1.1\nHost: h\nX-F: a\n b\n\nGET /p?q HTTP/1.1\nHost: h\n\n"
    later = record(GOOD_ENV)
    findings = check(input, response(400) + response(200, later), [later], closed: false).map(&:requirement)

    refute_empty findings
    assert(findings.none? { |id| oracle.requirements.fetch(id).level == :must }, findings.inspect)
  end

  # No 1xx may precede the server's own refusal of an HTTP/1.0 request,
  # any more than it may precede a delivered response.
  def test_no_1xx_precedes_a_refusal_of_an_http10_request
    request = "POST / HTTP/1.0\nHost: h\nContent-Length: x\n\n"

    refute_includes check_written(request, explained(400), []), "HTTP-NO-1XX-TO-1.0"
    assert_includes check_written(request, "HTTP/1.1 100 Continue\r\n\r\n#{explained(400)}", []), "HTTP-NO-1XX-TO-1.0"
  end

  def test_a_choice_is_satisfied_by_any_one_alternative
    folded = "GET /p?q HTTP/1.1\nHost: h\nX-F: a\n b\n\n"
    unfolded = record(GOOD_ENV.merge("HTTP_X_F" => "a  b"))
    joined = record(GOOD_ENV.merge("HTTP_X_F" => "ab"))

    assert_empty check(folded, response(400), [])
    assert_equal ["SEC-OBS-FOLD"], check(folded, response(200, unfolded), [unfolded]).map(&:requirement)
    assert_equal %w[HTTP-OBS-FOLD SEC-OBS-FOLD], check(folded, response(200, joined), [joined]).map(&:requirement).sort
    assert_equal ["HTTP-OBS-FOLD"], check(folded, response(404), []).map(&:requirement)
  end

  def test_a_failed_choice_is_reported_under_the_requirement_that_was_broken
    request = "get /p?q HTTP/1.1\nHost: h\n\n"
    lowercase = GOOD_ENV.merge("REQUEST_METHOD" => "get")
    upcased = record(GOOD_ENV)
    wrong_query = record(lowercase.merge("QUERY_STRING" => ""))

    assert_equal ["RACK-METHOD-FAITHFUL"], check(request, response(200, upcased), [upcased]).map(&:requirement)
    assert_equal ["RACK-ENV-QUERY-STRING"], check(request, response(200, wrong_query), [wrong_query]).map(&:requirement)
  end

  def test_environment_facts_are_checked
    frozen = record(GOOD_ENV, facts: GOOD_FACTS.merge("env.frozen" => "true"))
    findings = check(REQUEST, response(200, frozen), [frozen])

    assert_equal ["RACK-ENV-HASH"], findings.map(&:requirement)
  end

  def test_the_request_body_must_be_the_one_sent
    request = "POST /p?q HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabc"
    env = GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "3")
    good = record(env, "abc")
    short = record(env, "ab")

    assert_empty check(request, response(200, good), [good])
    assert_equal ["RACK-INPUT-BODY"], check(request, response(200, short), [short]).map(&:requirement)
  end

  def test_incomplete_forbids_invocation_and_success
    head = "GET / HTTP/1.1\r\nHost: h\r\n"

    assert_empty check(head, "", [], closed: false)
    assert_empty check(head, response(408), [], closed: true)
    assert_equal ["SEC-INCOMPLETE-HEAD"], check(head, "", ["{}"]).map(&:requirement)
    assert_equal ["SEC-INCOMPLETE-HEAD"], check(head, response(200, "x"), []).map(&:requirement)
  end

  def test_pipelined_requests_are_answered_in_order_or_the_connection_closes
    pipelined = "GET /p?q HTTP/1.1\r\nHost: h\r\n\r\nGET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
    good = record(GOOD_ENV)

    assert_empty check(pipelined, response(200, good) + response(200, good), [good, good])
    assert_equal %w[HTTP-CLOSE-ANNOUNCED HTTP-PERSISTENT-CONNECTIONS],
                 check(pipelined, response(200, good), [good], closed: true).map(&:requirement).sort
    announced = response(200, good, { "content-type" => "application/json", "connection" => "close" })
    assert_equal %w[HTTP-PERSISTENT-CONNECTIONS], check(pipelined, announced, [good], closed: true).map(&:requirement)
    assert_includes check(pipelined, response(200, good), [good], closed: false).map(&:requirement),
                    "RACK-APP-INVOKED-ONCE"
  end

  def test_unannounced_close_after_reuse_is_advisory_for_any_final_status
    good = record(GOOD_ENV)
    [200, 300, 404].each do |status|
      spec = RackProof::Response.new(headers: [%w[content-type application/json]], body: good)
      raw = response(200, good) + response(status, good)
      findings = check(REQUEST * 3, raw, [good, good], respond: [spec, spec.with(status: status)])
      assert_equal %w[HTTP-CLOSE-ANNOUNCED HTTP-PERSISTENT-CONNECTIONS], findings.map(&:requirement).sort
      assert findings.all? { |f| oracle.requirements.fetch(f.requirement).level == :should }
    end
  end

  def test_known_non_persistent_server_must_announce_closure_even_on_a_single_request
    good = record(GOOD_ENV)
    [false, true].each do |announced|
      headers = { "content-type" => "application/json" }
      headers["connection"] = "close" if announced
      findings, unsupported = oracle.check(input: crlf(REQUEST), exchange: exchange(response(200, good, headers)),
                                           records: [good], judge_written: false, non_persistent: true)
      refute unsupported
      assert_equal (announced ? [] : ["HTTP-NON-PERSISTENT-CLOSE"]), findings.map(&:requirement)
    end
  end

  def test_http10_transfer_encoding_refusal_status_is_advisory_but_close_is_required
    input = "POST / HTTP/1.0\nHost: h\nTransfer-Encoding: chunked\n\n1\nx\n0\n\n"
    assert_empty check(input, response(400), [])
    [403, 501].each do |status|
      findings = check(input, response(status), [])
      assert_equal ["HTTP-1.0-POST-CONTENT-LENGTH"], findings.map(&:requirement)
      assert_equal :should, oracle.requirements.fetch(findings.first.requirement).level
      assert_includes check(input, response(status), [], closed: false).map(&:requirement), "HTTP-TRANSFER-ENCODING-CLOSE"
    end
    assert_equal ["HTTP-1.0-BODY-CONTENT-LENGTH"], check(input.sub("POST", "PUT"), response(403), []).map(&:requirement)
    assert_empty check(input.sub("Host: h", "Content-Length: 1\nHost: h"), response(403), [])
    assert_includes check(input.sub("chunked", "gzip"), response(403), []).map(&:requirement),
                    "HTTP-TRANSFER-ENCODING-NOT-CHUNKED"
  end

  def test_http10_post_without_content_length_empty_vs_unframed_body
    empty_post = "POST /p?q HTTP/1.0\nHost: h\n\n"
    body_post = "POST /p?q HTTP/1.0\nHost: h\n\nhello"
    rec = record(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "SERVER_PROTOCOL" => "HTTP/1.0"))

    assert_empty check(empty_post, response(200, rec), [rec])
    assert_empty check(empty_post, response(400), [])
    assert_empty check(empty_post, response(411), [])

    findings = check(body_post, response(200, rec), [rec])
    assert_equal ["HTTP-1.0-POST-CONTENT-LENGTH"], findings.map(&:requirement)
    assert_equal :should, oracle.requirements.fetch(findings.first.requirement).level
    assert_empty check(body_post, response(400), [])
    assert_empty check(body_post, response(411), [])
  end

  def test_connection_close_ends_the_connection
    close = "GET /p?q HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\nGET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
    env = GOOD_ENV.merge("HTTP_CONNECTION" => "close")
    first = record(env)
    announced = response(200, first, "content-type" => "application/json", "connection" => "close")

    assert_empty check(close, announced, [first])
    assert_equal ["HTTP-CONNECTION-CLOSE-ANNOUNCED"], check(close, response(200, first), [first]).map(&:requirement)
    assert_includes check(close, announced, [first], closed: false).map(&:requirement), "HTTP-CONNECTION-CLOSE"
    second = record(GOOD_ENV)
    assert_includes check(close, announced + response(200, second), [first, second]).map(&:requirement),
                    "HTTP-CONNECTION-CLOSE"
  end

  def test_head_responses_carry_no_content
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], %w[content-length 5]],
                                      body: "hello")
    head = "HEAD /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
    env = GOOD_ENV.merge("REQUEST_METHOD" => "HEAD")
    without = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: 5\r\n\r\n"

    assert_empty check(head, without, [record(env)], respond: respond)
    assert_includes check(head, "#{without}hello", [record(env)], respond: respond).map(&:requirement),
                    "HTTP-HEAD-NO-CONTENT"
    wrong_length = without.sub("content-length: 5", "content-length: 0")
    assert_includes check(head, wrong_length, [record(env)], respond: respond).map(&:requirement),
                    "HTTP-HEAD-CONTENT-LENGTH"
  end

  def test_a_rejected_request_may_be_followed_by_the_next
    input = "GET / HTTP/1.1\r\n\r\nGET /p?q HTTP/1.1\r\nHost: h\r\n\r\n"
    good = record(GOOD_ENV)

    assert_equal %w[HTTP-CLOSE-ANNOUNCED HTTP-PERSISTENT-CONNECTIONS], check(input, response(400), []).map(&:requirement).sort
    assert_empty check(input, response(400) + response(200, good), [good])
  end

  def test_scenario_chunks_reassemble_to_the_input
    input = "GET / HTTP/1.1\r\n\r\n"
    scenario = RackProof::Scenario.new(id: "s", input: input, splits: [5, 5, 0, 99, 3])

    assert_equal [3, 5], scenario.splits
    assert_equal ["GET", " /", " HTTP/1.1\r\n\r\n"], scenario.chunks
    assert_equal input, scenario.chunks.join
  end

  def test_responses_are_parsed_with_their_framing
    parser = RackProof::ResponseParser
    two = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 204 No\r\n\r\n"
    first, at = parser.parse(two, 0, head: false, closed: true)
    second, = parser.parse(two, at, head: false, closed: true)

    assert_equal [200, "ok"], [first.status, first.body]
    assert_equal 204, second.status
    chunked, = parser.parse("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", 0,
                            head: false, closed: false)
    assert_equal "hello", chunked.body
    interim, = parser.parse("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n", 0,
                            head: false, closed: false)
    assert_equal [200, [100]], [interim.status, interim.interim.map(&:status)]
    assert parser.parse("garbage\r\n\r\n", 0, head: false, closed: true).first.malformed
    head, = parser.parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", 0, head: true, closed: false)
    assert head.complete
    assert_equal 2, parser.count(two, [false, false])
    refute parser.parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", 0, head: false, closed: false).first.complete
  end

  def test_response_parser_validates_chunked_framing_strictly
    parser = RackProof::ResponseParser
    head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
    second = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

    # Valid extensions and trailers still parse cleanly.
    ext, at = parser.parse("#{head}5;ext=1\r\nhello\r\n0 ; last=yes\r\nX-T: v\r\n\r\n#{second}", 0,
                           head: false, closed: false)
    assert ext.complete
    assert_nil ext.malformed
    assert_equal "hello", ext.body
    nxt, = parser.parse("#{head}5;ext=1\r\nhello\r\n0 ; last=yes\r\nX-T: v\r\n\r\n#{second}", at,
                        head: false, closed: false)
    assert_equal "hi", nxt.body

    # Trailing junk, leading space, signs, or bare LF on chunk-size lines are malformed,
    # even when the connection is closed or another response follows.
    [
      "5 garbage\r\nhello\r\n0\r\n\r\n",
      "5x\r\nhello\r\n0\r\n\r\n",
      "5 \r\nhello\r\n0\r\n\r\n",
      " 5\r\nhello\r\n0\r\n\r\n",
      "+5\r\nhello\r\n0\r\n\r\n",
      "5\nhello\r\n0\r\n\r\n",
      "5\nhello\n0\n\n"
    ].each do |bad_chunk|
      raw = "#{head}#{bad_chunk}#{second}"
      res, pos = parser.parse(raw, 0, head: false, closed: true)
      refute res.complete, "expected #{bad_chunk.inspect} not to be complete"
      assert res.malformed, "expected #{bad_chunk.inspect} to be malformed"
      assert_equal raw.bytesize, pos
      assert_equal 0, parser.count(raw, [false, false])
    end

    # Missing or invalid CRLF after chunk data is malformed.
    [
      "5\r\nhelloXX0\r\n\r\n",
      "5\r\nhello\n0\r\n\r\n",
      "5\r\nhello\r0\r\n\r\n",
      "5\r\nhelloX"
    ].each do |bad_term|
      raw = "#{head}#{bad_term}"
      res, pos = parser.parse(raw, 0, head: false, closed: true)
      refute res.complete, "expected #{bad_term.inspect} not to be complete"
      assert res.malformed, "expected #{bad_term.inspect} to be malformed"
      assert_equal raw.bytesize, pos
    end

    # Bare LF in chunked trailers is malformed and never mis-splits pipelined responses.
    [
      "5\r\nhello\r\n0\r\nX-A: 1\n\n",
      "5\r\nhello\r\n0\r\nX-A: 1\nX-B: 2\r\n\r\n",
      "5\r\nhello\r\n0\r\n\n#{second}"
    ].each do |bad_trailer|
      raw = "#{head}#{bad_trailer}"
      res, pos = parser.parse(raw, 0, head: false, closed: true)
      refute res.complete, "expected #{bad_trailer.inspect} not to be complete"
      assert res.malformed, "expected #{bad_trailer.inspect} to be malformed"
      assert_equal raw.bytesize, pos
    end

    # Truncated chunked bodies are incomplete (not complete, not malformed), even when closed.
    ["5\r\nhel", "5\r\nhello", "5\r\nhello\r", "5\r\nhello\r\n0\r\n\r"].each do |trunc|
      res, = parser.parse("#{head}#{trunc}", 0, head: false, closed: true)
      refute res.complete, "expected truncated #{trunc.inspect} not to be complete"
      assert_nil res.malformed, "expected truncated #{trunc.inspect} not to be malformed"
    end

    # Duplicate chunked coding in Transfer-Encoding is malformed.
    dup_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n#{second}"
    res, pos = parser.parse(dup_te, 0, head: false, closed: true)
    refute res.complete
    assert res.malformed
    assert_equal dup_te.bytesize, pos
  end

  def test_response_parser_rejects_malformed_content_length_and_bare_line_breaks
    parser = RackProof::ResponseParser
    second = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

    # Valid SP/HTAB OWS around Content-Length is accepted.
    first_with_ows = "HTTP/1.1 200 OK\r\nContent-Length: \t 2 \t\r\n\r\nok"
    ok, at = parser.parse("#{first_with_ows}#{second}", 0, head: false, closed: false)
    assert ok.complete
    assert_nil ok.malformed
    assert_equal "ok", ok.body
    assert_equal first_with_ows.bytesize, at
    assert_equal 2, parser.count("#{first_with_ows}#{second}", [false, false])

    # Malformed Content-Length values (signs, non-OWS whitespace, embedded spaces,
    # empty, comma-separated, conflicting values) are malformed and never mis-split pipelines.
    [
      "HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: -2\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: 2 0\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: \v2\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: 2\x00\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: \r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 02\r\n\r\nok#{second}"
    ].each do |raw|
      res, pos = parser.parse(raw, 0, head: false, closed: true)
      refute res.complete, "expected #{raw.inspect} not to be complete"
      assert res.malformed, "expected #{raw.inspect} to be malformed"
      assert_equal raw.bytesize, pos
      assert_equal 0, parser.count(raw, [false, false])
    end

    # Bare LF / bare CR response heads and invalid field names are malformed and never mis-split.
    [
      "HTTP/1.1 200 OK\nContent-Length: 2\n\nok",
      "HTTP/1.1 200 OK\nContent-Length: 2\n\nok#{second}",
      "HTTP/1.1 200 OK\r\nX-A: 1\nContent-Length: 2\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nX-A: 1\rContent-Length: 2\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\rX-A: 1",
      "HTTP/1.1 200 OK\r\nContent-Length : 2\r\n\r\nok#{second}",
      "HTTP/1.1 200 OK\r\nX-A: 1\r\n folded\r\n\r\n#{second}"
    ].each do |raw|
      res, pos = parser.parse(raw, 0, head: false, closed: false)
      refute res.complete, "expected #{raw.inspect} not to be complete"
      assert res.malformed, "expected #{raw.inspect} to be malformed"
      assert_equal raw.bytesize, pos
      assert_equal 0, parser.count(raw, [false, false])
    end

    # An incomplete head split mid-CRLF is incomplete, not malformed.
    partial, = parser.parse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r", 0, head: false, closed: false)
    refute partial.complete
    assert_nil partial.malformed

    # Empty Transfer-Encoding header does not fall through to Content-Length framing.
    empty_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: \r\nContent-Length: 2\r\n\r\nok#{second}"
    res, pos = parser.parse(empty_te, 0, head: false, closed: false)
    refute res.complete
    assert_equal empty_te.bytesize, pos

    # Malformed chunked / bare-LF responses are still passed to Lean judgeResponse.
    good = record(GOOD_ENV)
    bad_chunked = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: application/json\r\n" \
                  "transfer-encoding: chunked\r\n\r\n#{good.bytesize.to_s(16)} garbage\r\n#{good}\r\n0\r\n\r\n"
    assert_includes check_written(REQUEST, bad_chunked, [good]), "HTTP-RESPONSE-SYNTAX"
  end

  def test_steps_concatenate_into_the_input
    scenario = RackProof::Scenario.new(id: "s", steps: [{ parts: [["GET / HTTP/1.1\r\n", 0], ["\r\n", 0]],
                                                          wait_for_response: true },
                                                        { parts: [["x", 0]], wait_for_response: false }])

    assert_equal "GET / HTTP/1.1\r\n\r\nx", scenario.input
    assert_equal 2, scenario.plan.length
  end

  def result(scenario, failures)
    verdict = oracle.judge(scenario.input)
    RackProof::Result.new(scenario: scenario, verdict: verdict, status: failures.empty? ? :pass : :fail,
                          failures: failures, recommendations: [])
  end

  def finding(requirement)
    RackProof::Finding.new(requirement: requirement, message: "m", expected: "e", observed: "o")
  end

  def test_baseline_distinguishes_known_from_new_failures
    known = RackProof::Scenario.new(id: "known", input: "GET / HTTP/1.1\r\n\r\n")
    fresh = RackProof::Scenario.new(id: "fresh", input: "GET /x HTTP/1.1\r\n\r\n")
    Tempfile.create("baseline") do |file|
      RackProof::Baseline.write(file.path, server: "s", results: [result(known, [finding("HTTP-HOST-MISSING")])])
      baseline = RackProof::Baseline.load(file.path)

      assert_equal 1, baseline.size
      results = [result(known, [finding("HTTP-HOST-MISSING")])]
      assert_predicate report(results, baseline), :pass?
      results << result(fresh, [finding("HTTP-HOST-MISSING")])
      refute_predicate report(results, baseline), :pass?
      other = [result(known, [finding("HTTP-HOST-MISSING"), finding("RACK-ENV-PATH-INFO")])]
      refute_predicate report(other, baseline), :pass?
    end
  end

  def report(results, baseline = nil)
    RackProof::Report.new(results: results, requirements: oracle.requirements, server: "s", baseline: baseline)
  end

  def test_unsupported_scenarios_are_never_counted_as_passing
    scenario = RackProof::Scenario.new(id: "u", input: "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    verdict = RackProof::Oracle::Verdict.from("verdict" => "unsupported", "reason" => "test")
    unsupported = RackProof::Result.new(scenario: scenario, verdict: verdict, status: :unsupported,
                                        failures: [], recommendations: [])
    summary = report([unsupported])

    assert_empty summary.passed
    assert_equal 1, summary.unsupported.length
    assert_match(/passed\s+0/, summary.to_text)
    assert_match(/not counted as passing/, summary.to_text)
    assert_equal 0, JSON.parse(summary.to_json).dig("counts", "passed")
  end

  def test_report_separates_the_three_categories
    scenario = RackProof::Scenario.new(id: "f", input: "GET / HTTP/1.1\r\n\r\n")
    categories = report([result(scenario, [finding("SEC-TARGET-CONTROL-OCTET")])]).categories

    assert_equal({ new: 1, known: 0 }, categories.fetch(:security))
    assert_equal({ new: 0, known: 0 }, categories.fetch(:http))
    assert_equal({ new: 0, known: 0 }, categories.fetch(:rack))
  end

  def test_shrinker_minimizes_a_failure_and_keeps_its_requirement
    server = RackProof::Server.new(RackProof::Adapters.fetch("toy:no-host-check")).start
    harness = RackProof::Harness.new(oracle: oracle, server: server)
    input = crlf("GET /some/long/path?with=query HTTP/1.1\nAccept: text/html\nX-One: 1\nX-Two: 2\n\n")
    failing = harness.run_one(RackProof::Scenario.new(id: "big", input: input, splits: [3, 30]))
    shrunk = RackProof::Shrinker.new(harness).shrink(failing)

    assert_predicate failing, :fail?
    assert_predicate shrunk, :fail?
    assert_includes shrunk.failures.map(&:requirement), "HTTP-HOST-MISSING"
    assert_operator shrunk.scenario.input.bytesize, :<=, "GET / HTTP/1.1\r\n\r\n".bytesize
    assert_empty shrunk.scenario.splits
  ensure
    server&.stop
  end

  def test_shrinker_preserves_respond_and_drops_steps
    server = RackProof::Server.new(RackProof::Adapters.fetch("toy:length-in-204")).start
    harness = RackProof::Harness.new(oracle: oracle, server: server)
    respond = RackProof::Response.new(status: 204, headers: [], body: "")
    steps = [RackProof::Step.new(parts: [["DELETE /item HTTP/1.1\r\nHost: example.com\r\nX-One: 1\r\n\r\n".b, 0]],
                                 wait_for_response: false)]
    failing = harness.run_one(RackProof::Scenario.new(id: "stepped-204", steps: steps, respond: respond))
    shrunk = RackProof::Shrinker.new(harness).shrink(failing)

    assert_predicate failing, :fail?
    assert_predicate shrunk, :fail?
    assert_includes shrunk.failures.map(&:requirement), "HTTP-NO-CONTENT-STATUS"
    assert_equal respond, shrunk.scenario.respond
    assert_nil shrunk.scenario.steps
    assert_operator shrunk.scenario.input.bytesize, :<, failing.scenario.input.bytesize
  ensure
    server&.stop
  end

  def cli(*argv)
    out = StringIO.new
    err = StringIO.new
    [RackProof::CLI.new(argv, out: out, err: err).run, out.string, err.string]
  end

  def test_cli_exit_status
    require "rack_proof/cli"
    hex = RackProof::Bytes.hex("GET / HTTP/1.1\r\nHost: h\r\n\r\n")
    missing_host = RackProof::Bytes.hex("GET / HTTP/1.1\r\n\r\n")

    assert_equal 0, cli("run", "--server", "toy", "--input-hex", hex).first
    status, out, = cli("run", "--server", "toy:no-host-check", "--input-hex", missing_host)
    assert_equal 1, status
    assert_match(/HTTP-HOST-MISSING/, out)
    assert_match(/reproduce: bundle exec rack-proof run --server toy:no-host-check --input-hex #{missing_host}/, out)
    assert_equal 2, cli("run", "--server", "nonesuch").first
    assert_equal 2, cli("bogus").first
    assert_equal 0, cli("requirements").first
  end

  def test_toy_server_starts_dynamically_under_concurrent_parallel_starts
    servers = Array.new(8) do
      Thread.new { RackProof::Server.new(RackProof::Adapters.fetch("toy")).start }
    end.map(&:value)

    ports = servers.map(&:port)
    assert(ports.all? { |p| p.is_a?(Integer) && p.positive? }, "expected positive integer ports, got #{ports.inspect}")
    assert_equal ports.uniq.length, ports.length, "expected distinct ports, got #{ports.inspect}"

    servers.each do |server|
      raw = Socket.tcp(server.host, server.port, connect_timeout: 2) do |sock|
        sock.write("GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
        sock.read
      end
      assert_match(/\AHTTP\/1\.1 200 /, raw)
    end
  ensure
    servers&.each { |s| s&.stop }
  end

  def test_reserve_port_skips_ports_held_by_an_active_lockfile
    adapter = RackProof::Adapters.fetch("toy")
    server = RackProof::Server.new(adapter)
    first_port = server.send(:free_port)
    second_port = server.send(:free_port)
    second_port = server.send(:free_port) while second_port == first_port

    lock_path = server.send(:port_lock_path, first_port)
    held = File.open(lock_path, File::RDWR | File::CREAT, 0o600)
    assert held.flock(File::LOCK_EX | File::LOCK_NB), "expected test to lock #{lock_path}"

    candidates = [first_port, second_port]
    server.define_singleton_method(:free_port) { candidates.shift || super() }

    reserved_port, reserved_lock = server.send(:reserve_port)
    assert_equal second_port, reserved_port
    refute_nil reserved_lock
    refute File.open(server.send(:port_lock_path, second_port), File::RDWR | File::CREAT, 0o600)
               .then { |f| f.flock(File::LOCK_EX | File::LOCK_NB).tap { f.close } },
           "expected reserved port lockfile to be exclusively locked"
  ensure
    if reserved_lock
      server.instance_variable_set(:@port_lock, reserved_lock)
      server.send(:release_port_lock)
    end
    if held
      FileUtils.rm_f(lock_path)
      held.flock(File::LOCK_UN) rescue nil
      held.close unless held.closed?
    end
  end

  def test_non_dynamic_server_retries_on_address_already_in_use
    attempts = 0
    flaky_adapter = Object.new
    flaky_adapter.define_singleton_method(:name) { "flaky-test-adapter" }
    flaky_adapter.define_singleton_method(:env) { {} }
    flaky_adapter.define_singleton_method(:command) do |port:, rackup:|
      _ = rackup
      attempts += 1
      if attempts == 1
        [RbConfig.ruby, "-e", 'warn "Errno::EADDRINUSE: Address already in use - bind(2)"; exit 1']
      else
        [RbConfig.ruby, File.expand_path("../lib/rack_proof/toy_server.rb", __dir__), "--port", port.to_s]
      end
    end

    server = RackProof::Server.new(flaky_adapter).start
    assert_equal 2, attempts
    assert_operator server.port, :>, 0

    lock_path = server.send(:port_lock_path, server.port)
    assert File.exist?(lock_path), "expected port lockfile to exist while server is running"

    raw = Socket.tcp(server.host, server.port, connect_timeout: 2) do |sock|
      sock.write("GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n")
      sock.read
    end
    assert_match(/\AHTTP\/1\.1 200 /, raw)

    server.stop
    refute File.exist?(lock_path), "expected port lockfile to be cleaned up on stop"
  ensure
    server&.stop
  end

  def invoke_probe(env, respond:)
    Dir.mktmpdir do |dir|
      log_path = File.join(dir, "log.jsonl")
      respond_path = File.join(dir, "respond.json")
      File.write(log_path, "")
      File.write(respond_path, JSON.generate(respond.to_h_for_app))
      app = RackProof::ProbeApp.new(log_path, respond_path)
      tuple = app.call(env)
      yield tuple if block_given?
      lines = File.read(log_path).lines(chomp: true).map { |l| JSON.parse(l) }
      primary = lines.reject { |r| r.key?("late") }.first
      facts = primary.fetch("facts").transform_values { |v| RackProof::Bytes.unhex(v) }
      lines.select { |r| r["late"] == primary["id"] }.each do |late|
        late.fetch("facts").each { |k, v| facts[k] = RackProof::Bytes.unhex(v) }
      end
      [tuple, primary, facts, log_path]
    end
  end

  def base_probe_env(overrides = {})
    {
      "REQUEST_METHOD" => "GET",
      "SCRIPT_NAME" => "",
      "PATH_INFO" => "/",
      "QUERY_STRING" => "",
      "SERVER_NAME" => "example.com",
      "SERVER_PORT" => "8080",
      "SERVER_PROTOCOL" => "HTTP/1.1",
      "HTTP_HOST" => "example.com",
      "rack.url_scheme" => "http",
      "rack.input" => StringIO.new("".b),
      "rack.errors" => StringIO.new
    }.merge(overrides)
  end

  def test_probe_app_checks_full_and_partial_hijack_independently
    # Full hijack only: rack.hijack is callable, rack.hijack? is absent.
    hijacked_io = StringIO.new("".b)
    full_only_env = base_probe_env("rack.hijack" => -> { hijacked_io })
    _, _, full_facts = invoke_probe(full_only_env, respond: RackProof::Response.new(
      status: 200, headers: [%w[content-type text/plain]], body: "hijacked", body_kind: "hijack_full"
    ))
    assert_equal "full", full_facts["hijack"]
    assert_includes hijacked_io.string, "HTTP/1.1 200 Hijacked\r\n"
    assert_includes hijacked_io.string, "\r\n\r\nhijacked"

    tuple, _, partial_on_full_facts = invoke_probe(base_probe_env("rack.hijack" => -> { StringIO.new("".b) }),
                                                   respond: RackProof::Response.new(
                                                     status: 200, headers: [%w[content-type text/plain]],
                                                     body: "fallback", body_kind: "hijack_partial"
                                                   ))
    assert_equal "unsupported", partial_on_full_facts["hijack"]
    refute tuple[1].key?("rack.hijack"), "must not set rack.hijack response header when rack.hijack? is not truthy"
    assert_equal ["fallback"], tuple[2]

    # Partial hijack only: rack.hijack? is true, rack.hijack is absent.
    out = StringIO.new("".b)
    tuple, _, partial_facts = invoke_probe(base_probe_env("rack.hijack?" => true),
                                           respond: RackProof::Response.new(
                                             status: 200, headers: [%w[content-type text/plain]],
                                             body: "streamed", body_kind: "hijack_partial"
                                           )) do |t|
      assert_respond_to t[1]["rack.hijack"], :call
      t[1]["rack.hijack"].call(out)
    end
    assert_equal "partial", partial_facts["hijack"]
    assert_equal "streamed", out.string

    tuple, _, full_on_partial_facts = invoke_probe(base_probe_env("rack.hijack?" => true),
                                                   respond: RackProof::Response.new(
                                                     status: 200, headers: [%w[content-type text/plain]],
                                                     body: "fallback", body_kind: "hijack_full"
                                                   ))
    assert_equal "unsupported", full_on_partial_facts["hijack"]
    assert_equal ["fallback"], tuple[2]
  end

  def test_full_only_and_partial_only_hijack_servers_conform_end_to_end
    hijack_scenarios = AUTHORED.select { |s| %w[rack/hijack-full rack/hijack-partial].include?(s.id) }
    assert_equal 2, hijack_scenarios.length

    {
      "full-only" => 'class FullOnly < RackProof::ToyServer; def handle(c, h); @only = :full; super; end; end',
      "partial-only" => 'class PartialOnly < RackProof::ToyServer; def handle(c, h); @only = :partial; super; end; end'
    }.each do |mode, _unused|
      script = <<~RUBY
        require "rack_proof/toy_server"
        class FilteredToy < RackProof::ToyServer
          def handle(client, head)
            orig_app = @app
            @app = lambda do |env|
              env.delete(#{mode == "full-only" ? '"rack.hijack?"' : '"rack.hijack"'})
              orig_app.call(env)
            end
            super
          ensure
            @app = orig_app
          end
        end
        FilteredToy.new(port: ARGV[0].to_i).run
      RUBY

      adapter = Object.new
      adapter.define_singleton_method(:name) { "toy-#{mode}" }
      adapter.define_singleton_method(:env) { {} }
      adapter.define_singleton_method(:dynamic_port?) { true }
      adapter.define_singleton_method(:command) do |port:, rackup:|
        _ = rackup
        [RbConfig.ruby, "-I#{File.expand_path("../lib", __dir__)}", "-e", script, port.to_s]
      end

      server = RackProof::Server.new(adapter).start
      begin
        harness = RackProof::Harness.new(oracle: oracle, server: server)
        results = harness.run(hijack_scenarios)
        assert_empty results.select(&:fail?), "#{mode}: #{describe_failures(results)}"
        assert_equal 2, results.count(&:pass?)
      ensure
        server.stop
      end
    end
  end

  def test_early_hints_payload_verification
    respond = RackProof::Response.new(
      status: 200,
      headers: [%w[content-type text/html], ["link", "</style.css>; rel=preload; as=style"]],
      body: "ok",
      early_hints: [[["link", "</style.css>; rel=preload; as=style"]]]
    )
    rec = record(GOOD_ENV)
    final = response(200, "ok", "content-type" => "text/html", "link" => "</style.css>; rel=preload; as=style")

    # 103 carrying the hinted Link passes.
    good_103 = "HTTP/1.1 103 Early Hints\r\nlink: </style.css>; rel=preload; as=style\r\n\r\n#{final}"
    assert_empty check(REQUEST, good_103, [rec], respond: respond)

    # No 103 at all (server omits rack.early_hints or skips 103) also passes.
    assert_empty check(REQUEST, final, [rec], respond: respond)

    # 103 dropping the hinted Link fails under RACK-EARLY-HINTS-PAYLOAD.
    empty_103 = "HTTP/1.1 103 Early Hints\r\n\r\n#{final}"
    assert_equal ["RACK-EARLY-HINTS-PAYLOAD"], check(REQUEST, empty_103, [rec], respond: respond).map(&:requirement)

    # 103 with corrupted value fails under RACK-EARLY-HINTS-PAYLOAD.
    wrong_103 = "HTTP/1.1 103 Early Hints\r\nlink: </wrong.css>; rel=preload\r\n\r\n#{final}"
    assert_equal ["RACK-EARLY-HINTS-PAYLOAD"], check(REQUEST, wrong_103, [rec], respond: respond).map(&:requirement)

    # Two early_hints calls: both 103s verified.
    twice = RackProof::Response.new(
      status: 200,
      headers: [%w[content-type text/html]],
      body: "ok",
      early_hints: [[["link", "</a.css>; rel=preload"]], [["link", "</b.js>; rel=preload"]]]
    )
    final_plain = response(200, "ok", "content-type" => "text/html")
    two_good = "HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n" \
               "HTTP/1.1 103 Early Hints\r\nlink: </b.js>; rel=preload\r\n\r\n#{final_plain}"
    assert_empty check(REQUEST, two_good, [rec], respond: twice)
    second_missing = "HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n" \
                     "HTTP/1.1 103 Early Hints\r\n\r\n#{final_plain}"
    assert_equal ["RACK-EARLY-HINTS-PAYLOAD"], check(REQUEST, second_missing, [rec], respond: twice).map(&:requirement)
  end

  def test_multi_value_array_response_headers_accept_separate_lines_or_comma_joined
    respond = RackProof::Response.new(
      status: 200,
      headers: [%w[content-type text/plain], %w[x-multi one], %w[x-multi two], %w[cache-control no-cache], %w[cache-control no-store]],
      body: "ok"
    )
    rec = record(GOOD_ENV)
    date = Time.now.httpdate

    # Separate field lines pass (including judge_response).
    separate = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: text/plain\r\n" \
               "x-multi: one\r\nx-multi: two\r\ncache-control: no-cache\r\ncache-control: no-store\r\n" \
               "content-length: 2\r\n\r\nok"
    assert_empty check_written(REQUEST, separate, [rec], respond: respond)

    # Comma-joined values (RFC 9110 §5.3) also pass (including judge_response).
    joined = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: text/plain\r\n" \
             "x-multi: one, two\r\ncache-control: no-cache,no-store\r\n" \
             "content-length: 2\r\n\r\nok"
    assert_empty check_written(REQUEST, joined, [rec], respond: respond)

    # Dropping one element fails under RACK-RESPONSE-ARRAY-HEADERS.
    dropped = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: text/plain\r\n" \
              "x-multi: two\r\ncache-control: no-cache, no-store\r\n" \
              "content-length: 2\r\n\r\nok"
    assert_equal ["RACK-RESPONSE-ARRAY-HEADERS"], check(REQUEST, dropped, [rec], respond: respond).map(&:requirement)

    # Ruby Array#to_s serialization bug fails under RACK-RESPONSE-ARRAY-HEADERS.
    array_to_s = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: text/plain\r\n" \
                 "x-multi: [\"one\", \"two\"]\r\ncache-control: no-cache, no-store\r\n" \
                 "content-length: 2\r\n\r\nok"
    assert_includes check(REQUEST, array_to_s, [rec], respond: respond).map(&:requirement), "RACK-RESPONSE-ARRAY-HEADERS"

    # Set-Cookie remains non-joinable.
    cookie_respond = RackProof::Response.new(
      status: 200,
      headers: [%w[content-type text/plain], %w[set-cookie a=1], %w[set-cookie b=2]],
      body: "ok"
    )
    folded_cookie = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: text/plain\r\n" \
                    "set-cookie: a=1, b=2\r\ncontent-length: 2\r\n\r\nok"
    refute_empty check(REQUEST, folded_cookie, [rec], respond: cookie_respond)
  end

  def test_response_finished_lifo_and_exception_path
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", response_finished: true)
    ok_resp = response(200, "ok", "content-type" => "text/plain")

    lifo = record(GOOD_ENV, facts: GOOD_FACTS.merge(
      "response_finished.calls" => "2", "response_finished.args" => "4,4",
      "response_finished.error" => "nil,nil", "response_finished.order" => "second,first"
    ))
    assert_empty check(REQUEST, ok_resp, [lifo], respond: respond)

    fifo = record(GOOD_ENV, facts: GOOD_FACTS.merge(
      "response_finished.calls" => "2", "response_finished.args" => "4,4",
      "response_finished.error" => "nil,nil", "response_finished.order" => "first,second"
    ))
    assert_equal ["RACK-RESPONSE-FINISHED-ORDER"], check(REQUEST, ok_resp, [fifo], respond: respond).map(&:requirement)

    # Server that does not offer rack.response_finished at all still passes.
    assert_empty check(REQUEST, ok_resp, [record(GOOD_ENV)], respond: respond)

    # Exception path: expects 5xx and Exception argument in LIFO order.
    err_respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok",
                                          response_finished: true, raise_error: true)
    err_resp = "HTTP/1.1 500 Internal Server Error\r\ndate: #{Time.now.httpdate}\r\n" \
               "content-type: text/plain\r\ncontent-length: 5\r\nconnection: close\r\n\r\nerror"
    err_ok = record(GOOD_ENV, facts: GOOD_FACTS.merge(
      "response_finished.calls" => "2", "response_finished.args" => "4,4",
      "response_finished.error" => "exception,exception", "response_finished.order" => "second,first"
    ))
    assert_empty check_written(REQUEST, err_resp, [err_ok], respond: err_respond)

    err_missing = record(GOOD_ENV, facts: GOOD_FACTS.merge("response_finished.calls" => "0"))
    assert_equal ["RACK-RESPONSE-FINISHED-ERROR"], check(REQUEST, err_resp, [err_missing], respond: err_respond).map(&:requirement)

    err_nil_arg = record(GOOD_ENV, facts: GOOD_FACTS.merge(
      "response_finished.calls" => "2", "response_finished.args" => "4,4",
      "response_finished.error" => "nil,nil", "response_finished.order" => "second,first"
    ))
    assert_equal ["RACK-RESPONSE-FINISHED-ERROR"], check(REQUEST, err_resp, [err_nil_arg], respond: err_respond).map(&:requirement)
  end

  def test_to_path_and_errors_write_and_input_modes
    to_path_respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "file data", body_kind: "to_path")
    ok_file = response(200, "file data", "content-type" => "text/plain")
    assert_empty check(REQUEST, ok_file, [record(GOOD_ENV, facts: GOOD_FACTS.merge("body.calls" => "to_path,close"))], respond: to_path_respond)
    assert_empty check(REQUEST, ok_file, [record(GOOD_ENV, facts: GOOD_FACTS.merge("body.calls" => "each,close"))], respond: to_path_respond)
    assert_includes check(REQUEST, ok_file, [record(GOOD_ENV, facts: GOOD_FACTS.merge("body.calls" => "to_path"))], respond: to_path_respond).map(&:requirement),
                    "RACK-BODY-TO-PATH"
    assert_includes check(REQUEST, response(200, "/tmp/path", "content-type" => "text/plain"),
                          [record(GOOD_ENV, facts: GOOD_FACTS.merge("body.calls" => "to_path,close"))], respond: to_path_respond).map(&:requirement),
                    "RACK-BODY-TO-PATH"

    errors_respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok", write_errors: true)
    _, _, err_facts = invoke_probe(base_probe_env, respond: errors_respond)
    assert_equal "ok", err_facts["rack.errors.write"]
    _, _, bad_err_facts = invoke_probe(base_probe_env("rack.errors" => RackProof::ToyServer::BrokenErrorStream.new),
                                       respond: errors_respond)
    assert_equal "raised IOError", bad_err_facts["rack.errors.write"]

    # rack.input modes
    _, primary, len_facts = invoke_probe(base_probe_env("rack.input" => StringIO.new("hello world!".b)),
                                         respond: RackProof::Response.new(input_mode: "read_length"))
    assert_equal "hello world!", RackProof::Bytes.unhex(primary["body"])
    assert_equal "ok", len_facts["rack.input.read_length"]
    assert_equal "ok", len_facts["rack.input.read_buffer"]

    _, primary, gets_facts = invoke_probe(base_probe_env("rack.input" => StringIO.new("a\nb\r\nc".b)),
                                          respond: RackProof::Response.new(input_mode: "gets"))
    assert_equal "a\nb\r\nc", RackProof::Bytes.unhex(primary["body"])
    assert_equal "ok:3", gets_facts["rack.input.gets"]

    _, primary, each_facts = invoke_probe(base_probe_env("rack.input" => StringIO.new("xy".b)),
                                          respond: RackProof::Response.new(input_mode: "each"))
    assert_equal "xy", RackProof::Bytes.unhex(primary["body"])
    assert_equal "ok", each_facts["rack.input.each"]

    _, _, close_facts = invoke_probe(base_probe_env("rack.input" => StringIO.new("xy".b)),
                                     respond: RackProof::Response.new(input_mode: "close", reads_body: false))
    assert_equal "ok", close_facts["rack.input.close"]
  end

  def test_te_negotiation_checks_advertised_transfer_codings
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok")
    chunked = lambda do |te_header|
      "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\n" \
        "transfer-encoding: #{te_header}\r\n\r\n2\r\nok\r\n0\r\n\r\n"
    end
    check_te = lambda do |req, raw, env_extra = {}|
      input = crlf(req)
      rec = record(GOOD_ENV.merge(env_extra))
      verdict = oracle.judge(input, respond: respond)
      c = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must },
                                 input: input, respond: respond, judge_response: oracle.method(:check_response))
      c.check(verdict, exchange(raw, closed: true), [rec]).first.map(&:requirement)
    end

    assert_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\n\n", chunked.call("gzip, chunked")),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    assert_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\nConnection: TE\nTE: trailers\n\n",
                                  chunked.call("gzip, chunked"), "HTTP_CONNECTION" => "TE", "HTTP_TE" => "trailers"),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    assert_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\nConnection: TE\nTE: gzip;q=0\n\n",
                                  chunked.call("gzip, chunked"), "HTTP_CONNECTION" => "TE", "HTTP_TE" => "gzip;q=0"),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    assert_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\nConnection: TE\nTE: gzip;q=0.000\n\n",
                                  chunked.call("gzip, chunked"), "HTTP_CONNECTION" => "TE", "HTTP_TE" => "gzip;q=0.000"),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    refute_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\nConnection: TE\nTE: gzip;q=0.0000\n\n",
                                  chunked.call("gzip, chunked"), "HTTP_CONNECTION" => "TE", "HTTP_TE" => "gzip;q=0.0000"),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    refute_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\nConnection: TE\nTE: gzip;foo=\"a;q=0\"\n\n",
                                  chunked.call("gzip, chunked"), "HTTP_CONNECTION" => "TE", "HTTP_TE" => 'gzip;foo="a;q=0"'),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    refute_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\nConnection: TE\nTE: gzip;q=0.5\n\n",
                                  chunked.call("gzip, chunked"), "HTTP_CONNECTION" => "TE", "HTTP_TE" => "gzip;q=0.5"),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    refute_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\nConnection: TE\nTE: gzip\n\n",
                                  chunked.call("x-gzip, chunked"), "HTTP_CONNECTION" => "TE", "HTTP_TE" => "gzip"),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    refute_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\n\n", chunked.call("chunked")),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
    with_te = dated(response(200, "ok", "content-type" => "text/plain", "te" => "trailers"))
    assert_includes check_te.call("GET /p?q HTTP/1.1\nHost: h\n\n", with_te), "HTTP-RESPONSE-ROLE-ELEMENTS"
  end

  def test_expect_continue_verifies_100_or_early_final_response
    head = "POST /p?q HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n"
    input = head + "hello"
    env = GOOD_ENV.merge("REQUEST_METHOD" => "POST", "CONTENT_LENGTH" => "5", "HTTP_EXPECT" => "100-continue")
    rec_with_body = record(env, "hello")
    rec_no_body = record(env, "")
    verdict = oracle.judge(input)

    run_wait = lambda do |raw, wait_bytes, records: [rec_with_body], closed: true, respond: nil|
      v = respond ? oracle.judge(input, respond: respond) : verdict
      ex = Exchange.new(raw: raw.b, closed: closed, timed_out: false, write_error: nil,
                        waits: [[head.bytesize, wait_bytes.b]])
      checker(input, respond: respond).check(v, ex, records).first.map(&:requirement)
    end

    ok_100 = "HTTP/1.1 100 Continue\r\n\r\n"
    assert_empty run_wait.call(ok_100 + response(200, rec_with_body), ok_100)
    assert_includes run_wait.call(response(200, rec_with_body), ""), "HTTP-EXPECT-CONTINUE"

    wrong_102 = "HTTP/1.1 102 Processing\r\n\r\n"
    assert_includes run_wait.call(wrong_102 + response(200, rec_with_body), wrong_102), "HTTP-EXPECT-CONTINUE"

    assert_includes run_wait.call(ok_100, ok_100, closed: false), "HTTP-EXPECT-CONTINUE"

    early_respond = RackProof::Response.new(status: 401,
                                            headers: [%w[www-authenticate Basic\ realm="x"], %w[content-type text/plain]],
                                            body: "denied", reads_body: false)
    early_401_close = response(401, "denied", "www-authenticate" => 'Basic realm="x"',
                                              "content-type" => "text/plain", "connection" => "close")
    assert_empty run_wait.call(early_401_close, early_401_close, records: [rec_no_body], closed: true, respond: early_respond)

    early_401_no_close = response(401, "denied", "www-authenticate" => 'Basic realm="x"',
                                                 "content-type" => "text/plain")
    assert_equal ["HTTP-CLOSE-ANNOUNCED"],
                 run_wait.call(early_401_no_close, early_401_no_close, records: [rec_no_body], closed: true, respond: early_respond)
  end

  def test_206_and_416_response_rules
    range_req = "GET /p?q HTTP/1.1\r\nHost: h\r\nRange: bytes=0-4\r\n\r\n"
    env = GOOD_ENV.merge("HTTP_RANGE" => "bytes=0-4")
    rec = record(env)
    check_resp = lambda do |req, raw, respond, records = [rec]|
      verdict = oracle.judge(req, respond: respond)
      c = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must },
                                 input: req, respond: respond, judge_response: oracle.method(:check_response))
      c.check(verdict, exchange(raw, closed: true), records).first.map(&:requirement)
    end

    r206_single = RackProof::Response.new(status: 206, headers: [%w[content-type text/plain], %w[content-range bytes\ 0-4/10]], body: "hello")
    assert_empty check_resp.call(range_req, dated(response(206, "hello", "content-type" => "text/plain", "content-range" => "bytes 0-4/10")), r206_single)

    multi_range_req = "GET /p?q HTTP/1.1\r\nHost: h\r\nRange: bytes=0-1, 3-4\r\n\r\n"
    multi_rec = record(GOOD_ENV.merge("HTTP_RANGE" => "bytes=0-1, 3-4"))
    r206_multi = RackProof::Response.new(status: 206, headers: [%w[content-type multipart/byteranges;\ boundary=B]], body: "--B--")
    assert_empty check_resp.call(multi_range_req, dated(response(206, "--B--", "content-type" => "multipart/byteranges; boundary=B")), r206_multi, [multi_rec])

    # RFC 9110 §15.3.7.2: multipart/byteranges must not be sent for a single-range request,
    # and must include a non-empty boundary parameter.
    assert_includes check_resp.call(range_req, dated(response(206, "--B--", "content-type" => "multipart/byteranges; boundary=B")), r206_multi),
                    "HTTP-RESPONSE-206-MULTIPART"
    r206_no_boundary = RackProof::Response.new(status: 206, headers: [%w[content-type multipart/byteranges]], body: "--B--")
    assert_includes check_resp.call(multi_range_req, dated(response(206, "--B--", "content-type" => "multipart/byteranges")), r206_no_boundary, [multi_rec]),
                    "HTTP-RESPONSE-206-MULTIPART"
    r206_empty_boundary = RackProof::Response.new(status: 206, headers: [%w[content-type multipart/byteranges;\ boundary=]], body: "--B--")
    assert_includes check_resp.call(multi_range_req, dated(response(206, "--B--", "content-type" => "multipart/byteranges; boundary=")), r206_empty_boundary, [multi_rec]),
                    "HTTP-RESPONSE-206-MULTIPART"

    r206_neither = RackProof::Response.new(status: 206, headers: [%w[content-type text/plain]], body: "hello")
    assert_includes check_resp.call(range_req, dated(response(206, "hello", "content-type" => "text/plain")), r206_neither),
                    "HTTP-RESPONSE-206-CONTENT-RANGE"

    r206_both = RackProof::Response.new(status: 206, headers: [%w[content-type multipart/byteranges;\ boundary=B], %w[content-range bytes\ 0-4/10]], body: "--B--")
    assert_includes check_resp.call(range_req, dated(response(206, "--B--", "content-type" => "multipart/byteranges; boundary=B", "content-range" => "bytes 0-4/10")), r206_both),
                    "HTTP-RESPONSE-206-CONTENT-RANGE"

    r416_ok = RackProof::Response.new(status: 416, headers: [%w[content-range bytes\ */10], %w[content-type text/plain]], body: "bad")
    assert_empty check_resp.call(range_req, dated(response(416, "bad", "content-range" => "bytes */10", "content-type" => "text/plain")), r416_ok)

    r416_missing = RackProof::Response.new(status: 416, headers: [%w[content-type text/plain]], body: "bad")
    assert_includes check_resp.call(range_req, dated(response(416, "bad", "content-type" => "text/plain")), r416_missing),
                    "HTTP-RESPONSE-416-CONTENT-RANGE"

    r416_bad_cr = RackProof::Response.new(status: 416, headers: [%w[content-range bytes\ 0-4/10], %w[content-type text/plain]], body: "bad")
    assert_includes check_resp.call(range_req, dated(response(416, "bad", "content-range" => "bytes 0-4/10", "content-type" => "text/plain")), r416_bad_cr),
                    "HTTP-RESPONSE-416-CONTENT-RANGE"
  end

  def test_server_generated_301_trace_and_408_rules
    bad_target = "GET /page#frag HTTP/1.1\r\nHost: h\r\n\r\n"
    own_301_no_loc = "HTTP/1.1 301 Moved Permanently\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\ncontent-length: 5\r\nconnection: close\r\n\r\nmoved"
    assert_includes check_written(bad_target, own_301_no_loc, []), "HTTP-RESPONSE-301-LOCATION"
    own_301_with_loc = own_301_no_loc.sub("\r\ncontent-type:", "\r\nlocation: /page\r\ncontent-type:")
    refute_includes check_written(bad_target, own_301_with_loc, []), "HTTP-RESPONSE-301-LOCATION"

    trace_req = "TRACE / HTTP/1.1\r\nHost: h\r\nCookie: secret=42\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n"
    good_trace = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: message/http\r\ncontent-length: 27\r\nconnection: close\r\n\r\nTRACE / HTTP/1.1\r\nHost: h\r\n"
    assert_empty check_written(trace_req, good_trace, [])
    bad_type_trace = good_trace.sub("message/http", "text/plain")
    assert_includes check_written(trace_req, bad_type_trace, []), "HTTP-TRACE-LOOPBACK"
    leaked_cookie_body = "TRACE / HTTP/1.1\r\nHost: h\r\nCookie: secret=42\r\n"
    leaked_trace = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: message/http\r\ncontent-length: #{leaked_cookie_body.bytesize}\r\nconnection: close\r\n\r\n#{leaked_cookie_body}"
    assert_includes check_written(trace_req, leaked_trace, []), "HTTP-TRACE-LOOPBACK"
    set_cookie_trace = good_trace.sub("\r\ncontent-length:", "\r\nset-cookie: a=1\r\ncontent-length:")
    assert_includes check_written(trace_req, set_cookie_trace, []), "HTTP-TRACE-LOOPBACK"

    incomplete_req = "GET / HTTP/1.1\r\nHost: h\r\n"
    good_408 = "HTTP/1.1 408 Request Timeout\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\ncontent-length: 7\r\nconnection: close\r\n\r\ntimeout"
    assert_empty check_written(incomplete_req, good_408, [], closed: true)
    assert_includes check_written(incomplete_req, good_408, [], closed: false), "HTTP-RESPONSE-408-CLOSE"
    no_close_408 = good_408.sub("connection: close\r\n", "")
    assert_includes check_written(incomplete_req, no_close_408, [], closed: true), "HTTP-RESPONSE-408-CLOSE"
  end

  GATED = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "first second",
                                  body_kind: "gated")

  def test_a_gate_that_was_not_released_is_a_finding
    answer = dated(response(200, "first second", "content-type" => "text/plain"))
    facts = GOOD_FACTS.merge("body.calls" => "each,close")

    assert_empty check(REQUEST, answer, [record(GOOD_ENV, facts: facts.merge("body.gate" => "released"))], respond: GATED)
    held = check(REQUEST, answer, [record(GOOD_ENV, facts: facts.merge("body.gate" => "timeout"))], respond: GATED)
    assert_equal ["SEC-STREAMING-NOT-BUFFERED"], held.map(&:requirement)
    assert_equal ["\"timeout\""], held.map(&:observed)
    # A server that never consumed the body did not deliver its parts either.
    assert_includes check(REQUEST, answer, [record(GOOD_ENV, facts: facts)], respond: GATED).map(&:requirement),
                    "SEC-STREAMING-NOT-BUFFERED"

    hinted = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "ok",
                                     early_hints: [[%w[link </a.css>]]], gate_hints: true)
    ok = dated(response(200, "ok", "content-type" => "text/plain"))
    assert_empty check(REQUEST, ok, [record(GOOD_ENV)], respond: hinted)
    assert_empty check(REQUEST, ok, [record(GOOD_ENV, facts: GOOD_FACTS.merge("early_hints.gate" => "released"))], respond: hinted)
    assert_equal ["SEC-STREAMING-NOT-BUFFERED"],
                 check(REQUEST, ok, [record(GOOD_ENV, facts: GOOD_FACTS.merge("early_hints.gate" => "timeout"))],
                       respond: hinted).map(&:requirement)
  end

  def test_the_gate_opens_only_when_the_first_part_has_arrived
    Dir.mktmpdir do |dir|
      gate = File.join(dir, "gate")
      keeper = RackProof::Harness.gate_keeper(gate, GATED)
      head = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n"

      keeper.call(head[0, 20])
      keeper.call(head)
      keeper.call("#{head}3\r\nfir")
      refute_path_exists gate
      keeper.call("#{head}3\r\nfir\r\n3\r\nst \r\n")
      assert_path_exists gate
      refute_path_exists "#{gate}.hints"
    end
  end

  def test_the_gate_stays_shut_for_a_response_collected_whole_only_until_it_arrives
    Dir.mktmpdir do |dir|
      gate = File.join(dir, "gate")
      keeper = RackProof::Harness.gate_keeper(gate, GATED)

      # The first part is there, however the rest is framed.
      keeper.call("HTTP/1.1 200 OK\r\ncontent-length: 12\r\n\r\nfirst second")
      assert_path_exists gate
    end
    Dir.mktmpdir do |dir|
      gate = File.join(dir, "gate")
      # Without a body of its own, the application answers with its record:
      # any content at all is its first part.
      keeper = RackProof::Harness.gate_keeper(gate, RackProof::Response.new(body_kind: "gated"))

      keeper.call("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n")
      refute_path_exists gate
      keeper.call("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\n{\"\r\n")
      assert_path_exists gate
    end
    Dir.mktmpdir do |dir|
      gate = File.join(dir, "gate")
      # A response to HEAD has no content to wait for.
      keeper = RackProof::Harness.gate_keeper(gate, GATED, head: true)

      keeper.call("HTTP/1.1 200 OK\r\ncontent-length: 12\r\n\r\n")
      refute_path_exists gate
    end
  end

  def test_the_hints_gate_opens_when_a_103_has_arrived
    Dir.mktmpdir do |dir|
      gate = File.join(dir, "gate")
      hinted = RackProof::Response.new(body: "ok", early_hints: [[%w[link </a.css>]]], gate_hints: true)
      keeper = RackProof::Harness.gate_keeper(gate, hinted)

      keeper.call("HTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\n")
      refute_path_exists "#{gate}.hints"
      keeper.call("HTTP/1.1 100 Continue\r\n\r\n")
      refute_path_exists "#{gate}.hints"
      keeper.call("HTTP/1.1 103 Early Hints\r\nlink: </a.css>\r\n\r\n")
      assert_path_exists "#{gate}.hints"
      refute_path_exists gate
    end
  end

  def test_the_client_reports_every_read
    server = TCPServer.new("127.0.0.1", 0)
    writer = Thread.new do
      client = server.accept
      client.readpartial(100)
      client.write("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\na\r\n")
      sleep 0.1
      client.write("1\r\nb\r\n0\r\n\r\n")
      client.close
    end
    seen = []
    step = RackProof::Step.new(parts: [["GET / HTTP/1.1\r\nHost: h\r\n\r\n".b, 0]])
    result = RackProof::Client.exchange("127.0.0.1", server.addr[1], [step],
                                        expect: RackProof::Client::Expectation.new(responses: 1, head: [false], close: false),
                                        timeout: 2, quiet: 0.1, on_read: ->(raw) { seen << raw.dup })
    writer.join

    assert_operator seen.length, :>=, 2
    assert_equal result.raw, seen.last
    assert(seen.each_cons(2).all? { |a, b| b.start_with?(a) })
  ensure
    server&.close
  end

  def test_a_gated_body_waits_for_the_gate_between_its_parts
    Dir.mktmpdir do |dir|
      gate = File.join(dir, "gate")
      late = {}
      body = RackProof::ProbeApp::GatedBody.new("first second".b, ->(more) { late.merge!(more) },
                                                 RackProof::ProbeApp::Gate.new(gate))
      parts = []
      body.each do |part|
        parts << part
        File.write(gate, "") if parts.length == 1
      end
      body.close

      assert_equal ["first ", "second"], parts
      assert_equal "released", late["body.gate"]
      assert_equal "each,close", late["body.calls"]
    end
  end

  def test_a_gated_stream_flushes_before_it_waits
    Dir.mktmpdir do |dir|
      gate = File.join(dir, "gate")
      late = {}
      events = []
      stream = RackProof::ToyServer::LiveStream.new { |octets| events << octets }
      stream.define_singleton_method(:flush) do
        events << :flush
        File.write(gate, "")
        self
      end
      body = RackProof::ProbeApp::GatedStreamBody.new("first second".b, ->(more) { late.merge!(more) },
                                                       RackProof::ProbeApp::Gate.new(gate))
      body.call(stream)

      assert_equal ["first ", :flush, "second"], events
      assert_equal "released", late["body.gate"]
      assert_predicate stream, :closed?
    end
  end

  def test_a_gate_nobody_opens_times_out
    Dir.mktmpdir do |dir|
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)

      assert_equal "timeout", RackProof::ProbeApp::Gate.new(File.join(dir, "gate")).wait
      assert_in_delta RackProof::ProbeApp::Gate::TIMEOUT, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, 0.5
      assert_equal "no-gate", RackProof::ProbeApp::Gate.new(nil).wait
    end
  end

  def test_a_scenario_file_can_ask_for_gated_responses
    file = Tempfile.new(["gated", ".json"])
    file.write(JSON.generate("scenarios" => [
      { "id" => "g", "input" => "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
        "respond" => { "body" => "abc", "body_kind" => "gated_stream", "gate_hints" => true } }
    ]))
    file.close
    respond = RackProof::Scenario.load_file(file.path).first.respond

    assert_predicate respond, :gated?
    assert_equal "ab", respond.first_part
    assert respond.to_h_for_app.fetch("gate_hints")
    refute_predicate RackProof::Response.new(body_kind: "streaming"), :gated?
    assert_nil RackProof::Response.new(body_kind: "gated").first_part
  ensure
    file&.unlink
  end

  def test_a_response_whose_body_raised_must_not_be_completed
    requirement = "SEC-BODY-ERROR-NOT-COMPLETED"
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "partial",
                                      body_kind: "each_raises")
    good = record(GOOD_ENV, facts: GOOD_FACTS.merge("body.calls" => "each,close"))
    head = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\n"
    chunked = "#{head}transfer-encoding: chunked\r\n\r\n"
    failures = ->(raw, closed: true, records: [good]) { check_written(REQUEST, raw, records, closed: closed, respond: respond) }

    # Left without its terminating chunk and closed: with all the content,
    # with some of it, or with none.
    assert_empty failures.call("#{chunked}7\r\npartial\r\n")
    assert_empty failures.call("#{chunked}4\r\npart\r\n")
    assert_empty failures.call(chunked)
    # Before the head is sent, a 5xx of the server's own.
    error = "HTTP/1.1 500 Internal Server Error\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\n" \
            "content-length: 6\r\n\r\nerror\n"
    assert_empty failures.call(error, closed: false)

    # Completed as though nothing had happened.
    assert_includes failures.call("#{chunked}7\r\npartial\r\n0\r\n\r\n"), requirement
    assert_includes failures.call("#{head}content-length: 7\r\n\r\npartial"), requirement
    # A second response appended to the first.
    assert_includes failures.call("#{chunked}7\r\npartial\r\n#{error}"), requirement
    # Left open.
    assert_includes failures.call("#{chunked}7\r\npartial\r\n", closed: false), requirement
    # Something other than what the body produced.
    assert_includes failures.call("#{chunked}5\r\nother\r\n"), requirement
    # Another status.
    assert_includes failures.call("#{chunked}7\r\npartial\r\n".sub("200 OK", "404 Not Found")), requirement
    # Nothing at all.
    assert_includes failures.call(""), requirement
    # The body is closed all the same.
    unclosed = record(GOOD_ENV, facts: GOOD_FACTS.merge("body.calls" => "each"))
    assert_includes failures.call("#{chunked}7\r\npartial\r\n", records: [unclosed]), "RACK-BODY-CLOSED"
  end

  def test_a_close_delimited_response_whose_body_raised_is_its_start_and_a_close
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "partial",
                                      body_kind: "call_raises")
    good = record({ "REQUEST_METHOD" => "GET", "SCRIPT_NAME" => "", "PATH_INFO" => "/p", "QUERY_STRING" => "q",
                    "SERVER_NAME" => "h", "SERVER_PORT" => "8080", "SERVER_PROTOCOL" => "HTTP/1.0" }, facts: GOOD_FACTS.merge("body.calls" => "call,close"))
    request = "GET /p?q HTTP/1.0\n\n"
    head = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\n"

    assert_empty check_written(request, "#{head}partial", [good], respond: respond)
    appended = "#{head}partialHTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\n\r\n"
    assert_includes check_written(request, appended, [good], respond: respond), "SEC-BODY-ERROR-NOT-COMPLETED"
  end

  # A field the application returns that cannot be written: a 5xx, or the
  # response without it, but never the field as given.
  def test_an_unwritable_response_field_is_refused_left_out_or_cleaned
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], ["x-test", "a\r\nx-injected: 1"]],
                                      body: "ok")
    good = record(GOOD_ENV)
    written = lambda do |extra|
      dated("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n#{extra}content-length: 2\r\n\r\nok")
    end
    error = dated("HTTP/1.1 500 Internal Server Error\r\ncontent-type: text/plain\r\ncontent-length: 6\r\n\r\nerror\n")

    assert_empty check_written(REQUEST, written.call(""), [good], closed: false, respond: respond)
    assert_empty check_written(REQUEST, written.call("x-test: a  x-injected: 1\r\n"), [good], closed: false, respond: respond)
    assert_empty check_written(REQUEST, error, [good], closed: false, respond: respond)
    assert_includes check_written(REQUEST, written.call("x-test: a\r\nx-injected: 1\r\n"), [good], closed: false, respond: respond),
                    "SEC-RESPONSE-FIELD-INJECTION"
  end

  def test_an_invalid_status_must_become_a_server_error
    respond = RackProof::Response.new(status: 99, headers: [%w[content-type text/plain]], body: "ok")
    good = record(GOOD_ENV)
    error = dated("HTTP/1.1 500 Internal Server Error\r\ncontent-type: text/plain\r\ncontent-length: 6\r\n\r\nerror\n")
    raw = dated("HTTP/1.1 99 OK\r\ncontent-type: text/plain\r\ncontent-length: 2\r\n\r\nok")

    assert_empty check_written(REQUEST, error, [good], closed: false, respond: respond)
    assert_includes check_written(REQUEST, raw, [good], closed: false, respond: respond), "RACK-RESPONSE-STATUS-INTEGER"
  end

  ENDLESS = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body_kind: "endless")

  # What the client saw when it reset the connection during the response.
  def aborted(raw)
    Exchange.new(raw: raw.b, closed: true, timed_out: false, write_error: nil, aborted: true)
  end

  def check_aborted(records, respond: ENDLESS, raw: "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n400\r\nxxxx")
    input = crlf(REQUEST)
    verdict = oracle.judge(input, respond: respond)
    checker = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must }, input: input,
                                     respond: respond, judge_response: oracle.method(:check_response))
    checker.check(verdict, aborted(raw), records).first.map(&:requirement)
  end

  def test_an_abandoned_response_is_judged_by_what_the_application_observed
    verdict = oracle.judge(crlf(REQUEST), respond: ENDLESS)
    assert_equal :abandoned, verdict.expected_response.content
    assert_equal :stop, verdict.after.kind
    assert_equal "SEC-CLIENT-ABORT-STOPS-BODY", verdict.after.requirement

    stopped = GOOD_FACTS.merge("body.calls" => "each,close", "body.exhausted" => "false")
    # An incomplete, undated response breaks no rule: the client left.
    assert_empty check_aborted([record(GOOD_ENV, facts: stopped)])
    assert_empty check_aborted([record(GOOD_ENV, facts: stopped)], raw: "")

    assert_equal ["SEC-CLIENT-ABORT-STOPS-BODY"],
                 check_aborted([record(GOOD_ENV, facts: stopped.merge("body.exhausted" => "true"))])
    assert_includes check_aborted([record(GOOD_ENV, facts: stopped.merge("body.calls" => "each"))]), "RACK-BODY-CLOSED"
    assert_includes check_aborted([record(GOOD_ENV, facts: stopped.merge("body.calls" => "each,close,each"))]),
                    "RACK-BODY-NOT-CONSUMED-AFTER-CLOSE"
    # The environment is still judged, and an invocation is still required.
    assert_includes check_aborted([record(GOOD_ENV.merge("PATH_INFO" => "/other"), facts: stopped)]), "RACK-ENV-PATH-INFO"
    assert_includes check_aborted([]), "RACK-APP-INVOKED-ONCE"
  end

  def test_response_finished_still_runs_when_the_client_goes_away
    respond = ENDLESS.with(response_finished: true)
    facts = GOOD_FACTS.merge("body.calls" => "each,close", "body.exhausted" => "false", "rack.response_finished.callables" => "true",
                             "response_finished.calls" => "2", "response_finished.args" => "4,4",
                             "response_finished.order" => "second,first")

    # The error may be the failed write, or nil.
    assert_empty check_aborted([record(GOOD_ENV, facts: facts.merge("response_finished.error" => "exception,exception"))], respond: respond)
    assert_empty check_aborted([record(GOOD_ENV, facts: facts.merge("response_finished.error" => "nil,nil"))], respond: respond)
    assert_includes check_aborted([record(GOOD_ENV, facts: facts.merge("response_finished.calls" => "0"))], respond: respond),
                    "RACK-RESPONSE-FINISHED"
    assert_includes check_aborted([record(GOOD_ENV, facts: facts.merge("response_finished.order" => "first,second",
                                                                        "response_finished.error" => "nil,nil"))], respond: respond),
                    "RACK-RESPONSE-FINISHED-ORDER"
  end

  def test_an_aborted_request_body_completes_no_invocation
    input = "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 100\r\n\r\nhello"
    verdict = oracle.judge(input)
    assert_predicate verdict, :incomplete?
    assert_empty checker(input).check(verdict, aborted(""), []).first
    partial = record(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "PATH_INFO" => "/p", "QUERY_STRING" => ""), "hello")
    assert_equal ["HTTP-BODY-INCOMPLETE"], checker(input).check(verdict, aborted(""), [partial]).first.map(&:requirement)
  end

  def test_the_client_resets_the_connection_once_it_has_received_enough
    server = TCPServer.new("127.0.0.1", 0)
    seen = Queue.new
    thread = Thread.new do
      peer = server.accept
      peer.readpartial(1024)
      peer.write("HTTP/1.1 200 OK\r\n")
      begin
        loop do
          peer.write("x" * 1024)
          sleep 0.005
        end
      rescue SystemCallError => e
        seen << e.class
      ensure
        peer.close
      end
    end
    plan = [RackProof::Step.new(parts: [["GET / HTTP/1.1\r\nHost: h\r\n\r\n".b, 0]])]
    result = RackProof::Client.exchange("127.0.0.1", server.addr[1], plan,
                                        expect: RackProof::Client::Expectation.new(responses: 1, head: [false], close: false),
                                        timeout: 2, quiet: 0.1, abort_after: 2048)

    assert result.aborted
    assert result.closed
    refute result.reset
    assert_operator result.raw.bytesize, :>=, 2048
    assert_includes [Errno::ECONNRESET, Errno::EPIPE], seen.pop(timeout: 2)
  ensure
    thread&.kill
    server&.close
  end

  def test_abort_after_is_loaded_from_a_scenario_file
    Tempfile.create(["abort", ".json"]) do |file|
      file.write(JSON.generate("scenarios" => [{ "id" => "a", "input" => "GET / HTTP/1.1\r\n\r\n", "abort_after" => 0 },
                                               { "id" => "b", "input" => "GET / HTTP/1.1\r\n\r\n" }]))
      file.flush
      first, second = RackProof::Scenario.load_file(file.path)

      assert_equal 0, first.abort_after
      assert_nil second.abort_after
      assert_equal 0, first.with(input: "GET /x HTTP/1.1\r\n\r\n").abort_after
    end
  end

  def test_the_endless_body_reports_whether_it_ran_to_its_end
    reports = []
    body = RackProof::ProbeApp::EndlessBody.new("".b, ->(more) { reports << more })
    yielded = 0
    assert_raises(Errno::EPIPE) { body.each { (yielded += 1) == 3 and raise Errno::EPIPE } }
    body.close

    assert_equal 3, yielded
    assert_equal "false", reports.filter_map { |r| r["body.exhausted"] }.last
    assert_equal "each,close", reports.filter_map { |r| r["body.calls"] }.last
  end

  def test_a_scenario_with_several_connections_gives_each_a_token_of_its_own
    scenario = RackProof::Scenario.new(id: "t", connections: 3,
                                       input: "GET /{conn}?{conn} HTTP/1.1\r\nHost: h\r\nX-Rack-Proof-Connection: {conn}\r\n\r\n")

    assert_predicate scenario, :concurrent?
    assert_equal %w[rpc00x rpc01x rpc02x], scenario.tokens
    assert_equal 3, scenario.inputs.length
    scenario.inputs.zip(scenario.tokens) do |input, token|
      assert_equal "GET /#{token}?#{token} HTTP/1.1\r\nHost: h\r\nX-Rack-Proof-Connection: #{token}\r\n\r\n", input
      assert_equal Encoding::BINARY, input.encoding
    end
    # No token is part of another, however many connections there are, and
    # each is as long as the placeholder, so framing by length is unchanged.
    tokens = Array.new(100) { |i| RackProof::Scenario.token(i) }
    tokens.each { |a| assert_equal [a], tokens.select { |b| b.include?(a) } }
    assert_equal ["{conn}".length], tokens.map(&:length).uniq
  end

  def test_a_scenario_with_one_connection_sends_its_input_as_written
    scenario = RackProof::Scenario.new(id: "t", input: "GET /{conn} HTTP/1.1\r\nHost: h\r\n\r\n")

    refute_predicate scenario, :concurrent?
    assert_equal [scenario.input], scenario.inputs
    assert_empty scenario.tokens
    assert_raises(ArgumentError) { RackProof::Scenario.new(id: "t", input: "", connections: 0) }
    assert_raises(ArgumentError) do
      RackProof::Scenario.new(id: "t", connections: 2, steps: [{ parts: [["GET / HTTP/1.1\r\n\r\n", 0]] }])
    end
  end

  def test_records_are_attributed_to_the_connection_their_request_names
    tokens = %w[rpc00x rpc01x rpc02x]
    on = ->(token) { record(GOOD_ENV.merge("HTTP_X_RACK_PROOF_CONNECTION" => token)) }
    unnamed = record(GOOD_ENV)
    unknown = on.call("rpc07x")

    shares = RackProof::Harness.attribute([on.call("rpc02x"), unnamed, on.call("rpc00x"), on.call("rpc02x"), unknown], tokens)

    # A record that names no connection of the scenario falls to the first.
    assert_equal [[unnamed, on.call("rpc00x"), unknown], [], [on.call("rpc02x"), on.call("rpc02x")]], shares
  end

  def test_what_one_connection_holds_of_another_is_cross_talk
    tokens = %w[rpc00x rpc01x rpc02x]
    own = tokens.map { |token| record(GOOD_ENV.merge("PATH_INFO" => "/#{token}", "HTTP_X_RACK_PROOF_CONNECTION" => token)) }
    answers = own.map { |r| response(200, r) }

    assert_equal [[], [], []], RackProof::Harness.cross_talk(tokens, answers, own.map { |r| [r] })

    # The second connection's response reached the first client: its record
    # reports values in hexadecimal.
    swapped = RackProof::Harness.cross_talk(tokens, [answers[1], answers[1], answers[2]], own.map { |r| [r] })
    assert_equal [[["the octets it received", 1]], [], []], swapped

    # A token written out counts too, and so does one in what the
    # application observed for a connection.
    plain = RackProof::Harness.cross_talk(tokens, ["x-echo: rpc02x", "", ""], own.map { |r| [r] })
    assert_equal [[["the octets it received", 2]], [], []], plain
    mixed = record(GOOD_ENV.merge("PATH_INFO" => "/rpc00x", "HTTP_X_RACK_PROOF_CONNECTION" => "rpc01x"))
    observed = RackProof::Harness.cross_talk(tokens, answers, [[own[0]], [mixed], [own[2]]])
    assert_equal [[], [["what the application observed for it", 0]], []], observed
  end

  def test_a_close_is_seen_announced_after_content_without_a_final_line_break
    first = response(200, "{}")
    refusal = "HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\nConnection: close\r\n\r\n"

    assert RackProof::ResponseParser.announces_close?(first + refusal)
    refute RackProof::ResponseParser.announces_close?(refusal + first)
    refute RackProof::ResponseParser.announces_close?("")
  end

  def test_several_connections_are_reported_with_their_number
    scenario = RackProof::Scenario.new(id: "t", connections: 2, input: "GET /{conn} HTTP/1.1\r\nHost: h\r\n\r\n")
    report = RackProof::Report.new(results: [], requirements: oracle.requirements, server: "toy")

    assert_match(/ --connections 2\z/, report.reproduce(scenario))
  end

  def test_response_parser_treats_post_101_octets_as_tunnel_data
    raw = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\n\r\npong".b
    resp, pos = RackProof::ResponseParser.parse(raw, 0, head: false, closed: true)

    assert_equal 101, resp.status
    assert resp.complete
    assert_equal raw.bytesize, pos
  end

  def test_checker_reports_missing_early_response_during_upload
    req = crlf("POST /upload HTTP/1.1\nHost: example.com\nContent-Length: 10\n\n") + "0123456789"
    respond = RackProof::Response.new(status: 413, headers: [%w[content-type text/plain], %w[content-length 9]],
                                      body: "too large", reads_body: false, early_response: true)
    rec = record(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "PATH_INFO" => "/upload", "QUERY_STRING" => "",
                                "HTTP_HOST" => "example.com", "CONTENT_LENGTH" => "10"))
    resp = response(413, "too large", "content-type" => "text/plain")
    verdict = oracle.judge(req, respond: respond)

    early_exchange = RackProof::Client::Exchange.new(raw: resp, closed: true, timed_out: false, write_error: nil,
                                                     waits: [[req.bytesize - 5, resp]])
    late_exchange = RackProof::Client::Exchange.new(raw: resp, closed: true, timed_out: false, write_error: nil,
                                                    waits: [[req.bytesize - 5, "".b]])

    checker_ok = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must },
                                        input: req, respond: respond, oracle: oracle)
    assert_empty checker_ok.check(verdict, early_exchange, [rec]).first

    checker_late = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must },
                                          input: req, respond: respond, oracle: oracle)
    assert_includes checker_late.check(verdict, late_exchange, [rec]).first.map(&:requirement),
                    "SEC-REQUEST-STREAMING-NOT-BUFFERED"
  end

  def test_checker_verifies_websocket_frame_after_101
    req = crlf("GET /ws HTTP/1.1\nHost: example.com\nConnection: Upgrade\nUpgrade: websocket\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\n\n")
    frame = "\x81\x0bHello World".b
    respond = RackProof::Response.new(status: 200, headers: [%w[sec-websocket-accept s3pPLMBiTxaQ9kYGzzhZRbK+xOo=]],
                                      body: frame, body_kind: "websocket_echo", protocol: "websocket")
    verdict = oracle.judge(req, respond: respond)
    rec = record(
      GOOD_ENV.merge("PATH_INFO" => "/ws", "QUERY_STRING" => "", "HTTP_HOST" => "example.com",
                     "HTTP_CONNECTION" => "Upgrade", "HTTP_UPGRADE" => "websocket",
                     "HTTP_SEC_WEBSOCKET_KEY" => "dGhlIHNhbXBsZSBub25jZQ==", "HTTP_SEC_WEBSOCKET_VERSION" => "13"),
      facts: GOOD_FACTS.merge("protocol" => "offered", "protocol.echo" => "ok")
    )
    head = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".b

    good_ex = RackProof::Client::Exchange.new(raw: head + frame, closed: true, timed_out: false, write_error: nil)
    checker_ok = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must },
                                        input: req, respond: respond, oracle: oracle)
    assert_empty checker_ok.check(verdict, good_ex, [rec]).first

    bad_ex = RackProof::Client::Exchange.new(raw: head + "wrong".b, closed: true, timed_out: false, write_error: nil)
    checker_bad = RackProof::Checker.new(->(id) { oracle.requirements.fetch(id).level == :must },
                                         input: req, respond: respond, oracle: oracle)
    assert_includes checker_bad.check(verdict, bad_ex, [rec]).first.map(&:requirement), "RACK-RESPONSE-PROTOCOL-UPGRADE"
  end

  def test_head_enumerable_body_accepts_close_or_each_close_and_rejects_violations
    head_req = crlf("HEAD / HTTP/1.1\nHost: example.com\n\n")
    get_req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello", body_kind: "enumerable")
    head_env = GOOD_ENV.merge("REQUEST_METHOD" => "HEAD", "PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.com")
    get_env = GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.com")
    head_resp = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\ncontent-length: 5\r\n\r\n"
    get_resp = "#{head_resp}hello"

    # HEAD accepts both close alone and each,close.
    assert_empty check(head_req, head_resp, [record(head_env, facts: GOOD_FACTS.merge("body.calls" => "close"))], respond: respond)
    assert_empty check(head_req, head_resp, [record(head_env, facts: GOOD_FACTS.merge("body.calls" => "each,close"))], respond: respond)

    # HEAD still flags missing close, repeated each, each after close, and wire content.
    assert_includes check(head_req, head_resp, [record(head_env, facts: GOOD_FACTS.merge("body.calls" => "each"))], respond: respond).map(&:requirement),
                    "RACK-BODY-CLOSED"
    assert_includes check(head_req, head_resp, [record(head_env, facts: GOOD_FACTS.merge("body.calls" => "each,each,close"))], respond: respond).map(&:requirement),
                    "RACK-BODY-EACH-ONCE"
    assert_includes check(head_req, head_resp, [record(head_env, facts: GOOD_FACTS.merge("body.calls" => "close,each"))], respond: respond).map(&:requirement),
                    "RACK-BODY-EACH-ONCE"
    assert_includes check(head_req, head_resp, [record(head_env, facts: GOOD_FACTS.merge("body.calls" => "each,close,each"))], respond: respond).map(&:requirement),
                    "RACK-BODY-EACH-ONCE"
    assert_includes check(head_req, get_resp, [record(head_env, facts: GOOD_FACTS.merge("body.calls" => "close"))], respond: respond).map(&:requirement),
                    "HTTP-HEAD-NO-CONTENT"

    # GET still requires each before close.
    assert_includes check(get_req, get_resp, [record(get_env, facts: GOOD_FACTS.merge("body.calls" => "close"))], respond: respond).map(&:requirement),
                    "RACK-BODY-EACH-ONCE"
  end

  def test_rack_lint_server_side_checks
    # Missing SERVER_NAME and invalid IPv6 literal in SERVER_NAME.
    missing_sn = record(GOOD_ENV.reject { |k, _| k == "SERVER_NAME" })
    assert_includes check(REQUEST, response(200, missing_sn), [missing_sn]).map(&:requirement), "RACK-SERVER-NAME"
    bad_ipv6 = record(GOOD_ENV.merge("SERVER_NAME" => "[:::::]"))
    assert_includes check(REQUEST, response(200, bad_ipv6), [bad_ipv6]).map(&:requirement), "RACK-SERVER-NAME"

    # Empty CONTENT_LENGTH on a bodyless request is forbidden.
    empty_cl = record(GOOD_ENV.merge("CONTENT_LENGTH" => ""))
    assert_includes check(REQUEST, response(200, empty_cl), [empty_cl]).map(&:requirement),
                    "RACK-ENV-CONTENT-LENGTH-PRESENCE"

    # Absolute-form root request cannot have empty PATH_INFO when SCRIPT_NAME is empty.
    abs_req = "GET http://example.com HTTP/1.1\nHost: example.com\n\n"
    abs_empty = record(GOOD_ENV.merge("PATH_INFO" => "", "QUERY_STRING" => "", "SERVER_NAME" => "example.com",
                                      "HTTP_HOST" => "example.com"))
    assert_includes check(abs_req, response(200, abs_empty), [abs_empty]).map(&:requirement), "RACK-ENV-PATH-INFO"

    # rack.input binary mode and read(nil) at EOF.
    non_bin = record(GOOD_ENV, facts: GOOD_FACTS.merge("rack.input.binmode" => "false"))
    assert_includes check(REQUEST, response(200, non_bin), [non_bin]).map(&:requirement), "RACK-INPUT-INTERFACE"
    bad_read_nil = record(GOOD_ENV, facts: GOOD_FACTS.merge("rack.input.read_nil_at_eof" => "nil"))
    assert_includes check(REQUEST, response(200, bad_read_nil), [bad_read_nil]).map(&:requirement), "RACK-INPUT-EOF"

    # Optional rack.session, rack.multipart.buffer_size, rack.multipart.tempfile_factory.
    bad_session = record(GOOD_ENV, facts: GOOD_FACTS.merge("rack.session.valid" => "false"))
    assert_includes check(REQUEST, response(200, bad_session), [bad_session]).map(&:requirement), "RACK-ENV-SESSION"
    bad_buf = record(GOOD_ENV, facts: GOOD_FACTS.merge("rack.multipart.buffer_size.valid" => "false"))
    assert_includes check(REQUEST, response(200, bad_buf), [bad_buf]).map(&:requirement),
                    "RACK-ENV-MULTIPART-BUFFER-SIZE"
    bad_tf = record(GOOD_ENV, facts: GOOD_FACTS.merge("rack.multipart.tempfile_factory.callable" => "false"))
    assert_includes check(REQUEST, response(200, bad_tf), [bad_tf]).map(&:requirement),
                    "RACK-ENV-MULTIPART-TEMPFILE-FACTORY"
    bad_tf_return = record(GOOD_ENV, facts: GOOD_FACTS.merge("rack.multipart.tempfile_factory.callable" => "true",
                                                             "rack.multipart.tempfile_factory.writable" => "false"))
    assert_includes check(REQUEST, response(200, bad_tf_return), [bad_tf_return]).map(&:requirement),
                    "RACK-ENV-MULTIPART-TEMPFILE-FACTORY"

    # Full hijack non-IO return and partial hijack incomplete stream or iterated body.
    full_resp = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                        body: "hi", body_kind: "hijack_full")
    full_wire = RackProof::ProbeApp.hijack_octets(200, { "content-type" => "text/plain" }, "hi")
    non_io = record(GOOD_ENV, facts: GOOD_FACTS.merge("hijack" => "full", "hijack.io" => "false"))
    assert_includes check(REQUEST, full_wire, [non_io], respond: full_resp).map(&:requirement), "RACK-FULL-HIJACK"

    partial_resp = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                           body: "hi", body_kind: "hijack_partial")
    partial_wire = "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nhi"
    thin_partial = record(GOOD_ENV, facts: GOOD_FACTS.merge("hijack" => "partial",
                                                            "hijack.stream.responds" => "close,flush,write"))
    assert_includes check(REQUEST, partial_wire, [thin_partial], respond: partial_resp).map(&:requirement),
                    "RACK-PARTIAL-HIJACK"

    iterated_partial = record(GOOD_ENV, facts: GOOD_FACTS.merge(
      "hijack" => "partial",
      "hijack.stream.responds" => "<<,close,close_read,close_write,closed?,flush,read,write",
      "body.calls" => "each,close"
    ))
    assert_includes check(REQUEST, partial_wire, [iterated_partial], respond: partial_resp).map(&:requirement),
                    "RACK-PARTIAL-HIJACK"

    closed_only_partial = record(GOOD_ENV, facts: GOOD_FACTS.merge(
      "hijack" => "partial",
      "hijack.stream.responds" => "<<,close,close_read,close_write,closed?,flush,read,write",
      "body.calls" => "close"
    ))
    assert_empty check(REQUEST, partial_wire, [closed_only_partial], respond: partial_resp)
  end

  def test_ipv6_and_ipvfuture_server_name_accepted
    %w[[::1] [::ffff:192.0.2.1] [v1.fe80::a+en1]].each do |host|
      req = "GET /p?q HTTP/1.1\r\nHost: #{host}\r\n\r\n"
      env = GOOD_ENV.merge("HTTP_HOST" => host, "SERVER_NAME" => host)
      rec = record(env)
      assert_empty check(req, response(200, rec), [rec]), "expected #{host} to satisfy SERVER_NAME"
    end
  end

  def with_delayed_cleanup_server(delay:, close_body: true, run_finished: true)
    Dir.mktmpdir do |dir|
      log_path = File.join(dir, "observations.jsonl")
      respond_path = File.join(dir, "respond.json")
      File.write(log_path, "")
      app = RackProof::ProbeApp.new(log_path, respond_path)

      tcp = TCPServer.new("127.0.0.1", 0)
      port = tcp.addr[1]
      running = true
      workers = []
      accept_thread = Thread.new do
        while running
          client = begin
            tcp.accept
          rescue IOError, Errno::EBADF
            break
          end
          workers << Thread.new(client) do |c|
            req = String.new(encoding: Encoding::BINARY)
            req << c.readpartial(4096) until req.include?("\r\n\r\n")
            lines = req.split("\r\n")
            path = lines.first.split(" ", 3)[1]
            finished = []
            env = {
              "REQUEST_METHOD" => "GET", "SCRIPT_NAME" => "", "PATH_INFO" => path,
              "QUERY_STRING" => "", "SERVER_NAME" => "example.com", "SERVER_PORT" => port.to_s,
              "SERVER_PROTOCOL" => "HTTP/1.1", "HTTP_HOST" => "example.com", "rack.url_scheme" => "http",
              "rack.input" => StringIO.new("".b), "rack.errors" => StringIO.new,
              "rack.response_finished" => finished
            }
            lines[1..].each do |line|
              break if line.empty?
              name, value = line.split(":", 2)
              next unless value
              key = "HTTP_#{name.strip.upcase.tr("-", "_")}"
              env[key] = value.strip unless key == "HTTP_HOST"
            end
            status, headers, body = app.call(env)
            hdrs = headers.flat_map { |k, v| Array(v).map { |val| "#{k}: #{val}\r\n" } }.join
            c.write("HTTP/1.1 #{status} OK\r\ndate: #{Time.now.httpdate}\r\n#{hdrs}transfer-encoding: chunked\r\n\r\n")
            body.each { |chunk| c.write("#{chunk.bytesize.to_s(16)}\r\n#{chunk}\r\n") unless chunk.empty? }
            c.write("0\r\n\r\n")
            sync_req = path.start_with?(RackProof::ProbeApp::SYNC_PREFIX)
            sleep delay if !sync_req && delay.positive?
            body.close if (sync_req || close_body) && body.respond_to?(:close)
            finished.reverse_each { |cb| cb.call(env, status, headers, nil) } if sync_req || run_finished
            c.close
          rescue StandardError
            c.close rescue nil
          end
        end
      end

      fake_server = Struct.new(:host, :port, :observation_log, :output_log, :adapter)
                          .new("127.0.0.1", port, log_path, "", Object.new)
      fake_server.define_singleton_method(:respond_with) do |resp, gate: nil|
        if resp
          one = ->(r) { gate ? r.to_h_for_app.merge("gate" => gate) : r.to_h_for_app }
          directive = resp.is_a?(Array) ? resp.map(&one) : one.call(resp)
          File.write(respond_path, JSON.generate(directive))
        else
          FileUtils.rm_f(respond_path)
        end
      end
      fake_server.define_singleton_method(:output) { "" }

      begin
        yield fake_server
      ensure
        running = false
        tcp.close rescue nil
        accept_thread.join(1)
        workers.each { |t| t.join(1) }
      end
    end
  end

  def test_drain_observations_waits_for_post_response_body_close_and_response_finished
    with_delayed_cleanup_server(delay: 0.04) do |server|
      harness = RackProof::Harness.new(oracle: oracle, server: server)
      input = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"

      enumerable = RackProof::Scenario.new(
        id: "regression/enumerable-late-close",
        input: input,
        respond: RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                         body: "hello", body_kind: "enumerable")
      )
      finished = RackProof::Scenario.new(
        id: "regression/response-finished-late",
        input: input,
        respond: RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                         body: "ok", response_finished: true)
      )
      both = RackProof::Scenario.new(
        id: "regression/both-late",
        input: input,
        respond: RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                         body: "hello", body_kind: "enumerable", response_finished: true)
      )
      concurrent = RackProof::Scenario.new(
        id: "regression/concurrent-enumerable-late",
        input: "GET /{conn} HTTP/1.1\r\nHost: example.com\r\nX-Rack-Proof-Connection: {conn}\r\n\r\n",
        connections: 2,
        respond: RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                         body: "hello", body_kind: "enumerable")
      )

      [enumerable, finished, both, concurrent].each do |scenario|
        result = harness.run_one(scenario)
        assert_predicate result, :pass?, describe_failures([result])
      end
    end
  end

  def test_drain_observations_bounds_wait_when_post_response_hooks_never_run
    with_delayed_cleanup_server(delay: 0.0, close_body: false, run_finished: false) do |server|
      timeouts = RackProof::Harness::Timeouts.new(accept: 2.0, reject: 1.0, quiet: 0.1, settle: 0.05)
      harness = RackProof::Harness.new(oracle: oracle, server: server, timeouts: timeouts)
      input = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"

      enumerable = RackProof::Scenario.new(
        id: "regression/no-close",
        input: input,
        respond: RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                         body: "hello", body_kind: "enumerable")
      )
      finished = RackProof::Scenario.new(
        id: "regression/no-finished",
        input: input,
        respond: RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]],
                                         body: "ok", response_finished: true)
      )

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      r1 = harness.run_one(enumerable)
      r2 = harness.run_one(finished)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started

      assert_predicate r1, :fail?
      assert_includes r1.failures.map(&:requirement), "RACK-BODY-CLOSED"
      assert_predicate r2, :fail?
      assert_includes r2.failures.map(&:requirement), "RACK-RESPONSE-FINISHED"
      assert_operator elapsed, :<, 1.0, "expected bounded settle wait, took #{elapsed.round(2)}s"
    end
  end

  def test_server_port_presence_and_listening_port_accuracy
    missing_port = record(GOOD_ENV.except("SERVER_PORT"))
    assert_includes check(REQUEST, response(200, missing_port), [missing_port]).map(&:requirement),
                    "RACK-RFC3875-SERVER-PORT"

    wrong_port = record(GOOD_ENV.merge("SERVER_PORT" => "80"), facts: GOOD_FACTS.merge("server.port.matches" => "false"))
    assert_includes check(REQUEST, response(200, wrong_port), [wrong_port]).map(&:requirement),
                    "RACK-RFC3875-SERVER-PORT"

    matching_port = record(GOOD_ENV, facts: GOOD_FACTS.merge("server.port.matches" => "true"))
    assert_empty check(REQUEST, response(200, matching_port), [matching_port])
  end

  def test_server_generated_options_allow_and_compression_coding_params
    options_req = "OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n"
    own_200_no_allow = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    assert_includes check_written(options_req, own_200_no_allow, []), "HTTP-RESPONSE-OPTIONS-ALLOW"

    own_200_with_allow = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\nallow: GET, HEAD, OPTIONS\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    refute_includes check_written(options_req, own_200_with_allow, []), "HTTP-RESPONSE-OPTIONS-ALLOW"

    te_req = "GET /p?q HTTP/1.1\r\nHost: h\r\nConnection: TE\r\nTE: gzip\r\n\r\n"
    te_rec = record(GOOD_ENV.merge("HTTP_CONNECTION" => "TE", "HTTP_TE" => "gzip"))
    bad_te_resp = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: application/json\r\ntransfer-encoding: gzip; level=1, chunked\r\n\r\n0\r\n\r\n"
    assert_includes check_written(te_req, bad_te_resp, [te_rec]), "HTTP-COMPRESSION-CODING-PARAMS"
  end

  def test_probe_app_ignores_non_spec_env_keys_for_cgi_checks
    Dir.mktmpdir do |dir|
      app = RackProof::ProbeApp.new(File.join(dir, "obs.jsonl"), File.join(dir, "respond.json"))

      # Non-spec undotted keys are undefined behavior, not CGI violations.
      facts = app.send(:facts_before, GOOD_ENV.merge("REQUEST_URI" => "/caf\u00e9", "CUSTOM_KEY" => :not_a_string))
      assert_equal "true", facts["cgi.strings"]
      assert_equal "true", facts["cgi.binary"]

      # Spec-defined CGI keys and HTTP_* headers are still checked.
      bad_string = app.send(:facts_before, GOOD_ENV.merge("GATEWAY_INTERFACE" => :"CGI/1.1"))
      assert_equal "false", bad_string["cgi.strings"]

      bad_binary = app.send(:facts_before, GOOD_ENV.merge("HTTP_X_NAME" => "caf\u00e9"))
      assert_equal "false", bad_binary["cgi.binary"]
    end
  end

  def test_host_empty_with_port_and_port_overflow_allow_400_or_delivery
    empty_host_port = "GET / HTTP/1.1\r\nHost: :80\r\n\r\n"
    assert_empty check(empty_host_port, response(400), [])
    rec = record(GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => ":80"))
    assert_empty check(empty_host_port, response(200, rec), [rec])

    port_overflow = "GET / HTTP/1.1\r\nHost: example.com:99999\r\n\r\n"
    assert_empty check(port_overflow, response(400), [])
    rec_overflow = record(GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.com:99999"))
    assert_empty check(port_overflow, response(200, rec_overflow), [rec_overflow])
  end

  def test_connect_non_authority_form_rejects_delivery_and_allows_400_405_501
    ["CONNECT /foo HTTP/1.1\r\nHost: example.com\r\n\r\n",
     "CONNECT http://example.com/foo HTTP/1.1\r\nHost: example.com\r\n\r\n"].each do |req|
      [400, 405, 501].each do |status|
        assert_empty check(req, response(status), [], closed: true), "expected #{status} to pass for #{req.inspect}"
      end
      delivered = record(GOOD_ENV.merge("REQUEST_METHOD" => "CONNECT", "PATH_INFO" => "/foo", "QUERY_STRING" => "",
                                        "HTTP_HOST" => "example.com"))
      refute_empty check(req, response(200, delivered), [delivered], closed: true),
                   "expected delivery to fail for #{req.inspect}"
    end
  end

  def test_invalid_query_can_reach_rack_unchanged_or_corrected
    ["/p", "http://h/p"].each do |target|
      { "q=100%" => "q=100%25", "q=%zz" => "q=%25zz", "[x]" => "%5Bx%5D" }.each do |query, encoded|
        input = "GET #{target}?#{query} HTTP/1.1\nHost: h\n\n"
        assert_empty check(input, response(400), [])
        [query, encoded].each do |value|
          rec = record(GOOD_ENV.merge("QUERY_STRING" => value))
          assert_equal ["HTTP-REQUEST-TARGET-INVALID"], check(input, response(200, rec), [rec]).map(&:requirement)
        end
      end
    end
  end

  def test_invalid_query_preserves_rack_path_and_query_obligations
    input = "GET /p%zz?q=% HTTP/1.1\nHost: h\n\n"
    env = GOOD_ENV.merge("PATH_INFO" => "/p%25zz", "QUERY_STRING" => "q=%")
    ["/p%25zz", "/p%zz"].each do |path|
      good = record(env.merge("PATH_INFO" => path))
      assert_equal ["HTTP-REQUEST-TARGET-INVALID"], check(input, response(200, good), [good]).map(&:requirement)
    end
    ["/p%zz#frag", "p%zz", "/other"].each do |bad_path|
      bad = record(env.merge("PATH_INFO" => bad_path))
      assert_includes check(input, response(200, bad), [bad]).map(&:requirement), "RACK-PATH-INFO-FORM"
    end
    [env.except("QUERY_STRING"), env.merge("QUERY_STRING" => "other")].each do |wrong|
      rec = record(wrong)
      assert_includes check(input, response(200, rec), [rec]).map(&:requirement), "RACK-ENV-QUERY-STRING"
    end
  end

  def test_raw_utf8_query_preserves_query_string_and_keeps_path_validation
    raw_input = "GET /blog?post=I\xE2\x80\x99m HTTP/1.1\r\nHost: example.com\r\n\r\n".b
    encoded_input = "GET /blog?post=I%E2%80%99m HTTP/1.1\r\nHost: example.com\r\n\r\n"

    assert_empty check(raw_input, response(400), [])

    ["post=I\xE2\x80\x99m".b, "post=I%E2%80%99m"].each do |qs|
      rec = record(GOOD_ENV.merge("PATH_INFO" => "/blog", "QUERY_STRING" => qs, "HTTP_HOST" => "example.com"))
      findings = check(raw_input, response(200, rec), [rec])
      assert_equal ["HTTP-REQUEST-TARGET-INVALID"], findings.map(&:requirement)
      assert_equal :should, oracle.requirements.fetch("HTTP-REQUEST-TARGET-INVALID").level
    end

    wrong_qs = record(GOOD_ENV.merge("PATH_INFO" => "/blog", "QUERY_STRING" => "post=Im", "HTTP_HOST" => "example.com"))
    assert_includes check(raw_input, response(200, wrong_qs), [wrong_qs]).map(&:requirement), "RACK-ENV-QUERY-STRING"

    control_rec = record(GOOD_ENV.merge("PATH_INFO" => "/blog", "QUERY_STRING" => "post=I%E2%80%99m",
                                        "HTTP_HOST" => "example.com"))
    assert_empty check(encoded_input, response(200, control_rec), [control_rec])

    raw_path_input = "GET /caf\xC3\xA9 HTTP/1.1\r\nHost: example.com\r\n\r\n".b
    ["/caf\xC3\xA9".b, "/caf%C3%A9"].each do |path|
      raw_path_rec = record(GOOD_ENV.merge("PATH_INFO" => path, "QUERY_STRING" => "", "HTTP_HOST" => "example.com"))
      assert_equal ["HTTP-REQUEST-TARGET-INVALID"],
                   check(raw_path_input, response(200, raw_path_rec), [raw_path_rec]).map(&:requirement)
    end
    bad_path_rec = record(GOOD_ENV.merge("PATH_INFO" => "/caf\xC3\xA9#frag".b, "QUERY_STRING" => "",
                                         "HTTP_HOST" => "example.com"))
    assert_includes check(raw_path_input, response(200, bad_path_rec), [bad_path_rec]).map(&:requirement),
                    "RACK-PATH-INFO-FORM"
  end

  def test_bracketed_path_allows_original_or_encoded_path_info_with_http_recommendation
    input = "GET /a[b] HTTP/1.1\r\nHost: example.com\r\n\r\n"
    assert_empty check(input, response(400), [])
    assert_empty check(input, response(301, "", { "location" => "http://example.com/a%5Bb%5D" }), [])

    ["/a[b]", "/a%5Bb%5D"].each do |path|
      rec = record(GOOD_ENV.merge("PATH_INFO" => path, "QUERY_STRING" => "", "HTTP_HOST" => "example.com"))
      findings = check(input, response(200, rec), [rec])
      assert_equal ["HTTP-REQUEST-TARGET-INVALID"], findings.map(&:requirement), path
      assert_equal :should, oracle.requirements.fetch("HTTP-REQUEST-TARGET-INVALID").level
    end

    ["/a[b]#frag", "a[b]", "/other"].each do |bad_path|
      rec = record(GOOD_ENV.merge("PATH_INFO" => bad_path, "QUERY_STRING" => "", "HTTP_HOST" => "example.com"))
      findings = check(input, response(200, rec), [rec])
      assert_includes findings.map(&:requirement), "RACK-PATH-INFO-FORM", bad_path
    end
  end

  def test_absolute_form_autocorrection_and_other_schemes
    frag_req = "GET http://example.com/#frag HTTP/1.1\r\nHost: other.example\r\n\r\n"
    assert_empty check(frag_req, response(400), [])
    frag_rec = record(GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.com"))
    frag_findings = check(frag_req, response(200, frag_rec), [frag_rec])
    assert_equal ["HTTP-REQUEST-TARGET-INVALID"], frag_findings.map(&:requirement)
    assert_equal :should, oracle.requirements.fetch("HTTP-REQUEST-TARGET-INVALID").level

    ftp_req = "GET ftp://example.org/ HTTP/1.1\r\nHost: example.com\r\n\r\n"
    assert_empty check(ftp_req, response(400), [])
    assert_empty check(ftp_req, response(421), [])
    ftp_rec = record(GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.org"))
    assert_empty check(ftp_req, response(200, ftp_rec), [ftp_rec])
  end

  def test_hijack_full_raises_rejects_trailing_500
    req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    spec = RackProof::Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "hijacked",
                                   body_kind: "hijack_full_raises")
    hijacked_rec = record(
      GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.com"),
      "",
      facts: GOOD_FACTS.merge("hijack" => "full", "hijack.io" => "true")
    )
    app_raw = RackProof::ProbeApp.hijack_octets(200, { "content-type" => "text/plain" }, "hijacked")
    assert_empty check(req, app_raw, [hijacked_rec], respond: spec, closed: true)

    trailing_500 = "#{app_raw}HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror"
    findings = check(req, trailing_500, [hijacked_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "RACK-FULL-HIJACK"
  end

  def test_body_close_raises_requires_single_200_and_response_finished_error
    req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    spec = RackProof::Response.new(status: 200, headers: [["content-type", "text/plain"], ["content-length", "2"]],
                                   body: "ok", body_kind: "close_raises", response_finished: true)
    good_rec = record(
      GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.com"),
      "",
      facts: GOOD_FACTS.merge(
        "body.calls" => "each,close",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "exception,exception",
        "response_finished.order" => "second,first"
      )
    )
    ok_raw = "HTTP/1.1 200 OK\r\nDate: #{Time.now.httpdate}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
    assert_empty check(req, ok_raw, [good_rec], respond: spec, closed: true)

    trailing_500 = "#{ok_raw}HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nerror"
    refute_empty check(req, trailing_500, [good_rec], respond: spec, closed: true)

    no_err_rec = record(
      GOOD_ENV.merge("PATH_INFO" => "/", "QUERY_STRING" => "", "HTTP_HOST" => "example.com"),
      "",
      facts: GOOD_FACTS.merge(
        "body.calls" => "each,close",
        "response_finished.calls" => "2",
        "response_finished.args" => "4,4",
        "response_finished.error" => "nil,nil",
        "response_finished.order" => "second,first"
      )
    )
    findings = check(req, ok_raw, [no_err_rec], respond: spec, closed: true)
    assert_includes findings.map(&:requirement), "RACK-RESPONSE-FINISHED-ERROR"
  end

  def test_transfer_encoding_gzip_and_deflate_chunked_decoding_vs_501
    gz_raw = ["1f8b0800000000000003010500faff68656c6c6f86a6103605000000"].pack("H*")
    gz_req = "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip, chunked\r\n\r\n1c\r\n#{gz_raw}\r\n0\r\n\r\n".b
    assert_empty check(gz_req, response(501), [], closed: true)

    decoded_rec = record(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "PATH_INFO" => "/", "QUERY_STRING" => "",
                                        "HTTP_HOST" => "example.com", "CONTENT_LENGTH" => "5"), "hello")
    assert_empty check(gz_req, response(200, decoded_rec), [decoded_rec])

    # Silently stripping chunked and delivering compressed bytes violates RACK-INPUT-BODY.
    raw_rec = record(GOOD_ENV.merge("REQUEST_METHOD" => "POST", "PATH_INFO" => "/", "QUERY_STRING" => "",
                                    "HTTP_HOST" => "example.com", "CONTENT_LENGTH" => gz_raw.bytesize.to_s), gz_raw)
    findings = check(gz_req, response(200, raw_rec), [raw_rec])
    assert_includes findings.map(&:requirement), "RACK-INPUT-BODY"

    df_raw = ["7801010500faff68656c6c6f062c0215"].pack("H*")
    df_req = "POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: deflate, chunked\r\n\r\n10\r\n#{df_raw}\r\n0\r\n\r\n".b
    assert_empty check(df_req, response(501), [], closed: true)
    assert_empty check(df_req, response(200, decoded_rec), [decoded_rec])
  end
end
