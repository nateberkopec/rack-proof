# frozen_string_literal: true

require "time"
require_relative "test_helper"
require "rack_proof/probe_app"

class OracleTest < Minitest::Test
  include RackProofTest

  def test_first_vertical_slice
    verdict = oracle.judge(crlf("GET /hello?name=world HTTP/1.1\nHost: example.com\n\n"))

    assert_predicate verdict, :accept?
    assert_equal 53, verdict.consumed
    env = verdict.env.to_h { |e| [e.key, e.values] }
    assert_equal ["GET"], env["REQUEST_METHOD"]
    assert_equal [""], env["SCRIPT_NAME"]
    assert_equal ["/hello"], env["PATH_INFO"]
    assert_equal ["name=world"], env["QUERY_STRING"]
    assert_equal ["HTTP/1.1"], env["SERVER_PROTOCOL"]
    assert_equal ["example.com"], env["HTTP_HOST"]
    assert_equal ["HTTP_HOST"], verdict.http_keys
  end

  def test_consumed_stops_at_the_end_of_the_head
    head = crlf("GET / HTTP/1.1\nHost: a\n\n")
    verdict = oracle.judge("#{head}GET /next HTTP/1.1\r\n")

    assert_predicate verdict, :accept?
    assert_equal head.bytesize, verdict.consumed
  end

  def test_repeated_fields_permit_both_separators
    verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: a\nAccept: x\naccept: y\n\n"))
    accept = verdict.env.find { |e| e.key == "HTTP_ACCEPT" }

    assert_equal ["x,y", "x, y"], accept.values
  end

  def test_octets_survive_the_protocol
    value = "\xE9\xFF\x80".b
    verdict = oracle.judge("GET / HTTP/1.1\r\nHost: a\r\nX-Bin: ".b + value + "\r\n\r\n".b)

    assert_equal [value], verdict.env.find { |e| e.key == "HTTP_X_BIN" }.values
  end

  def test_fragmentation_does_not_change_the_verdict
    input = crlf("GET /a?b HTTP/1.1\nHost: h\nX: 1\n\n")
    whole = oracle.judge(input).raw.except("id")

    [[1], [5, 20], [input.bytesize - 1], (1...input.bytesize).to_a].each do |splits|
      chunks = RackProof::Scenario.new(id: "t", input: input, splits: splits).chunks
      assert_equal whole, oracle.judge_chunks(chunks).raw.except("id"), "splits #{splits}"
    end
  end

  def test_rejections_cite_a_requirement
    verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost : a\n\n"))

    assert_predicate verdict, :reject?
    assert_equal "HTTP-FIELD-WS-BEFORE-COLON", verdict.requirement
    assert_equal "status-400", verdict.response
    assert_equal :http, oracle.requirements.fetch(verdict.requirement).category
  end

  def test_every_requirement_has_a_citation
    refute_empty oracle.requirements
    oracle.requirements.each_value do |requirement|
      assert_includes %i[http rack security], requirement.category, requirement.id
      assert_includes %i[must should], requirement.level, requirement.id
      refute_empty requirement.source, requirement.id
      refute_empty requirement.text, requirement.id
    end
  end

  def test_security_policy_is_never_presented_as_a_standard
    oracle.requirements.each_value do |requirement|
      policy = requirement.source.start_with?("Rack Proof Security Policy")
      assert_equal requirement.category == :security, policy, requirement.id
    end
  end

  # Hand-authored scenarios pin the kind of verdict they were written to
  # exercise, so a change to the specification that moves one is noticed.
  RackProofTest::AUTHORED.each do |scenario|
    define_method("test_pinned_verdict_#{scenario.id.gsub(/\W/, "_")}") do
      refute_nil scenario.expect, "#{scenario.id} has no expect pin"
      scenario.inputs.each do |input|
        assert_equal scenario.expect, oracle.judge(input, respond: scenario.respond).kind
      end
    end
  end

  def test_authored_scenario_ids_are_unique
    ids = AUTHORED.map(&:id)

    assert_equal ids.uniq, ids
  end

  def test_generated_scenarios_reach_every_kind_of_verdict
    kinds = GENERATED.map { |s| oracle.judge(s.input).kind }.tally

    %i[accept reject incomplete choice].each do |kind|
      assert_operator kinds.fetch(kind, 0), :>, 0, "no generated scenario is judged #{kind}"
    end
    assert_operator kinds.fetch(:accept), :>, GENERATED.length / 3
    assert_operator kinds.fetch(:unsupported, 0), :<, GENERATED.length / 20
  end

  # Every mandatory requirement is cited somewhere in the verdicts on the
  # hand-authored and generated scenarios, so each can actually be violated.
  def test_scenarios_exercise_every_mandatory_requirement
    ids = oracle.requirements.keys
    cited = (AUTHORED + GENERATED).flat_map do |s|
      JSON.generate(oracle.judge(s.input, respond: s.respond).raw).scan(/"([A-Z][A-Z0-9.-]+)"/).flatten & ids
    end.uniq
    mandatory = oracle.requirements.values.select { |r| r.level == :must }.map(&:id)

    assert_empty mandatory - cited
  end

  # Rack-type-domain completeness check (issues #62, #63): every legal Rack SPEC
  # header value shape (String, 0-element Array, 1-element Array, multi-element
  # Array) must be representable in ProbeApp and exercised across every Rack
  # surface that accepts Rack response headers (response[1] and rack.early_hints).
  def test_rack_header_value_types_complete_across_surfaces
    expected_shapes = %i[string array_empty array_single array_multi].sort

    # Verify ProbeApp.build_headers faithfully represents all four shapes.
    encoded = RackProof::Response.encode_headers_for_app(
      RackProof::Response.normalize_headers([
        ["x-str", "a"],
        ["x-empty", []],
        ["x-one", ["b"]],
        ["x-many", %w[c d]]
      ])
    )
    built = RackProof::ProbeApp.build_headers(encoded)
    assert_equal "a", built["x-str"]
    assert_equal [], built["x-empty"]
    assert_equal ["b"], built["x-one"]
    assert_equal %w[c d], built["x-many"]

    classify = lambda do |fields|
      built_hash = RackProof::ProbeApp.build_headers(RackProof::Response.encode_headers_for_app(fields))
      built_hash.each_value.map do |v|
        case v
        when String then :string
        when Array
          case v.size
          when 0 then :array_empty
          when 1 then :array_single
          else :array_multi
          end
        end
      end
    end

    responses = AUTHORED.flat_map { |s| Array(s.respond) }.compact
    surfaces = {
      "response.headers" => responses.flat_map { |r| classify.call(r.headers) }.uniq.sort,
      "rack.early_hints" => responses.flat_map { |r| Array(r.early_hints).flat_map { |hs| classify.call(hs) } }.uniq.sort
    }

    surfaces.each do |surface, observed|
      assert_empty expected_shapes - observed,
                   "#{surface} is missing Rack header value shapes: #{(expected_shapes - observed).inspect}"
    end
  end

  # Every Rack body_kind supported by ProbeApp must be exercised by at least
  # one authored scenario (issue #63).
  def test_rack_body_kinds_exercised_in_authored_scenarios
    expected_kinds = %w[
      array enumerable enumerable_no_close echo_input echo_input_no_close
      each_and_call each_and_call_no_close streaming streaming_no_close
      to_path hijack_full hijack_full_echo hijack_partial hijack_partial_nil
      hijack_partial_echo protocol_echo
      websocket_echo each_raises call_raises endless gated gated_stream
    ].sort
    observed = AUTHORED.flat_map { |s| Array(s.respond) }.compact.map(&:body_kind).uniq.sort

    assert_empty expected_kinds - observed,
                 "ProbeApp body_kinds missing from authored scenarios: #{(expected_kinds - observed).inspect}"
  end

  # A :choice verdict containing an :unsupported alternative acts as a silent
  # escape hatch (issue #57). Forbid :unsupported inside :choice across every
  # authored and generated scenario.
  def test_choice_verdicts_never_contain_unsupported
    offenders = []
    (AUTHORED + GENERATED).each do |scenario|
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      verdict.each_on_connection do |node|
        next unless node.choice?

        unsupported = node.leaves.select(&:unsupported?)
        next if unsupported.empty?

        offenders << "#{scenario.id} (#{node.requirement}): #{unsupported.map(&:reason).join(", ")}"
      end
    end

    assert_empty offenders, "choice verdicts must not contain unsupported alternatives"
  end

  # Connection-lifecycle requirements govern whether a connection closes or
  # stays persistent; each must be exercised by at least one multi-request
  # authored scenario so a follow-up request observes the outcome (issue #57).
  def test_connection_lifecycle_requirements_have_multi_request_scenarios
    lifecycle_ids = %w[
      HTTP-CONNECTION-CLOSE
      HTTP-1.0-CLOSE
      HTTP-TRANSFER-ENCODING-IN-1.0
      HTTP-TRANSFER-ENCODING-CLOSE
      HTTP-FRAMING-ERROR-CLOSE
      HTTP-READ-BODY-OR-CLOSE
      HTTP-CLOSE-AFTER-CLOSE-SENT
      HTTP-CONNECT-REJECT-CLOSE
      HTTP-PERSISTENT-CONNECTIONS
      HTTP-VERSION-MINOR
    ]
    known = oracle.requirements.keys
    assert_empty lifecycle_ids - known, "unknown lifecycle requirement IDs"

    multi_request = AUTHORED.select do |s|
      s.input.scan(%r{^[A-Z]+ \S+ HTTP/\d\.\d}m).size >= 2
    end
    cited = multi_request.flat_map do |s|
      JSON.generate(oracle.judge(s.input, respond: s.respond).raw).scan(/"([A-Z][A-Z0-9.-]+)"/).flatten & known
    end.uniq

    assert_empty lifecycle_ids - cited,
                 "connection-lifecycle requirements missing a multi-request scenario"
  end

  # Adversarial app-response framing matrix (issues #58 and #137): deterministic
  # pairwise covering design across protocol & connection, status codes,
  # methods, Rack body kinds, and app-supplied headers & early hints.
  def test_adversarial_response_framing_matrix_is_complete_and_supported
    matrix = RackProof::Generator.adversarial_response_matrix
    assert_equal matrix, RackProof::Generator.adversarial_response_matrix, "matrix must be deterministic"

    ids = matrix.map(&:id)
    assert_equal ids.uniq, ids, "matrix scenario IDs must be unique"

    axes = RackProof::Generator::ADVERSARIAL_RESPONSE_AXES
    cartesian = axes.map(&:size).reduce(:*)
    assert_operator matrix.size, :<, cartesian, "pairwise design should stay compact"
    assert_operator matrix.size, :<=, 250, "pairwise design should stay fast in CI"

    # Every pair of values across every pair of axes must appear in the matrix.
    tuples = matrix.map do |s|
      [
        s.description[/protocol=(\w+)/, 1].to_sym,
        s.description[/status=(\d+)/, 1].to_i,
        s.description[/method=(\w+)/, 1],
        s.description[/body_kind=(\w+)/, 1].to_sym,
        s.description[/framing=(\w+)/, 1].to_sym
      ]
    end
    (0...axes.size).each do |i|
      ((i + 1)...axes.size).each do |j|
        seen = tuples.each_with_object({}) { |t, h| h[[t[i], t[j]]] = true }
        axes[i].each do |vi|
          axes[j].each do |vj|
            assert seen[[vi, vj]], "missing pairwise combination axis[#{i}]=#{vi.inspect} x axis[#{j}]=#{vj.inspect}"
          end
        end
      end
    end

    # Zero unsupported verdicts across every cell and every verdict leaf, and
    # keep-alive cells must pair with a follow-up request on the same connection.
    matrix.each do |scenario|
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      refute_predicate verdict, :unsupported?, "#{scenario.id} judged unsupported"
      refute verdict.leaves.any?(&:unsupported?), "#{scenario.id} has an unsupported verdict leaf"

      proto = scenario.description[/protocol=(\w+)/, 1]
      if proto.end_with?("keepalive")
        assert_kind_of Array, scenario.respond, "#{scenario.id} must pair with a follow-up response"
        assert_equal 2, scenario.respond.size, "#{scenario.id} must have first + follow-up response"
      else
        assert_kind_of RackProof::Response, scenario.respond, "#{scenario.id} close cell must be a single response"
      end
    end

    # Verify TE-before-CL and CL-before-TE preserve exact Ruby Hash key order.
    te_first = matrix.find { |s| s.description.include?("status=200") && s.description.include?("framing=te_then_cl") }
    cl_first = matrix.find { |s| s.description.include?("status=200") && s.description.include?("framing=cl_then_te") }
    refute_nil te_first
    refute_nil cl_first
    first_resp_of = ->(s) { s.respond.is_a?(Array) ? s.respond.first : s.respond }
    te_keys = RackProof::ProbeApp.build_headers(
      RackProof::Response.encode_headers_for_app(first_resp_of.call(te_first).headers)
    ).keys
    cl_keys = RackProof::ProbeApp.build_headers(
      RackProof::Response.encode_headers_for_app(first_resp_of.call(cl_first).headers)
    ).keys
    assert_operator te_keys.index("transfer-encoding"), :<, te_keys.index("content-length")
    assert_operator cl_keys.index("content-length"), :<, cl_keys.index("transfer-encoding")

    # Verify early_hints_array preserves Array values through ProbeApp.build_headers.
    eh_arr = matrix.find { |s| s.description.include?("framing=early_hints_array") }
    refute_nil eh_arr
    hints_hash = RackProof::ProbeApp.build_headers(
      RackProof::Response.encode_headers_for_app(first_resp_of.call(eh_arr).early_hints.first)
    )
    assert_kind_of Array, hints_hash["link"]
    assert_equal 2, hints_hash["link"].size
  end

  def test_cli_collect_scenarios_includes_response_matrix_by_default
    require "rack_proof/cli"
    cli = RackProof::CLI.new([])
    base = { scenarios: File.join(RackProof::ROOT, "scenarios"), authored: false, grammar: false,
             response_matrix: true, generated: false, count: 0 }
    with_matrix = cli.send(:collect_scenarios, base, 1)
    assert_equal RackProof::Generator.adversarial_response_matrix.size, with_matrix.size

    without_matrix = cli.send(:collect_scenarios, base.merge(response_matrix: false), 1)
    assert_empty without_matrix
  end

  def test_http10_close_delimited_keep_alive_violates_http10_keep_alive_length
    now = Time.now.utc
    req = crlf("GET / HTTP/1.0\nHost: example.com\nConnection: keep-alive\n\n")
    resp = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello", body_kind: "enumerable")
    bad = crlf("HTTP/1.0 200 OK\nDate: #{now.httpdate}\nContent-Type: text/plain\nConnection: keep-alive\n\nhello")
    good_closed = crlf("HTTP/1.0 200 OK\nDate: #{now.httpdate}\nContent-Type: text/plain\nConnection: close\n\nhello")
    good_cl = crlf("HTTP/1.0 200 OK\nDate: #{now.httpdate}\nContent-Type: text/plain\nContent-Length: 5\nConnection: keep-alive\n\nhello")

    bad_findings = check_response(request: req, message: bad, own: false, closed: true,
                                  from: now.to_i - 1, to: now.to_i + 1, respond: resp)
    good_closed_findings = check_response(request: req, message: good_closed, own: false, closed: true,
                                          from: now.to_i - 1, to: now.to_i + 1, respond: resp)
    good_cl_findings = check_response(request: req, message: good_cl, own: false, closed: false,
                                      from: now.to_i - 1, to: now.to_i + 1, respond: resp)

    assert_includes bad_findings.map(&:requirement), "HTTP-1.0-KEEP-ALIVE-LENGTH"
    assert_empty good_closed_findings
    assert_empty good_cl_findings
  end

  def test_205_head_with_non_zero_content_length_violates_resp205_no_content
    now = Time.now.utc
    req = crlf("HEAD / HTTP/1.1\nHost: example.com\n\n")
    resp = RackProof::Response.new(status: 205, headers: [], body: "")
    bad = crlf("HTTP/1.1 205 Reset Content\nDate: #{now.httpdate}\nContent-Length: 5\n\n")
    good = crlf("HTTP/1.1 205 Reset Content\nDate: #{now.httpdate}\nContent-Length: 0\n\n")

    bad_findings = check_response(request: req, message: bad, own: false, closed: false,
                                  from: now.to_i - 1, to: now.to_i + 1, respond: resp)
    good_findings = check_response(request: req, message: good, own: false, closed: false,
                                   from: now.to_i - 1, to: now.to_i + 1, respond: resp)

    assert_includes bad_findings.map(&:requirement), "HTTP-RESPONSE-205-NO-CONTENT"
    assert_empty good_findings
  end

  def test_http10_transfer_encoding_and_early_hints_caught_by_judge_response
    now = Time.now.utc
    req = crlf("GET / HTTP/1.0\nHost: example.com\n\n")
    chunked = crlf("HTTP/1.1 200 OK\nDate: #{now.httpdate}\nTransfer-Encoding: chunked\n\n5\nhello\n0\n\n")
    early = crlf("HTTP/1.1 103 Early Hints\nLink: </a.css>; rel=preload\n\nHTTP/1.1 200 OK\nDate: #{now.httpdate}\nContent-Length: 2\n\nok")

    chunked_findings = check_response(request: req, message: chunked, own: false, closed: true,
                                      from: now.to_i - 1, to: now.to_i + 1)
    early_findings = check_response(request: req, message: early, own: false, closed: true,
                                    from: now.to_i - 1, to: now.to_i + 1)

    assert_includes chunked_findings.map(&:requirement), "HTTP-NO-CHUNKED-TO-1.0"
    assert_includes early_findings.map(&:requirement), "HTTP-NO-1XX-TO-1.0"
  end

  def test_empty_304_with_server_injected_content_length_zero_violates_resp304_content_length
    now = Time.now.utc
    req = crlf("GET / HTTP/1.1\nHost: example.com\nIf-None-Match: \"v1\"\n\n")
    resp_spec = RackProof::Response.new(status: 304, headers: [["etag", "\"v1\""]], body: "")
    bad = crlf("HTTP/1.1 304 Not Modified\nDate: #{now.httpdate}\nETag: \"v1\"\nContent-Length: 0\n\n")
    good = crlf("HTTP/1.1 304 Not Modified\nDate: #{now.httpdate}\nETag: \"v1\"\n\n")

    bad_findings = check_response(request: req, message: bad, own: false, closed: false,
                                  respond: resp_spec, from: now.to_i - 1, to: now.to_i + 1)
    good_findings = check_response(request: req, message: good, own: false, closed: false,
                                   respond: resp_spec, from: now.to_i - 1, to: now.to_i + 1)

    assert_includes bad_findings.map(&:requirement), "HTTP-RESPONSE-CONTENT-LENGTH-304"
    assert_empty good_findings
  end

  def test_205_with_content_violates_resp205_no_content
    now = Time.now.utc
    req = crlf("GET /reset HTTP/1.1\nHost: example.com\n\n")
    bad = crlf("HTTP/1.1 205 Reset Content\nDate: #{now.httpdate}\nContent-Length: 5\n\nhello")
    good = crlf("HTTP/1.1 205 Reset Content\nDate: #{now.httpdate}\nContent-Length: 0\n\n")

    bad_findings = check_response(request: req, message: bad, own: false, closed: false,
                                  from: now.to_i - 1, to: now.to_i + 1)
    good_findings = check_response(request: req, message: good, own: false, closed: false,
                                   from: now.to_i - 1, to: now.to_i + 1)

    assert_includes bad_findings.map(&:requirement), "HTTP-RESPONSE-205-NO-CONTENT"
    assert_empty good_findings
  end

  def test_alternatives_are_listed_where_the_standards_permit_them
    verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: a\nX-Folded: one\n  two\n\n"))

    assert_predicate verdict, :choice?
    assert_equal "HTTP-OBS-FOLD", verdict.requirement
    reject, deliver = verdict.alternatives
    assert_equal "status-400", reject.response
    assert_predicate deliver, :discouraged?
    assert_equal "SEC-OBS-FOLD", deliver.requirement
    folded = deliver.outcome.env.find { |e| e.key == "HTTP_X_FOLDED" }
    assert folded.permits?("one two")
    assert folded.permits?("one   two")
    refute folded.permits?("onetwo")
    refute folded.permits?("one\ttwo")
  end

  def test_bodies_are_framed
    by_length = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nContent-Length: 5\n\n") + "helloNEXT").leaves.find(&:accept?)
    chunked_verdict = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n3\nhel\n2;x\nlo\n0\n\n") + "NEXT")
    # A chunked body without Content-Length may be refused with 411.
    # or, like any request with content, with 413.
    assert_equal [[411], [413]], chunked_verdict.leaves.select(&:reject?).map { |r| r.raw.fetch("statuses") }.sort
    chunked = chunked_verdict.leaves.find(&:accept?)

    assert_equal "hello", by_length.body
    assert_equal by_length.raw.fetch("head_length") + 5, by_length.consumed
    assert_equal "hello", chunked.body
    assert_equal chunked.raw.fetch("head_length") + 22, chunked.consumed
    assert_equal ["5"], chunked.env.find { |e| e.key == "CONTENT_LENGTH" }.values
  end

  def test_an_incomplete_body_is_incomplete_not_accepted
    verdict = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nContent-Length: 5\n\n") + "hel")

    assert_predicate verdict, :incomplete?
    assert_equal "HTTP-BODY-INCOMPLETE", verdict.requirement
  end

  def test_connections_continue_where_each_request_ends
    first = crlf("POST / HTTP/1.1\nHost: a\nContent-Length: 3\n\n") + "abc"
    verdict = oracle.judge(first + crlf("GET /next HTTP/1.1\nHost: a\n\n"))

    delivery = verdict.leaves.find(&:accept?)
    assert_equal :next, delivery.after.kind
    assert_equal first.bytesize, delivery.after.offset
    following = verdict.continuations.fetch(first.bytesize)
    assert_equal "/next", following.request.target
  end

  # Every outcome a verdict permits, alternatives and discouraged ones
  # unwrapped.
  def leaves(verdict)
    case verdict.kind
    when :choice then verdict.alternatives.flat_map { |a| leaves(a) }
    when :discouraged then leaves(verdict.outcome)
    else [verdict]
    end
  end

  # RFC 9112 §6.1: "Regardless, the server MUST close the connection after
  # responding to such a request", a refusal for another reason included.
  def test_any_refusal_of_a_request_with_transfer_encoding_and_content_length_closes
    folded = crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\nContent-Length: 5\nX-F: a\n b\n\n0\n\n")
    refusals = leaves(oracle.judge(folded)).select { |v| v.kind == :reject }

    refute_empty refusals
    refusals.each do |refusal|
      assert_equal [:close, "HTTP-TRANSFER-ENCODING-CLOSE"], [refusal.after.kind, refusal.after.requirement]
    end
  end

  # RFC 9112 §3.3: without Host, the target URI's authority is empty.
  def test_an_http10_request_without_host_may_be_refused_for_its_empty_authority
    without = leaves(oracle.judge(crlf("GET / HTTP/1.0\n\n")))

    assert(without.any? { |v| v.kind == :reject && v.requirement == "HTTP-EMPTY-AUTHORITY" })
    assert(without.any? { |v| v.kind == :accept })
    assert_equal :accept, oracle.judge(crlf("GET / HTTP/1.0\nHost: a\n\n")).kind
    assert_equal "HTTP-HOST-MISSING", oracle.judge(crlf("GET / HTTP/1.1\n\n")).requirement
  end

  def test_a_close_ends_the_connection
    verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: a\nConnection: close\n\nGET / HTTP/1.1\nHost: a\n\n"))

    assert_equal :close, verdict.after.kind
    assert_equal "HTTP-CONNECTION-CLOSE", verdict.after.requirement
    assert_empty verdict.continuations
  end

  def test_responses_follow_from_what_the_application_returns
    respond = RackProof::Response.new(status: 204, headers: [], body: "")
    verdict = oracle.judge(crlf("DELETE / HTTP/1.0\nHost: a\n\n"), respond: respond)
    expected = verdict.expected_response

    assert_equal 204, expected.status
    assert_equal :none, expected.content
    assert_equal %w[transfer-encoding content-length transfer-encoding], expected.forbidden.map(&:first)
    assert_equal "HTTP-NO-1XX-TO-1.0", expected.no_interim
  end

  def test_early_hints_and_multi_value_headers_are_modeled_in_response_expectation
    respond = RackProof::Response.new(
      status: 200,
      headers: [%w[content-type text/html], %w[x-multi one], %w[x-multi two], %w[set-cookie a=1], %w[set-cookie b=2]],
      body: "ok",
      early_hints: [[["link", "</app.css>; rel=preload; as=style"]]]
    )
    verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: a\n\n"), respond: respond)
    expected = verdict.expected_response

    assert_equal ["x-multi"], expected.joinable_headers
    assert_equal "RACK-RESPONSE-ARRAY-HEADERS", expected.multi_header_requirement
    assert_equal [[["link", "</app.css>; rel=preload; as=style"]]], expected.early_hints
    assert_equal "RACK-EARLY-HINTS-PAYLOAD", expected.early_hints_requirement
  end

  def test_input_modes_and_response_finished_error_emit_rack_facts
    req = crlf("POST / HTTP/1.1\nHost: a\nContent-Length: 18\n\n") + "line1\nline2\r\nline3"
    gets_verdict = oracle.judge(req, respond: RackProof::Response.new(input_mode: "gets")).leaves.find(&:accept?)
    gets_fact = gets_verdict.facts.find { |f| f.key == "rack.input.gets" }
    assert_equal ["ok:3"], gets_fact.values
    assert_equal "RACK-INPUT-GETS", gets_fact.requirement

    err_verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: a\n\n"),
                               respond: RackProof::Response.new(response_finished: true, raise_error: true))
    assert_equal :server_error, err_verdict.expected_response.content
    assert_equal 500, err_verdict.expected_response.status
    assert_equal ["exception,exception"], err_verdict.facts.find { |f| f.key == "response_finished.error" }.values
    assert_equal ["second,first"], err_verdict.facts.find { |f| f.key == "response_finished.order" }.values
  end

  def test_a_content_length_that_is_not_the_bodys_length_is_a_choice
    request = crlf("GET / HTTP/1.1\nHost: a\n\n")
    respond = ->(length, body, **more) { RackProof::Response.new(headers: [["content-length", length]], body: body, **more) }

    short = oracle.judge(request, respond: respond.call("10", "hello"))
    assert_equal :choice, short.kind
    assert_equal "SEC-RESPONSE-LENGTH-MISMATCH", short.requirement
    cut, corrected, refused = short.alternatives
    assert_equal :cut_short, cut.expected_response.content
    assert_nil cut.expected_response.content_prefix
    assert_equal :close, cut.after.kind
    assert_equal "SEC-RESPONSE-LENGTH-MISMATCH", cut.after.requirement
    assert_includes cut.expected_response.headers, %w[content-length 10]
    assert_equal :application, corrected.expected_response.content
    refute_includes corrected.expected_response.headers.map(&:first), "content-length"
    assert_equal :next, corrected.after.kind
    assert_equal :server_error, refused.expected_response.content

    long = oracle.judge(request, respond: respond.call("5", "helloworld"))
    truncated, abandoned, corrected, refused = long.alternatives
    assert_equal [:application, 5], [truncated.expected_response.content, truncated.expected_response.content_prefix]
    assert_equal :next, truncated.after.kind
    assert_equal [:cut_short, 5], [abandoned.expected_response.content, abandoned.expected_response.content_prefix]
    assert_equal :close, abandoned.after.kind
    assert_equal :application, corrected.expected_response.content
    assert_equal :server_error, refused.expected_response.content
  end

  def test_only_content_the_application_sends_can_be_mismatched
    request = crlf("GET / HTTP/1.1\nHost: a\n\n")
    respond = ->(length, body, **more) { RackProof::Response.new(headers: [["content-length", length]], body: body, **more) }

    assert_equal :accept, oracle.judge(request, respond: respond.call("5", "hello")).kind
    assert_equal :accept, oracle.judge(request, respond: respond.call("5", "", status: 304)).kind
    assert_equal :accept, oracle.judge(request, respond: respond.call("5", "", status: 204)).kind
    malformed_cl = oracle.judge(request, respond: respond.call("five", "hello!"))
    assert_equal :choice, malformed_cl.kind
    assert_equal "HTTP-RESPONSE-SYNTAX", malformed_cl.requirement
    assert_equal :accept, oracle.judge(request, respond: respond.call("9", "hello", raise_error: true)).kind
    assert_equal :accept, oracle.judge(request.sub("GET", "HEAD"), respond: respond.call("9", "hello")).kind
    # The probe application's own body has no length the oracle knows.
    assert_equal :accept, oracle.judge(request, respond: RackProof::Response.new(headers: [%w[content-length 9]])).kind
    non_mismatch_generated = GENERATED.reject { |s| s.description&.include?("cl_mismatch_") }
    non_mismatch_generated.each { |s| refute_includes JSON.generate(oracle.judge(s.input, respond: s.respond).raw.except("response_rules")), "LENGTH-MISMATCH" }
  end

  def test_generation_is_reproducible
    again = RackProof::Generator.new(seed: SEED).take(GENERATED.length)

    assert_equal GENERATED, again
    refute_equal GENERATED.first(20), RackProof::Generator.new(seed: SEED + 1).take(20)
  end

  def test_generated_scenarios_cover_multi_request_connections
    multi = GENERATED.select do |s|
      verdict = oracle.judge(s.input, respond: s.respond)
      verdict.continuations.any? { |offset, _| offset < s.input.bytesize }
    end
    three_request = multi.select do |s|
      verdict = oracle.judge(s.input, respond: s.respond)
      verdict.continuations.any? do |offset, next_verdict|
        offset < s.input.bytesize && next_verdict.continuations.any? { |next_offset, _| offset + next_offset < s.input.bytesize }
      end
    end

    refute_empty multi, "expected generated multi-request connections"
    refute_empty three_request, "expected generated 3-request connections"
  end

  def test_generated_scenarios_cover_steps_respond_and_half_close
    with_steps = GENERATED.select(&:steps)
    with_wait = with_steps.select { |s| s.steps.any?(&:wait_for_response) }
    with_respond = GENERATED.select(&:respond)
    responses = with_respond.flat_map { |s| Array(s.respond) }
    with_half_close = GENERATED.select(&:half_close)
    half_close_kinds = with_half_close.map { |s| oracle.judge(s.input, respond: s.respond).kind }.uniq

    refute_empty with_wait, "expected generated sequential steps with wait_for_response"
    refute_empty with_respond, "expected generated scenarios with respond specs"
    assert_includes responses.map(&:status), 204
    assert_includes responses.map(&:status), 304
    assert_includes responses.map(&:status), 404
    assert responses.any? { |r| !r.reads_body }, "expected generated unread-body respond spec"
    assert responses.any?(&:response_finished), "expected generated response_finished spec"
    assert responses.any?(&:early_hints), "expected generated early_hints spec"
    %w[array enumerable each_and_call streaming].each do |kind|
      assert_includes responses.map(&:body_kind), kind
    end
    assert responses.any? { |r| r.headers.count { |n, _| n == "set-cookie" } > 1 }, "expected repeated Set-Cookie"
    assert responses.any? { |r| r.headers.any? { |n, _| n.start_with?("rack.") } }, "expected hidden rack.* header"

    refute_empty with_half_close, "expected generated half_close scenarios"
    assert_includes half_close_kinds, :accept
    assert_includes half_close_kinds, :incomplete
  end

  def check_response(request:, message:, own: false, closed: true, from: 0, to: 0, respond: nil)
    oracle.send(:check_response, request: request, message: message, own: own, closed: closed,
                                 from: from, to: to, respond: respond)
  end

  def test_transfer_encoding_quoted_string_commas
    quoted_unknown = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: foo;a=\"x,y\", chunked\n\n0\n\n"))
    assert_predicate quoted_unknown, :choice?
    assert_equal "RACK-INPUT-BODY", quoted_unknown.requirement
    assert_includes quoted_unknown.leaves.map(&:statuses), [501]

    escaped_quote = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: foo;a=\"x\\\",y\", chunked\n\n0\n\n"))
    assert_predicate escaped_quote, :choice?
    assert_includes escaped_quote.leaves.map(&:statuses), [501]

    chunked_quoted_param = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked;a=\"x,y\"\n\n0\n\n"))
    assert_predicate chunked_quoted_param, :choice?
    assert_equal "HTTP-CHUNKED-PARAMETERS", chunked_quoted_param.requirement
    assert chunked_quoted_param.leaves.any?(&:accept?)
  end

  def test_transfer_encoding_invalid_syntax_rejected_400_and_close
    [
      "chunked garbage",
      "chunked[bad]",
      "chunked;",
      "chunked;foo",
      "chunked;foo=",
      "chunked;foo=\"unterminated",
      "foo;bad, chunked"
    ].each do |value|
      verdict = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: #{value}\n\n0\n\n"))

      assert_predicate verdict, :reject?, "expected reject for Transfer-Encoding: #{value}"
      assert_equal "HTTP-TRANSFER-ENCODING-NOT-CHUNKED", verdict.requirement, value
      assert_equal "status-400", verdict.response, value
      assert_equal [:close, "HTTP-FRAMING-ERROR-CLOSE"], [verdict.after.kind, verdict.after.requirement], value
    end
  end

  def test_transfer_encoding_duplicate_chunked_and_order_of_checks
    [
      crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked, chunked\n\n"),
      crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked, chunked\n\n5\nhel"),
      crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked, chunked\n\n0\n\n"),
      crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\nTransfer-Encoding: chunked\n\n0\n\n")
    ].each do |input|
      verdict = oracle.judge(input)

      assert_predicate verdict, :reject?, input.inspect
      assert_equal "HTTP-TRANSFER-ENCODING-NOT-CHUNKED", verdict.requirement
      assert_equal "status-400", verdict.response
      assert_equal [:close, "HTTP-FRAMING-ERROR-CLOSE"], [verdict.after.kind, verdict.after.requirement]
    end

    bogus_no_body = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: bogus, chunked\n\n"))
    assert_predicate bogus_no_body, :choice?
    assert bogus_no_body.leaves.all?(&:reject?)
    assert_includes bogus_no_body.leaves.map(&:statuses), [501]

    bogus_partial = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: bogus, chunked\n\n5\nhel"))
    assert_predicate bogus_partial, :choice?
    assert bogus_partial.leaves.all?(&:reject?)
    assert_includes bogus_partial.leaves.map(&:statuses), [501]

    gzip_no_body = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: gzip, chunked\n\n"))
    assert_predicate gzip_no_body, :choice?
    assert_includes gzip_no_body.leaves.select(&:reject?).map(&:statuses), [501]
    assert gzip_no_body.leaves.all?(&:reject?)
  end

  def test_connect_authority_form_supports_ipv6_and_validates_port_range
    [
      ["[::1]:443", "[::1]:443"],
      ["[::ffff:192.0.2.1]:443", "[::ffff:192.0.2.1]:443"],
      ["[v1.fe80::a+en1]:443", "[v1.fe80::a+en1]:443"],
      ["127.0.0.1:443", "127.0.0.1:443"],
      ["example.com:1", "example.com:1"],
      ["example.com:65535", "example.com:65535"]
    ].each do |target, host|
      verdict = oracle.judge(crlf("CONNECT #{target} HTTP/1.1\nHost: #{host}\n\n"))
      accepted = verdict.leaves.find(&:accept?)

      refute_nil accepted, "expected CONNECT #{target} to be deliverable"
      assert_equal [target], accepted.env.find { |e| e.key == "PATH_INFO" }.values
    end

    [
      ["example.com:0", "example.com"],
      ["example.com:65536", "example.com"],
      ["example.com:99999", "example.com"],
      ["[::1]:", "[::1]"],
      ["[::1]:abc", "[::1]"],
      ["[::1]:0", "[::1]"],
      ["[::1]:65536", "[::1]"]
    ].each do |target, host|
      verdict = oracle.judge(crlf("CONNECT #{target} HTTP/1.1\nHost: #{host}\n\n"))

      assert verdict.leaves.none?(&:accept?), "expected CONNECT #{target} not to be deliverable"
      assert_equal "HTTP-CONNECT-PORT", verdict.requirement, target
    end
  end

  def test_absolute_form_userinfo_validation_and_default_port_comparison
    [
      "http://a@b@example.com/",
      "http://user%zz@example.com/",
      "http://user%2@example.com/"
    ].each do |target|
      verdict = oracle.judge(crlf("GET #{target} HTTP/1.1\nHost: example.com\n\n"))

      assert verdict.leaves.none?(&:accept?), "expected #{target} to be rejected"
      assert_equal "RACK-PATH-INFO-FORM", verdict.requirement, target
    end

    valid_userinfo = oracle.judge(crlf("GET http://user%20name:pass@example.com/ HTTP/1.1\nHost: example.com\n\n"))
    assert_equal "HTTP-TARGET-USERINFO", valid_userinfo.requirement

    ipv6_abs = oracle.judge(crlf("GET http://[::1]:8080/x HTTP/1.1\nHost: [::1]:8080\n\n"))
    assert_predicate ipv6_abs, :accept?
  end

  def test_rfc6874_ipv6_zone_id_host_is_permitted_choice
    [
      "[fe80::1%25eth0]",
      "[fe80::1%25eth0]:8080",
      "[fe80::a%25en%201]",
      "[::1%25lo0]"
    ].each do |host|
      verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: #{host}\n\n"))
      assert_predicate verdict, :choice?, "expected choice for Host: #{host}"
      assert_equal "HTTP-HOST-IPV6-ZONE-ID", verdict.requirement, host
      assert verdict.leaves.any?(&:accept?), "expected accept alternative for Host: #{host}"
      reject_leaf = verdict.leaves.find(&:reject?)
      refute_nil reject_leaf, "expected reject alternative for Host: #{host}"
      assert_equal "HTTP-HOST-IPV6-ZONE-ID", reject_leaf.requirement, host
      assert_equal "status-400", reject_leaf.response, host
    end

    abs_zone = oracle.judge(crlf("GET http://[fe80::1%25eth0]/x HTTP/1.1\nHost: [fe80::1%25eth0]\n\n"))
    assert_predicate abs_zone, :choice?
    assert_equal "HTTP-HOST-IPV6-ZONE-ID", abs_zone.requirement

    [
      "[fe80::1%eth0]",
      "[fe80::1%25]",
      "[fe80::1%25eth%ZZ]",
      "[fe80::1%25eth/0]",
      "[1::2::3%25eth0]",
      "[fe80::1%25eth0]:abc"
    ].each do |bad_host|
      verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: #{bad_host}\n\n"))
      assert_predicate verdict, :reject?, "expected reject for Host: #{bad_host}"
      assert_equal "HTTP-HOST-INVALID", verdict.requirement, bad_host
    end
  end

  def test_response_interim_syntax_checks
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    now = Time.now.to_i
    good_final = "HTTP/1.1 200 OK\r\ndate: #{Time.at(now).httpdate}\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}"

    assert_empty check_response(request: req, message: "HTTP/1.1 103 Early Hints\r\nlink: </a.css>; rel=preload\r\n\r\n#{good_final}",
                                from: now, to: now)

    [
      "HTTP/1.1 103\r\n\r\n#{good_final}",
      "HTTP/1.1 103 Early Hints\nlink: </a.css>; rel=preload\r\n\r\n#{good_final}",
      "HTTP/1.1 103 Early Hints\r\nnot a field\r\n\r\n#{good_final}",
      "HTTP/1.1 103 Early Hints\r\n folded: value\r\n\r\n#{good_final}"
    ].each do |msg|
      violations = check_response(request: req, message: msg, from: now, to: now).map(&:requirement)

      assert_includes violations, "HTTP-RESPONSE-SYNTAX", msg.inspect
    end
  end

  def test_response_chunked_trailing_octets_and_content_length_validation
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    head_req = crlf("HEAD / HTTP/1.1\nHost: example.com\n\n")
    now = Time.now.to_i
    date = Time.at(now).httpdate
    respond_stream = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello",
                                             body_kind: "enumerable")

    good_chunked = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    assert_empty check_response(request: req, message: good_chunked, from: now, to: now, respond: respond_stream)

    trailing_chunked = "#{good_chunked}GARBAGE"
    assert_includes check_response(request: req, message: trailing_chunked, from: now, to: now, respond: respond_stream).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"

    # Invalid Content-Length syntax
    bad_cl = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: application/json\r\ncontent-length: abc\r\n\r\n{}"
    assert_includes check_response(request: req, message: bad_cl, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"
    bad_cl_head = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: application/json\r\ncontent-length: abc\r\n\r\n"
    assert_includes check_response(request: head_req, message: bad_cl_head, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"

    # Truncated and overlong Content-Length bodies (both application and own error responses)
    short_200 = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: application/json\r\ncontent-length: 5\r\n\r\nhel"
    assert_includes check_response(request: req, message: short_200, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"
    long_200 = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}EXTRA"
    assert_includes check_response(request: req, message: long_200, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"
    short_400 = "HTTP/1.1 400 Bad Request\r\ndate: #{date}\r\ncontent-type: text/plain\r\ncontent-length: 10\r\n\r\nbad"
    assert_includes check_response(request: req, message: short_400, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"
    long_400 = "HTTP/1.1 400 Bad Request\r\ndate: #{date}\r\ncontent-type: text/plain\r\ncontent-length: 3\r\n\r\nbadEXTRA"
    assert_includes check_response(request: req, message: long_400, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"

    # HEAD and 304 have no content, so Content-Length with empty body is valid
    good_head = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: application/json\r\ncontent-length: 5\r\n\r\n"
    assert_empty check_response(request: head_req, message: good_head, from: now, to: now)
    good_304 = "HTTP/1.1 304 Not Modified\r\ndate: #{date}\r\ncontent-length: 5\r\n\r\n"
    respond_304 = RackProof::Response.new(status: 304, headers: [], body: "")
    assert_empty check_response(request: req, message: good_304, from: now, to: now, respond: respond_304)
  end

  def test_malformed_head_response_does_not_require_body_or_explanation
    now = Time.now.to_i
    date = Time.at(now).httpdate
    empty_400 = "HTTP/1.1 400 Bad Request\r\ndate: #{date}\r\ncontent-length: 0\r\n\r\n"
    sized_head_400 = "HTTP/1.1 400 Bad Request\r\ndate: #{date}\r\ncontent-type: text/html\r\ncontent-length: 158\r\n\r\n"

    [
      crlf("HEAD /path HTTP/11\nHost: example.com\n\n"),
      crlf("HEAD /path HTTP/1.1\nhOsT(x: example.com\n\n")
    ].each do |malformed_head|
      assert_empty check_response(request: malformed_head, message: empty_400, own: true, from: now, to: now)
      assert_empty check_response(request: malformed_head, message: sized_head_400, own: true, from: now, to: now)
    end

    malformed_get = crlf("GET /path HTTP/11\nHost: example.com\n\n")
    assert_includes check_response(request: malformed_get, message: empty_400, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-ERROR-RESPONSE-EXPLANATION"
    assert_includes check_response(request: malformed_get, message: sized_head_400, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"
  end

  def test_imf_fixdate_validates_calendar_days_and_weekday
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    msg_with_date = lambda do |date_str|
      "HTTP/1.1 200 OK\r\ndate: #{date_str}\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{}"
    end

    # Valid leap day and historical dates (matching weekday)
    [
      ["Thu, 29 Feb 2024 00:00:00 GMT", Time.utc(2024, 2, 29).to_i],
      ["Tue, 29 Feb 2000 00:00:00 GMT", Time.utc(2000, 2, 29).to_i],
      ["Sun, 06 Nov 1994 08:49:37 GMT", Time.utc(1994, 11, 6, 8, 49, 37).to_i]
    ].each do |date_str, ts|
      violations = check_response(request: req, message: msg_with_date.call(date_str), from: ts, to: ts).map(&:requirement)

      refute_includes violations, "HTTP-RESPONSE-DATE-FORMAT", date_str
    end

    # Invalid calendar dates and mismatched weekdays
    [
      "Sat, 29 Feb 2025 00:00:00 GMT",  # 2025 is not a leap year
      "Thu, 29 Feb 1900 00:00:00 GMT",  # 1900 is not a leap year
      "Fri, 31 Apr 2026 00:00:00 GMT",  # April has 30 days
      "Mon, 31 Jun 2026 00:00:00 GMT",  # June has 30 days
      "Mon, 06 Nov 1994 08:49:37 GMT",  # 1994-11-06 was Sunday, not Monday
      "Fri, 29 Feb 2024 00:00:00 GMT"   # 2024-02-29 was Thursday, not Friday
    ].each do |date_str|
      violations = check_response(request: req, message: msg_with_date.call(date_str), from: 0, to: 0).map(&:requirement)

      assert_includes violations, "HTTP-RESPONSE-DATE-FORMAT", date_str
    end
  end

  def test_bare_cr_in_request_line_does_not_trigger_field_value_control
    in_req_line = oracle.judge("GET\r/\rHTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert_predicate in_req_line, :choice?
    assert_equal "HTTP-LINE-TERMINATOR", in_req_line.requirement
    refute_includes in_req_line.flatten.select(&:discouraged?).map(&:requirement), "SEC-FIELD-VALUE-CONTROL"
    assert in_req_line.leaves.any?(&:accept?)

    in_field_value = oracle.judge("GET / HTTP/1.1\r\nHost: example.com\r\nX-Odd: a\rb\r\n\r\n")
    assert_predicate in_field_value, :choice?
    assert_includes in_field_value.flatten.select(&:discouraged?).map(&:requirement), "SEC-FIELD-VALUE-CONTROL"
  end

  def test_chunked_trailer_nul_and_ctl_leniency_and_security_policy
    trailer_nul = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\x00b\r\n\r\n".b)
    assert_predicate trailer_nul, :choice?
    assert_equal "HTTP-FIELD-VALUE-NUL", trailer_nul.requirement
    assert trailer_nul.leaves.any?(&:accept?)
    assert_includes trailer_nul.flatten.select(&:discouraged?).map(&:requirement), "SEC-FIELD-VALUE-CONTROL"

    trailer_ctl = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\x01b\r\n\r\n".b)
    assert_predicate trailer_ctl, :choice?
    assert_equal "HTTP-FIELD-VALUE-CONTROL", trailer_ctl.requirement
    assert trailer_ctl.leaves.any?(&:accept?)
    assert_includes trailer_ctl.flatten.select(&:discouraged?).map(&:requirement), "SEC-FIELD-VALUE-CONTROL"
  end

  def test_trace_without_body_permits_server_handled_200_but_with_body_does_not
    plain = leaves(oracle.judge(crlf("TRACE / HTTP/1.1\nHost: a\n\n")))
    assert(plain.any? { |v| v.reject? && v.requirement == "HTTP-TRACE-LOOPBACK" && v.statuses == [200] })

    with_body = oracle.judge(crlf("TRACE / HTTP/1.1\nHost: a\nContent-Length: 5\n\n") + "hello")
    refute(leaves(with_body).any? { |v| v.requirement == "HTTP-TRACE-LOOPBACK" && v.statuses == [200] })
    assert(leaves(with_body).any? { |v| v.reject? && v.requirement == "HTTP-TRACE-LOOPBACK" && v.response == "status-400" })
  end

  def test_expect_continue_requires_body_and_advertises_close_rule
    cl = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nContent-Length: 5\nExpect: 100-continue\n\n") + "hello").leaves.find(&:accept?)
    assert_equal "HTTP-EXPECT-CONTINUE", cl.expected_response.expect_continue
    assert_equal "HTTP-CLOSE-ANNOUNCED", cl.expected_response.expect_continue_close_announced

    chunked = oracle.judge(crlf("POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\nExpect: 100-continue\n\n5\nhello\n0\n\n")).leaves.find(&:accept?)
    assert_equal "HTTP-EXPECT-CONTINUE", chunked.expected_response.expect_continue

    no_body = oracle.judge(crlf("GET / HTTP/1.1\nHost: a\nExpect: 100-continue\n\n"))
    assert_nil no_body.expected_response.expect_continue
  end

  def test_206_after_200_requires_same_validators
    first = crlf("GET /page HTTP/1.1\nHost: a\n\n")
    second = crlf("GET /page HTTP/1.1\nHost: a\nRange: bytes=0-4\n\n")
    responds = [
      RackProof::Response.new(status: 200, headers: [%w[etag "v1"]], body: "hello world"),
      RackProof::Response.new(status: 206, headers: [%w[content-range bytes\ 0-4/11], %w[etag "v1"]], body: "hello")
    ]
    verdict = oracle.judge(first + second, respond: responds)
    follow = verdict.continuations.fetch(first.bytesize)
    same = follow.expected_response.same_validators_as

    assert_equal "HTTP-RESPONSE-206-FIELDS", same.fetch("requirement")
    assert_equal %w[cache-control content-encoding content-language content-location content-type date etag expires last-modified vary],
                 same.fetch("fields").sort

    # With If-Range, only the validator/cache fields are required (not other representation headers).
    second_if_range = crlf("GET /page HTTP/1.1\nHost: a\nRange: bytes=0-4\nIf-Range: \"v1\"\n\n")
    verdict_ir = oracle.judge(first + second_if_range, respond: responds)
    same_ir = verdict_ir.continuations.fetch(first.bytesize).expected_response.same_validators_as

    assert_equal "HTTP-RESPONSE-206-FIELDS", same_ir.fetch("requirement")
    assert_equal %w[cache-control content-location date etag expires vary], same_ir.fetch("fields").sort
  end

  # A gated body must report that its wait was released, where the response
  # has content for an HTTP/1.1 client to receive.
  def test_gated_bodies_require_the_gate_to_be_released
    gate = lambda do |request, **respond|
      verdict = oracle.judge(crlf(request), respond: RackProof::Response.new(**respond))
      verdict.facts.select { |f| f.key.end_with?(".gate") }
                   .map { |f| [f.key, f.values, f.requirement, f.presence] }
    end
    get = "GET / HTTP/1.1\nHost: a\n\n"
    required = [["body.gate", ["released"], "SEC-STREAMING-NOT-BUFFERED", :required]]

    assert_equal required, gate.call(get, body: "hello", body_kind: "gated")
    assert_equal required, gate.call(get, body: "hello", body_kind: "gated_stream")
    # The application's default body has content too.
    assert_equal required, gate.call(get, body_kind: "gated")
    assert_empty gate.call(get, body: "hello", body_kind: "enumerable")
    # Nothing to receive: no content, or none for this request.
    assert_empty gate.call(get, body: "", body_kind: "gated")
    assert_empty gate.call(get, status: 204, body: "hello", body_kind: "gated")
    assert_empty gate.call(get, status: 304, body: "hello", body_kind: "gated_stream")
    assert_empty gate.call("HEAD / HTTP/1.1\nHost: a\n\n", body: "hello", body_kind: "gated")
    # An HTTP/1.0 client may be sent a body collected whole.
    assert_empty gate.call("GET / HTTP/1.0\n\n", body: "hello", body_kind: "gated")
    assert_empty gate.call(get, body: "hello", body_kind: "gated", raise_error: true)
  end

  def test_gated_bodies_keep_the_rules_of_their_kind
    get = crlf("GET / HTTP/1.1\nHost: a\n\n")
    calls = lambda do |kind|
      verdict = oracle.judge(get, respond: RackProof::Response.new(body: "hello", body_kind: kind))
      [verdict.facts.reject { |f| f.key.end_with?(".gate") }.map { |f| [f.key, f.values, f.requirement] },
       verdict.expected_response.content_requirement]
    end

    assert_equal calls.call("enumerable"), calls.call("gated")
    assert_equal calls.call("streaming"), calls.call("gated_stream")
  end

  # A server need not offer rack.early_hints, so the fact may be absent; when
  # the application did wait, the wait must have been released.
  def test_gated_early_hints_must_be_released_when_offered
    hints = [[["link", "</app.css>; rel=preload; as=style"]]]
    gate = lambda do |request, **respond|
      verdict = oracle.judge(crlf(request), respond: RackProof::Response.new(body: "ok", **respond))
      verdict.facts.select { |f| f.key == "early_hints.gate" }.map { |f| [f.values, f.requirement, f.presence] }
    end
    get = "GET / HTTP/1.1\nHost: a\n\n"

    assert_equal [[["released"], "SEC-STREAMING-NOT-BUFFERED", :optional]], gate.call(get, early_hints: hints, gate_hints: true)
    assert_equal [[["released"], "SEC-STREAMING-NOT-BUFFERED", :optional]],
                 gate.call("HEAD / HTTP/1.1\nHost: a\n\n", early_hints: hints, gate_hints: true)
    assert_empty gate.call(get, early_hints: hints)
    assert_empty gate.call(get, gate_hints: true)
    # No 1xx response is sent to an HTTP/1.0 client.
    assert_empty gate.call("GET / HTTP/1.0\n\n", early_hints: hints, gate_hints: true)
  end

  def test_a_body_that_raises_is_cut_short_or_answered_with_5xx
    request = crlf("GET / HTTP/1.1\nHost: a\n\n")
    %w[each_raises call_raises].each do |kind|
      respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "partial",
                                        body_kind: kind, response_finished: true)
      verdict = oracle.judge(request, respond: respond)
      assert_equal :choice, verdict.kind
      assert_equal "SEC-BODY-ERROR-NOT-COMPLETED", verdict.requirement
      cut, failed = verdict.alternatives

      assert_equal :cut_short, cut.expected_response.content
      assert_equal 200, cut.expected_response.status
      assert_equal "SEC-BODY-ERROR-NOT-COMPLETED", cut.expected_response.content_requirement
      assert_equal [["content-type", "text/plain"]], cut.expected_response.headers
      assert_equal :close, cut.after.kind
      assert_equal "SEC-BODY-ERROR-NOT-COMPLETED", cut.after.requirement

      assert_equal :server_error, failed.expected_response.content
      assert_equal 500, failed.expected_response.status
      assert_equal :next, failed.after.kind

      [cut, failed].each do |alternative|
        assert_equal ["exception,exception"], alternative.facts.find { |f| f.key == "response_finished.error" }.values
        closed = alternative.facts.find { |f| f.key == "body.calls" && f.requirement == "RACK-BODY-CLOSED" }
        assert_equal :required, closed.presence
      end
    end
  end

  def test_a_response_without_content_need_not_consume_a_body_that_raises
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "partial",
                                      body_kind: "each_raises", response_finished: true)
    verdict = oracle.judge(crlf("HEAD / HTTP/1.1\nHost: a\n\n"), respond: respond)
    whole, failed = verdict.alternatives

    assert_equal :none, whole.expected_response.content
    assert_equal :next, whole.after.kind
    assert_equal ["nil,nil", "exception,exception"], whole.facts.find { |f| f.key == "response_finished.error" }.values
    assert_equal :server_error, failed.expected_response.content
    assert_nil failed.expected_response.length_of_application_body
  end

  def test_an_unterminated_response_is_as_written_only_when_the_body_raised
    request = crlf("GET / HTTP/1.1\nHost: a\n\n")
    message = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\n" \
              "transfer-encoding: chunked\r\n\r\n7\r\npartial\r\n"
    judge = lambda do |kind, own: false|
      respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "partial", body_kind: kind)
      oracle.method(:check_response).call(request: request, message: message, own: own, closed: true,
                            from: Time.now.to_i, to: Time.now.to_i, respond: own ? nil : respond).map(&:requirement)
    end

    assert_empty judge.call("each_raises")
    assert_empty judge.call("call_raises")
    assert_includes judge.call("enumerable"), "HTTP-RESPONSE-SYNTAX"
    assert_includes judge.call("each_raises", own: true), "HTTP-RESPONSE-SYNTAX"
  end

  REQ = "GET / HTTP/1.1\r\nHost: a\r\n\r\n"

  def test_a_field_that_cannot_be_written_is_refused_or_left_out
    [["x-test", "a\r\nx-injected: 1"], ["x-test", "a\nb"], ["x-test", "a\rb"], ["x-test", "a\0b"],
     ["x test", "a"], ["x-test:y", "a"], ["", "a"]].each do |name, value|
      respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], [name, value]], body: "ok")
      verdict = oracle.judge(REQ, respond: respond)

      assert_predicate verdict, :choice?, [name, value].inspect
      assert_equal "SEC-RESPONSE-FIELD-INJECTION", verdict.requirement
      delivered, refused = verdict.alternatives
      assert_equal :server_error, refused.expected_response.content
      assert_equal "SEC-RESPONSE-FIELD-INJECTION", refused.response_requirement
      assert_equal 200, delivered.expected_response.status
      assert_equal :application, delivered.expected_response.content
      assert_equal [%w[content-type text/plain]], delivered.expected_response.headers
    end
  end

  def test_fields_that_can_be_written_are_expected_as_before
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], ["x-test", "a\tb c"]], body: "ok")
    verdict = oracle.judge(REQ, respond: respond)

    assert_predicate verdict, :accept?
    assert_includes verdict.expected_response.headers, ["x-test", "a\tb c"]
  end

  def test_an_invalid_status_is_answered_with_a_server_error
    [0, 99].each do |status|
      verdict = oracle.judge(REQ, respond: RackProof::Response.new(status: status, headers: [], body: "ok"))

      assert_predicate verdict, :accept?, status.to_s
      assert_equal :server_error, verdict.expected_response.content
      assert_equal "RACK-RESPONSE-STATUS-INTEGER", verdict.response_requirement
      assert_empty verdict.expected_response.forbidden
    end
    [1000, 20_000].each do |status|
      verdict = oracle.judge(REQ, respond: RackProof::Response.new(status: status, headers: [], body: "ok"))

      assert_predicate verdict, :accept?, status.to_s
      assert_equal :server_error, verdict.expected_response.content
      assert_equal "SEC-RESPONSE-STATUS-INVALID", verdict.response_requirement
      assert_empty verdict.expected_response.forbidden
    end
    # Non-final 1xx (e.g. 100) cannot be sent as a standalone final response:
    # refused under HTTP-RESPONSE-STATUS-RANGE on HTTP/1.1 and HTTP-NO-1XX-TO-1.0 on HTTP/1.0.
    v100_11 = oracle.judge(REQ, respond: RackProof::Response.new(status: 100, headers: [], body: ""))
    assert_predicate v100_11, :accept?
    assert_equal :server_error, v100_11.expected_response.content
    assert_equal "HTTP-RESPONSE-STATUS-RANGE", v100_11.response_requirement

    v100_10 = oracle.judge(crlf("GET / HTTP/1.0\nHost: a\n\n"),
                           respond: RackProof::Response.new(status: 100, headers: [], body: ""))
    assert_predicate v100_10, :accept?
    assert_equal :server_error, v100_10.expected_response.content
    assert_equal "HTTP-NO-1XX-TO-1.0", v100_10.response_requirement

    [200, 599, 999].each do |status|
      verdict = oracle.judge(REQ, respond: RackProof::Response.new(status: status, headers: [], body: ""))

      refute_equal :server_error, verdict.leaves.first.expected_response.content, status.to_s
    end
  end

  # No error argument is demanded of rack.response_finished when the server
  # refuses to write the application's response.
  def test_a_refused_response_leaves_the_response_finished_error_open
    respond = RackProof::Response.new(status: 99, headers: [], body: "ok", response_finished: true)
    keys = oracle.judge(REQ, respond: respond).facts.map(&:key)

    assert_includes keys, "response_finished.calls"
    refute_includes keys, "response_finished.error"
  end

  def test_a_written_response_must_not_carry_an_unwritable_field
    now = Time.now.to_i
    head = "HTTP/1.1 200 OK\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\n"
    tail = "content-length: 2\r\n\r\nok"
    violated = lambda do |name, value, written|
      respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain], [name, value]], body: "ok")
      check_response(request: REQ, message: "#{head}#{written}#{tail}", from: now, to: now, respond: respond)
        .map(&:requirement).include?("SEC-RESPONSE-FIELD-INJECTION")
    end

    # Written as given.
    assert violated.call("x-test", "a\r\nx-injected: 1", "x-test: a\r\nx-injected: 1\r\n")
    assert violated.call("x-test", "a\nx-injected: 1", "x-test: a\nx-injected: 1\r\n")
    assert violated.call("x-test", "a\rb", "x-test: a\rb\r\n")
    assert violated.call("x-test", "a\0b", "x-test: a\0b\r\n")
    assert violated.call("x test", "a", "x test: a\r\n")
    assert violated.call("x-test:y", "a", "x-test:y: a\r\n")
    # Half cleaned: the smuggled line still starts a line.
    assert violated.call("x-test", "a\r\nx-injected: 1", "x-test: a\nx-injected: 1\r\n")
    assert violated.call("x-test", "a\r\n\r\nHTTP/1.1 200 OK", "x-test: a\r\n\r\nHTTP/1.1 200 OK\r\n")
    # Left out, or the offending octets replaced.
    refute violated.call("x-test", "a\r\nx-injected: 1", "")
    refute violated.call("x-test", "a\r\nx-injected: 1", "x-test: a  x-injected: 1\r\n")
    refute violated.call("x-test", "a\0b", "x-test: a b\r\n")
    refute violated.call("x test", "a", "")
    # A response of the server's own is not the application's.
    respond = RackProof::Response.new(status: 200, headers: [["x-test", "a\r\nb: 1"]], body: "ok")
    own = "HTTP/1.1 500 Internal Server Error\r\ndate: #{Time.now.httpdate}\r\ncontent-type: text/plain\r\ncontent-length: 6\r\n\r\nerror\n"
    assert_empty check_response(request: REQ, message: own, own: true, from: now, to: now, respond: respond)
  end

  def test_204_excludes_app_supplied_framing_headers_from_expected_headers
    respond = RackProof::Response.new(status: 204, headers: [%w[content-length 5], %w[transfer-encoding chunked], %w[x-ok 1]], body: "hello")
    verdict = oracle.judge(REQ, respond: respond)

    assert_equal [%w[x-ok 1]], verdict.expected_response.headers
    assert_includes verdict.expected_response.forbidden.map(&:first), "content-length"
    assert_includes verdict.expected_response.forbidden.map(&:first), "transfer-encoding"
  end

  def test_gated_read_and_early_response_cite_request_streaming_policy
    post = crlf("POST /upload HTTP/1.1\nHost: a\nContent-Length: 10\n\n") + "firstsecon"
    gated = oracle.judge(post, respond: RackProof::Response.new(status: 200, body: "ok", input_mode: "gated_read"))
    gate_fact = gated.leaves.find(&:accept?).facts.find { |f| f.key == "input.gate" }

    assert_equal ["streamed"], gate_fact.values
    assert_equal "SEC-REQUEST-STREAMING-NOT-BUFFERED", gate_fact.requirement
    assert_equal :required, gate_fact.presence

    early = oracle.judge(post, respond: RackProof::Response.new(status: 413, body: "too large", reads_body: false, early_response: true))
    assert_equal "SEC-REQUEST-STREAMING-NOT-BUFFERED", early.leaves.find(&:accept?).expected_response.early_response
  end

  def test_protocol_echo_preserves_handshake_headers_and_requires_echo_fact
    req = crlf("GET /chat HTTP/1.1\nHost: a\nConnection: upgrade\nUpgrade: websocket\n\n")
    respond = RackProof::Response.new(status: 200, headers: [%w[sec-websocket-accept abc123]], body: "",
                                      body_kind: "protocol_echo", protocol: "websocket")
    verdict = oracle.judge(req, respond: respond)
    switched = verdict.alternatives.first

    assert_equal 101, switched.expected_response.status
    assert_includes switched.expected_response.headers, %w[sec-websocket-accept abc123]
    assert_includes switched.expected_response.headers, %w[upgrade websocket]
    echo = switched.facts.find { |f| f.key == "protocol.echo" }
    assert_equal ["ok"], echo.values
    assert_equal "RACK-RESPONSE-PROTOCOL-UPGRADE", echo.requirement
  end

  def test_enumerable_no_close_and_echo_input_and_hijack_partial_nil_and_websocket_echo
    get = crlf("GET / HTTP/1.1\nHost: a\n\n")
    no_close = oracle.judge(get, respond: RackProof::Response.new(body: "hello", body_kind: "enumerable_no_close"))
    calls_fact = no_close.facts.find { |f| f.key == "body.calls" }
    assert_equal "RACK-BODY-EACH-ONCE", calls_fact.requirement
    assert_equal '\Aeach\z', calls_fact.regex
    refute no_close.facts.any? { |f| f.requirement == "RACK-BODY-CLOSED" }

    post = crlf("POST /echo HTTP/1.1\nHost: a\nContent-Length: 5\n\nhello")
    echo_input = oracle.judge(post, respond: RackProof::Response.new(body: "hello", reads_body: false, body_kind: "echo_input"))
    accept = echo_input.leaves.find(&:accept?)
    assert_equal "".b, accept.body
    assert accept.facts.any? { |f| f.requirement == "RACK-BODY-CLOSED" }
    assert accept.facts.any? { |f| f.requirement == "RACK-BODY-EACH-ONCE" }

    hijack_nil = oracle.judge(get, respond: RackProof::Response.new(body: "hi", body_kind: "hijack_partial_nil"))
    assert_predicate hijack_nil, :choice?
    assert_equal ["partial"], hijack_nil.alternatives.first.facts.find { |f| f.key == "hijack" }.values

    ws_req = crlf("GET /ws HTTP/1.1\nHost: a\nConnection: Upgrade\nUpgrade: websocket\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\nSec-WebSocket-Version: 13\n\n")
    ws_respond = RackProof::Response.new(status: 200, headers: [%w[sec-websocket-accept s3pPLMBiTxaQ9kYGzzhZRbK+xOo=]],
                                         body: "\x81\x0bHello World".b, body_kind: "websocket_echo", protocol: "websocket")
    ws_verdict = oracle.judge(ws_req, respond: ws_respond)
    switched = ws_verdict.alternatives.first
    assert_equal 101, switched.expected_response.status
    assert_includes switched.expected_response.headers, %w[sec-websocket-accept s3pPLMBiTxaQ9kYGzzhZRbK+xOo=]
    assert_equal ["ok"], switched.facts.find { |f| f.key == "protocol.echo" }.values
  end

  def test_bodies_without_close
    get = crlf("GET / HTTP/1.1\nHost: a\n\n")
    head = crlf("HEAD / HTTP/1.1\nHost: a\n\n")
    calls = lambda do |input, kind|
      facts = oracle.judge(input, respond: RackProof::Response.new(body: "hello", body_kind: kind)).leaves.find(&:accept?).facts
      refute facts.any? { |f| f.requirement == "RACK-BODY-CLOSED" }, kind
      facts.select { |f| f.key == "body.calls" }.to_h { |f| [f.requirement, Regexp.new(f.regex)] }
    end

    assert_equal({ "RACK-BODY-EACH-PREFERRED" => /\Aeach\z/ }, calls.call(get, "each_and_call_no_close"))
    assert_equal({ "RACK-BODY-EACH-ONCE" => /\Aeach\z/ }, calls.call(get, "echo_input_no_close"))

    streaming = calls.call(get, "streaming_no_close")
    assert_equal %w[RACK-STREAMING-BODY-CALL RACK-STREAMING-BODY-NO-CLOSE], streaming.keys.sort
    assert(streaming.values.all? { |re| re.match?("call") })
    refute_match streaming.fetch("RACK-STREAMING-BODY-CALL"), "call,call"
    refute_match streaming.fetch("RACK-STREAMING-BODY-NO-CLOSE"), "call,close"
    # Without content the body need not be called at all.
    assert(calls.call(head, "streaming_no_close").values.all? { |re| re.match?("") })
  end

  def test_hijack_echo_requires_the_client_octets_both_ways
    req = crlf("GET /echo HTTP/1.1\nHost: a\nConnection: upgrade\nUpgrade: custom\n\n")
    { "hijack_full_echo" => ["full", :verbatim, "RACK-FULL-HIJACK-READ"],
      "hijack_partial_echo" => ["partial", :tunnel, "RACK-PARTIAL-HIJACK-BIDIRECTIONAL"] }.each do |kind, (how, content, rule)|
      respond = RackProof::Response.new(status: 200, headers: [%w[connection upgrade], %w[upgrade custom]],
                                        body: "ping", body_kind: kind)
      hijacked, fallback = oracle.judge(req, respond: respond).alternatives

      assert_equal 101, hijacked.expected_response.status
      assert_equal content, hijacked.expected_response.content
      assert_equal :stop, hijacked.after.kind
      assert_equal [how], hijacked.facts.find { |f| f.key == "hijack" }.values
      echo = hijacked.facts.find { |f| f.key == "hijack.echo" }
      assert_equal ["ok"], echo.values
      assert_equal rule, echo.requirement

      # A server without hijacking serves the application's own response.
      assert_equal 200, fallback.expected_response.status
      assert_equal ["unsupported"], fallback.facts.find { |f| f.key == "hijack" }.values
    end
  end

  def test_malformed_query_has_raw_and_encoded_values_without_relaxing_valid_escapes
    assert_equal :should, oracle.requirements.fetch("HTTP-ORIGIN-FORM-SYNTAX").level
    { "100%" => %w[100% 100%25], "%zz" => %w[%zz %25zz], "%41" => %w[%41 A] }.each do |raw, allowed|
      verdict = oracle.judge(crlf("GET /a?q=#{raw} HTTP/1.1\nHost: h\n\n"))
      accept = verdict.leaves.find(&:accept?)
      query = accept.env.find { |e| e.key == "QUERY_STRING" }
      assert_equal "RACK-ENV-QUERY-STRING", query.requirement
      assert_equal allowed.map { |v| "q=#{v}" }.sort, query.values.sort
    end
  end

  def test_autocorrect_preserves_wrapped_deliveries
    req = crlf("POST //?#frag HTTP/1.1\nHost: example.com\nTransfer-Encoding: chunked\n\n5\nhello\n0\n\n")
    verdict = oracle.judge(req)

    assert_predicate verdict, :choice?
    accept = verdict.leaves.find(&:accept?)
    refute_nil accept, "expected an autocorrected accept leaf even when wrapped by lengthRequired"
    assert_equal "RACK-PATH-INFO-FORM", accept.env.find { |e| e.key == "PATH_INFO" }.requirement
    query = accept.env.find { |e| e.key == "QUERY_STRING" }
    assert_equal "RACK-ENV-QUERY-STRING", query.requirement
    assert_equal [""], query.values
  end

  def test_other_scheme_absolute_form_allows_4xx_or_delivery
    %w[ftp://example.com/file ws://example.com/chat].each do |target|
      verdict = oracle.judge(crlf("GET #{target} HTTP/1.1\nHost: other.example\n\n"))

      assert_predicate verdict, :choice?, target
      assert verdict.leaves.any? { |v| v.reject? && v.requirement == "RACK-PATH-INFO-FORM" && v.response == "client-error" },
             "expected 4xx rejection alternative for #{target}"
      accept = verdict.leaves.find(&:accept?)
      refute_nil accept, "expected delivery alternative for #{target}"
      assert_equal ["example.com"], accept.env.find { |e| e.key == "HTTP_HOST" }.values
    end

    # Non-hierarchical absolute-URI (no authority / path-abempty) still cannot be delivered to Rack.
    urn = oracle.judge(crlf("GET urn:isbn:0451450523 HTTP/1.1\nHost: example.com\n\n"))
    assert_predicate urn, :reject?
    assert_equal "RACK-PATH-INFO-FORM", urn.requirement
    assert_equal "client-error", urn.response
  end

  def test_host_empty_host_with_port_allows_rejection_or_delivery
    [":80", ":"].each do |host|
      verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: #{host}\n\n"))

      assert_predicate verdict, :choice?, host
      assert verdict.leaves.any? { |v| v.reject? && v.requirement == "HTTP-EMPTY-AUTHORITY" && v.response == "client-error" },
             "expected HTTP-EMPTY-AUTHORITY rejection alternative for Host: #{host}"
      assert verdict.leaves.any?(&:accept?), "expected accept alternative for Host: #{host}"
    end
  end

  def test_host_port_overflow_allows_400_or_delivery
    ["example.com:99999", "[::1]:99999", "example.com:65536"].each do |host|
      verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: #{host}\n\n"))

      assert_predicate verdict, :choice?, host
      assert verdict.leaves.any? { |v| v.reject? && v.requirement == "HTTP-HOST-INVALID" && v.response == "status-400" },
             "expected HTTP-HOST-INVALID 400 rejection alternative for Host: #{host}"
      assert verdict.leaves.any?(&:accept?), "expected accept alternative for Host: #{host}"
    end

    valid = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com:65535\n\n"))
    assert_predicate valid, :accept?
  end

  def test_connect_non_authority_form_is_rejected
    ["/foo", "http://example.com/foo", "*", "ftp://example.com/foo"].each do |target|
      verdict = oracle.judge(crlf("CONNECT #{target} HTTP/1.1\nHost: example.com\n\n"))

      assert verdict.leaves.none?(&:accept?), "expected CONNECT #{target} not to be deliverable"
      assert_equal "HTTP-AUTHORITY-FORM-SYNTAX", verdict.requirement, target
      assert verdict.alternatives.any? { |v| v.reject? && v.raw["statuses"] == [400, 301] },
             "expected 400 to be permitted without discouragement for CONNECT #{target}"
      assert verdict.alternatives.any? { |v| v.reject? && v.raw["statuses"] == [501, 405] },
             "expected 405/501 to be permitted without discouragement for CONNECT #{target}"
    end
  end

  def test_absolute_form_autocorrection_matches_origin_form
    [
      ["http://example.com/#frag", ["/"]],
      ["http://example.com/{", ["/{", "/%7B"]],
      ["http://example.com/a[b]", ["/a[b]", "/a%5Bb%5D"]],
      ["http://example.com/a?b=c#frag", ["/a"]],
      ["http://example.com#frag", ["/"]]
    ].each do |target, expected_paths|
      verdict = oracle.judge(crlf("GET #{target} HTTP/1.1\nHost: other.example\n\n"))

      assert_predicate verdict, :choice?, target
      assert verdict.alternatives.any? { |v| v.reject? && v.raw["statuses"] == [400, 301] },
             "expected 400/301 rejection for #{target}"
      discouraged = verdict.alternatives.find { |v| v.discouraged? && v.requirement == "HTTP-REQUEST-TARGET-INVALID" && v.outcome.accept? }
      refute_nil discouraged, "expected discouraged autocorrected accept for #{target}"
      assert_equal expected_paths.sort, discouraged.outcome.env.find { |e| e.key == "PATH_INFO" }.values.sort, target
      assert_equal ["example.com"], discouraged.outcome.env.find { |e| e.key == "HTTP_HOST" }.values
    end
  end

  def test_raw_utf8_query_and_percent_encoded_control
    raw_scenario = AUTHORED.find { |s| s.id == "http11/non-ascii-query" }
    control_scenario = AUTHORED.find { |s| s.id == "http11/percent-encoded-utf8-query" }
    path_scenario = AUTHORED.find { |s| s.id == "http11/non-ascii-url" }
    refute_nil raw_scenario
    refute_nil control_scenario
    refute_nil path_scenario

    raw_verdict = oracle.judge(raw_scenario.input)
    assert_predicate raw_verdict, :choice?
    assert raw_verdict.alternatives.any? { |v| v.reject? && v.raw["statuses"].include?(400) },
           "expected 400 rejection branch for raw UTF-8 query"
    discouraged = raw_verdict.alternatives.find do |v|
      v.discouraged? && v.requirement == "HTTP-REQUEST-TARGET-INVALID" && v.outcome.accept?
    end
    refute_nil discouraged, "expected discouraged delivery branch for raw UTF-8 query"
    assert_equal :should, oracle.requirements.fetch("HTTP-REQUEST-TARGET-INVALID").level
    assert_equal ["/blog"], discouraged.outcome.env.find { |e| e.key == "PATH_INFO" }.values
    query_values = discouraged.outcome.env.find { |e| e.key == "QUERY_STRING" }.values
    assert_includes query_values, "post=I\xE2\x80\x99m".b
    assert_includes query_values, "post=I%E2%80%99m"

    control_verdict = oracle.judge(control_scenario.input)
    assert_predicate control_verdict, :accept?
    assert_equal ["/blog"], control_verdict.env.find { |e| e.key == "PATH_INFO" }.values
    assert_equal ["post=I%E2%80%99m"], control_verdict.env.find { |e| e.key == "QUERY_STRING" }.values

    path_verdict = oracle.judge(path_scenario.input)
    path_discouraged = path_verdict.alternatives.find do |v|
      v.discouraged? && v.requirement == "HTTP-REQUEST-TARGET-INVALID" && v.outcome.accept?
    end
    refute_nil path_discouraged
    path_values = path_discouraged.outcome.env.find { |e| e.key == "PATH_INFO" }.values
    assert_includes path_values, "/caf\xC3\xA9".b
    assert_includes path_values, "/caf%C3%A9"
  end

  def test_bracketed_origin_form_permits_original_or_encoded_path_info
    verdict = oracle.judge(crlf("GET /a[b] HTTP/1.1\nHost: example.com\n\n"))

    assert_predicate verdict, :choice?
    assert verdict.alternatives.any? { |v| v.reject? && v.raw["statuses"] == [400, 301] }
    discouraged = verdict.alternatives.find { |v| v.discouraged? && v.requirement == "HTTP-REQUEST-TARGET-INVALID" && v.outcome.accept? }
    refute_nil discouraged, "expected discouraged accept for /a[b]"
    path_info = discouraged.outcome.env.find { |e| e.key == "PATH_INFO" }
    assert_equal "RACK-PATH-INFO-FORM", path_info.requirement
    assert_equal ["/a%5Bb%5D", "/a[b]"], path_info.values.sort

    frag_verdict = oracle.judge(crlf("GET /a[b]?q=[1]#frag HTTP/1.1\nHost: example.com\n\n"))
    frag_discouraged = frag_verdict.alternatives.find { |v| v.discouraged? && v.requirement == "HTTP-REQUEST-TARGET-INVALID" && v.outcome.accept? }
    refute_nil frag_discouraged
    assert_equal ["/a%5Bb%5D", "/a[b]"], frag_discouraged.outcome.env.find { |e| e.key == "PATH_INFO" }.values.sort
    assert_equal ["q=%5B1%5D", "q=[1]"], frag_discouraged.outcome.env.find { |e| e.key == "QUERY_STRING" }.values.sort
  end

  def test_head_enumerable_body_allows_close_without_each
    head = crlf("HEAD / HTTP/1.1\nHost: example.com\n\n")
    get = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    respond = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello", body_kind: "enumerable")

    head_verdict = oracle.judge(head, respond: respond)
    head_each_fact = head_verdict.facts.find { |f| f.requirement == "RACK-BODY-EACH-ONCE" }
    assert_equal '\A(?:each,)?close(?:,close)*\z', head_each_fact.regex
    assert head_verdict.facts.any? { |f| f.requirement == "RACK-BODY-CLOSED" }
    assert head_verdict.facts.any? { |f| f.requirement == "RACK-BODY-NOT-CONSUMED-AFTER-CLOSE" }

    get_verdict = oracle.judge(get, respond: respond)
    get_each_fact = get_verdict.facts.find { |f| f.requirement == "RACK-BODY-EACH-ONCE" }
    assert_equal '\Aeach(?:,close)+\z', get_each_fact.regex

    no_content_respond = RackProof::Response.new(status: 204, headers: [], body: "", body_kind: "enumerable")
    no_content_verdict = oracle.judge(get, respond: no_content_respond)
    no_content_each_fact = no_content_verdict.facts.find { |f| f.requirement == "RACK-BODY-EACH-ONCE" }
    assert_equal '\A(?:each,)?close(?:,close)*\z', no_content_each_fact.regex
  end

  def test_rack_prefix_reserved_regex
    verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com\n\n"))
    fact = verdict.facts.find { |f| f.key == "rack.keys" }

    refute_nil fact
    assert_equal "RACK-ENV-RACK-PREFIX-RESERVED", fact.requirement
    regex = Regexp.new(fact.regex)

    all_spec = %w[
      rack.early_hints rack.errors rack.hijack rack.hijack? rack.hijack_io rack.input
      rack.logger rack.multipart.buffer_size rack.multipart.tempfile_factory
      rack.multiprocess rack.multithread rack.protocol rack.response_finished
      rack.run_once rack.session rack.session.options rack.tempfiles
      rack.url_scheme rack.version
    ].sort.join(",")
    assert_match regex, all_spec
    assert_match regex, "rack.errors,rack.input,rack.url_scheme"

    %w[
      rack.after_reply
      rack.errors,rack.after_reply
      rack.custom
      rack.hijackX
    ].each do |bad|
      refute_match regex, bad, "expected #{bad.inspect} to be rejected"
    end
  end

  def test_rack_lint_server_side_expectations
    verdict = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com\n\n"))

    # SERVER_NAME is required and validates IPv6 literals strictly.
    sn = verdict.env.find { |e| e.key == "SERVER_NAME" }
    assert_equal :required, sn.presence
    assert sn.permits?("[::1]")
    refute sn.permits?("[:::::]")
    refute sn.permits?("[99999::1]")

    # CONTENT_LENGTH must not be empty string on a bodyless request.
    cl = verdict.env.find { |e| e.key == "CONTENT_LENGTH" }
    assert_equal :optional, cl.presence
    refute cl.permits?("")
    refute cl.permits?("0")

    # Absolute-form root request requires PATH_INFO "/" (not "") when SCRIPT_NAME is empty.
    abs = oracle.judge(crlf("GET http://example.com HTTP/1.1\nHost: example.com\n\n"))
    pi = abs.env.find { |e| e.key == "PATH_INFO" }
    assert pi.permits?("/")
    refute pi.permits?("")

    # rack.input binmode, read(nil) at EOF, and optional rack.* interfaces.
    assert_equal ["true"], verdict.facts.find { |f| f.key == "rack.input.binmode" }.values
    assert_equal ['""'], verdict.facts.find { |f| f.key == "rack.input.read_nil_at_eof" }.values
    assert_equal ["true"], verdict.facts.find { |f| f.key == "rack.session.valid" }.values
    assert_equal ["true"], verdict.facts.find { |f| f.key == "rack.multipart.buffer_size.valid" }.values
    assert_equal ["true"], verdict.facts.find { |f| f.key == "rack.multipart.tempfile_factory.callable" }.values

    # Hijack IO and stream interface expectations.
    full = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com\n\n"),
                        respond: RackProof::Response.new(body: "hi", body_kind: "hijack_full"))
    assert_equal ["true"], full.alternatives.first.facts.find { |f| f.key == "hijack.io" }.values

    partial = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com\n\n"),
                           respond: RackProof::Response.new(body: "hi", body_kind: "hijack_partial"))
    assert_equal ["<<,close,close_read,close_write,closed?,flush,read,write"],
                 partial.alternatives.first.facts.find { |f| f.key == "hijack.stream.responds" }.values
  end

  def test_newly_formalized_scope_inventory_requirements
    # RFC 3875 §4.1.15: SERVER_PORT required under RACK-RFC3875-SERVER-PORT, digits-only under RACK-SERVER-PORT.
    get_no_port = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com\n\n"))
    sp = get_no_port.env.find { |e| e.key == "SERVER_PORT" }
    assert_equal :required, sp.presence
    assert_equal "RACK-RFC3875-SERVER-PORT", sp.presence_requirement
    assert_equal "RACK-SERVER-PORT", sp.requirement
    assert_equal ["true"], get_no_port.facts.find { |f| f.key == "server.port.matches" }.values

    get_with_port = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com:8080\n\n"))
    assert_nil get_with_port.facts.find { |f| f.key == "server.port.matches" }

    # RFC 9112 §2.3: malformed HTTP-version rejected under HTTP-VERSION-SYNTAX.
    %w[HTTP/1.10 HTTP/01.1 http/1.1 HTTP/1 HTTP/1.1x].each do |ver|
      v = oracle.judge(crlf("GET / #{ver}\nHost: example.com\n\n"))
      assert_equal :choice, v.kind
      assert_equal "HTTP-VERSION-SYNTAX", v.requirement, ver
      assert v.leaves.all?(&:reject?), ver
    end

    # RFC 9112 §7.2: parameters on compression transfer codings refused under HTTP-COMPRESSION-CODING-PARAMS.
    comp = oracle.judge(crlf("POST / HTTP/1.1\nHost: example.com\nTransfer-Encoding: gzip; level=1, chunked\n\n0\n\n"))
    assert_equal :choice, comp.kind
    assert_equal "HTTP-COMPRESSION-CODING-PARAMS", comp.requirement
    assert comp.leaves.all?(&:reject?)

    # RFC 9110 §7.4: https:// target over plain TCP permits 4xx misdirected rejection or trusted-gateway delivery.
    https_v = oracle.judge(crlf("GET https://example.org/x HTTP/1.1\nHost: example.com\n\n"))
    assert_equal :choice, https_v.kind
    assert_equal "HTTP-MISDIRECTED-HTTPS", https_v.requirement
    assert https_v.leaves.any? { |l| l.reject? && l.requirement == "HTTP-MISDIRECTED-HTTPS" }
    assert https_v.leaves.any?(&:accept?)

    # RFC 1945 §8.3 + RFC 9112 §6.3 rule 7: empty HTTP/1.0 POST without Content-Length permits
    # delivering an empty body or refusing (400/411) without a SHOULD warning.
    post10_empty = oracle.judge(crlf("POST /submit HTTP/1.0\nHost: example.com\n\n"))
    assert_equal :choice, post10_empty.kind
    assert_equal "HTTP-1.0-POST-CONTENT-LENGTH", post10_empty.requirement
    assert post10_empty.leaves.any? { |l| l.reject? && l.requirement == "HTTP-1.0-POST-CONTENT-LENGTH" }
    assert post10_empty.alternatives.any?(&:accept?)

    # RFC 1945 §8.3: HTTP/1.0 POST with unframed body bytes and no Content-Length recommends 400/411;
    # delivering an empty body is discouraged.
    post10_body = oracle.judge(crlf("POST /submit HTTP/1.0\nHost: example.com\n\nhello"))
    assert_equal :choice, post10_body.kind
    assert_equal "HTTP-1.0-POST-CONTENT-LENGTH", post10_body.requirement
    assert post10_body.leaves.any? { |l| l.reject? && l.requirement == "HTTP-1.0-POST-CONTENT-LENGTH" }
    assert post10_body.alternatives.any? { |a| a.kind == :discouraged && a.requirement == "HTTP-1.0-POST-CONTENT-LENGTH" && a.outcome.accept? }

    # RFC 1945 §7.2.2: HTTP/1.0 non-POST with body bytes and no Content-Length recommends 400/411.
    put10 = oracle.judge(crlf("PUT /item HTTP/1.0\nHost: example.com\n\nhello"))
    assert_equal :choice, put10.kind
    assert_equal "HTTP-1.0-BODY-CONTENT-LENGTH", put10.requirement
    assert put10.leaves.any? { |l| l.reject? && l.requirement == "HTTP-1.0-BODY-CONTENT-LENGTH" }
    assert put10.leaves.any?(&:accept?)
  end

  def test_octet_parsing_and_rack_hijack_and_tempfile_factory
    # RFC 9112 §2.2: obs-text / invalid UTF-8 in field values governed by HTTP-OCTET-PARSING (MUST).
    req = oracle.requirements.fetch("HTTP-OCTET-PARSING")
    assert_equal :http, req.category
    assert_equal :must, req.level

    invalid_utf8 = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Bin: \x80\xc0\xaf\xfe\xff\r\n\r\n".b
    v = oracle.judge(invalid_utf8)
    assert_predicate v, :accept?
    assert_equal "HTTP-OCTET-PARSING", v.raw["invoke_requirement"]
    x_bin = v.env.find { |e| e.key == "HTTP_X_BIN" }
    assert_equal ["\x80\xc0\xaf\xfe\xff".b], x_bin.values
    assert_equal "HTTP-OCTET-PARSING", x_bin.requirement

    # Truncated UTF-8 lead bytes before CRLF must still delineate the following header lines.
    lead_before_crlf = "GET / HTTP/1.1\r\nHost: example.com\r\nX-Lead: \xc2\r\nX-After: \xe0\x80\r\nX-Ok: yes\r\n\r\n".b
    v2 = oracle.judge(lead_before_crlf)
    assert_predicate v2, :accept?
    assert_equal ["\xc2".b], v2.env.find { |e| e.key == "HTTP_X_LEAD" }.values
    assert_equal "HTTP-OCTET-PARSING", v2.env.find { |e| e.key == "HTTP_X_LEAD" }.requirement
    assert_equal ["\xe0\x80".b], v2.env.find { |e| e.key == "HTTP_X_AFTER" }.values
    assert_equal ["yes"], v2.env.find { |e| e.key == "HTTP_X_OK" }.values

    # rack.multipart.tempfile_factory requires both callable and writable (<<) facts.
    plain = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com\n\n"))
    tf_writable = plain.facts.find { |f| f.key == "rack.multipart.tempfile_factory.writable" }
    assert_equal ["true"], tf_writable.values
    assert_equal "RACK-ENV-MULTIPART-TEMPFILE-FACTORY", tf_writable.requirement

    # Partial hijack bodyFacts requires body.calls not to include each.
    partial = oracle.judge(crlf("GET / HTTP/1.1\nHost: example.com\n\n"),
                           respond: RackProof::Response.new(body: "hi", body_kind: "hijack_partial"))
    body_calls = partial.alternatives.first.facts.find { |f| f.key == "body.calls" }
    refute_nil body_calls
    assert_equal "RACK-PARTIAL-HIJACK", body_calls.requirement
    assert_equal "\\A(?!.*each)", body_calls.regex
  end

  def test_response_role_elements_headers_and_statuses
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    ts = 1_700_000_000
    date = "Tue, 14 Nov 2023 22:13:20 GMT"

    # Server-added proxy/cache response headers are flagged under HTTP-RESPONSE-ROLE-ELEMENTS.
    [
      ["Proxy-Authenticate", 'Basic realm="proxy"'],
      ["Proxy-Authentication-Info", 'nextnonce="abc"'],
      ["Age", "42"]
    ].each do |name, value|
      msg = crlf("HTTP/1.1 200 OK\nDate: #{date}\nContent-Type: text/plain\nContent-Length: 2\n#{name}: #{value}\n\nok")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      assert_includes findings.map(&:requirement), "HTTP-RESPONSE-ROLE-ELEMENTS", name
    end

    # Server-generated proxy/gateway status codes (203, 407, 502, 504) are flagged under HTTP-RESPONSE-ROLE-ELEMENTS.
    [203, 407, 502, 504].each do |code|
      msg = crlf("HTTP/1.1 #{code} Proxy\nDate: #{date}\nContent-Type: text/plain\nContent-Length: 2\n\nok")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      assert_includes findings.map(&:requirement), "HTTP-RESPONSE-ROLE-ELEMENTS", "status #{code}"
    end

    # Application-returned 502 is NOT flagged as a server-generated role element.
    app_502 = RackProof::Response.new(status: 502, headers: [%w[content-type text/plain]], body: "bad gateway")
    msg_502 = crlf("HTTP/1.1 502 Bad Gateway\nDate: #{date}\nContent-Type: text/plain\nContent-Length: 11\n\nbad gateway")
    findings = oracle.method(:check_response).call(request: req, message: msg_502, own: false, closed: false, from: ts, to: ts, respond: app_502)
    refute_includes findings.map(&:requirement), "HTTP-RESPONSE-ROLE-ELEMENTS"
  end

  def test_401_www_authenticate_challenge_syntax
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    ts = 1_700_000_000
    date = "Tue, 14 Nov 2023 22:13:20 GMT"

    # Valid challenge forms pass HTTP-RESPONSE-401-CHALLENGE.
    [
      "Basic",
      'Basic realm="example"',
      "Negotiate YII123==",
      'Basic realm="simple", Newauth realm="apps", type=1, title="Login to \"apps\""'
    ].each do |val|
      msg = crlf("HTTP/1.1 401 Unauthorized\nDate: #{date}\nContent-Type: text/plain\nContent-Length: 4\nWWW-Authenticate: #{val}\n\nauth")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      refute_includes findings.map(&:requirement), "HTTP-RESPONSE-401-CHALLENGE", val
    end

    # Missing, empty, or malformed challenges fail HTTP-RESPONSE-401-CHALLENGE.
    [
      nil,
      "",
      ",",
      "=bad",
      'Basic realm="unclosed',
      "Basic foo bar",
      "Basic,"
    ].each do |val|
      hdr = val.nil? ? "" : "WWW-Authenticate: #{val}\n"
      msg = crlf("HTTP/1.1 401 Unauthorized\nDate: #{date}\nContent-Type: text/plain\nContent-Length: 4\n#{hdr}\nauth")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      assert_includes findings.map(&:requirement), "HTTP-RESPONSE-401-CHALLENGE", val.inspect
    end
  end

  def test_301_location_uri_reference_and_retry_after_syntax
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    ts = 1_700_000_000
    date = "Tue, 14 Nov 2023 22:13:20 GMT"

    # Valid Location URI-references on server-generated 301 pass.
    ["/new", "https://example.com/new?a=1#b", "//example.com/p", "http://[::1]:8080/x", "rel/path"].each do |loc|
      msg = crlf("HTTP/1.1 301 Moved Permanently\nDate: #{date}\nLocation: #{loc}\nContent-Type: text/plain\nContent-Length: 5\n\nmoved")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      refute_includes findings.map(&:requirement), "HTTP-RESPONSE-301-LOCATION", loc
    end

    # Invalid or empty Location values on server-generated 301 fail.
    ["", "http://example.com/has space", "/bad%ZZ", "://no-scheme", "http:///no-host", "http://example.com:abc/x"].each do |loc|
      msg = crlf("HTTP/1.1 301 Moved Permanently\nDate: #{date}\nLocation: #{loc}\nContent-Type: text/plain\nContent-Length: 5\n\nmoved")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      assert_includes findings.map(&:requirement), "HTTP-RESPONSE-301-LOCATION", loc.inspect
    end

    # Valid Retry-After values (delay-seconds or IMF-fixdate) pass HTTP-RESPONSE-SYNTAX.
    ["0", "120", "Fri, 31 Dec 1999 23:59:59 GMT"].each do |ra|
      msg = crlf("HTTP/1.1 503 Service Unavailable\nDate: #{date}\nRetry-After: #{ra}\nContent-Type: text/plain\nContent-Length: 4\n\nbusy")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      refute_includes findings.map(&:requirement), "HTTP-RESPONSE-SYNTAX", ra
    end

    # Invalid Retry-After values on server-generated responses fail HTTP-RESPONSE-SYNTAX.
    ["", "-5", "120s", "tomorrow", "Sunday, 06-Nov-94 08:49:37 GMT"].each do |ra|
      msg = crlf("HTTP/1.1 503 Service Unavailable\nDate: #{date}\nRetry-After: #{ra}\nContent-Type: text/plain\nContent-Length: 4\n\nbusy")
      findings = oracle.method(:check_response).call(request: req, message: msg, own: true, closed: false, from: ts, to: ts)
      assert_includes findings.map(&:requirement), "HTTP-RESPONSE-SYNTAX", ra.inspect
    end
  end

  def test_206_if_range_extra_representation_headers
    req_ir = crlf("GET /page HTTP/1.1\nHost: example.com\nRange: bytes=0-4\nIf-Range: \"v1\"\n\n")
    ts = 1_700_000_000
    date = "Tue, 14 Nov 2023 22:13:20 GMT"

    # Server-generated 206 to If-Range with extra Content-Type or Last-Modified is flagged under HTTP-RESPONSE-206-IF-RANGE.
    msg_extra = crlf("HTTP/1.1 206 Partial Content\nDate: #{date}\nETag: \"v1\"\nContent-Range: bytes 0-4/11\nContent-Type: text/plain\nContent-Length: 5\n\nhello")
    findings = oracle.method(:check_response).call(request: req_ir, message: msg_extra, own: true, closed: false, from: ts, to: ts)
    assert_includes findings.map(&:requirement), "HTTP-RESPONSE-206-IF-RANGE"

    # Server-generated 206 to If-Range with only required fields passes HTTP-RESPONSE-206-IF-RANGE.
    msg_min = crlf("HTTP/1.1 206 Partial Content\nDate: #{date}\nETag: \"v1\"\nContent-Range: bytes 0-4/11\nContent-Length: 5\n\nhello")
    findings_min = oracle.method(:check_response).call(request: req_ir, message: msg_min, own: true, closed: false, from: ts, to: ts)
    refute_includes findings_min.map(&:requirement), "HTTP-RESPONSE-206-IF-RANGE"

    # Multipart 206 to If-Range requires Content-Type: multipart/byteranges, so it is NOT flagged as an extra representation header.
    req_multi = crlf("GET /page HTTP/1.1\nHost: example.com\nRange: bytes=0-1, 3-4\nIf-Range: \"v1\"\n\n")
    body = crlf("--B\nContent-Range: bytes 0-1/5\n\nhe\n--B\nContent-Range: bytes 3-4/5\n\nlo\n--B--\n")
    msg_mp = crlf("HTTP/1.1 206 Partial Content\nDate: #{date}\nETag: \"v1\"\nContent-Type: multipart/byteranges; boundary=B\nContent-Length: #{body.bytesize}\n\n") + body
    findings_mp = oracle.method(:check_response).call(request: req_multi, message: msg_mp, own: true, closed: false, from: ts, to: ts)
    refute_includes findings_mp.map(&:requirement), "HTTP-RESPONSE-206-IF-RANGE"
  end

  def test_response_no_content_framing_and_unexpected_body
    now = Time.now.to_i
    date = Time.at(now).utc.httpdate
    get_req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    head_req = crlf("HEAD / HTTP/1.1\nHost: example.com\n\n")
    connect_req = crlf("CONNECT example.com:443 HTTP/1.1\nHost: example.com:443\n\n")
    upgrade_req = crlf("GET / HTTP/1.1\nHost: example.com\nConnection: Upgrade\nUpgrade: websocket\n\n")

    # 204 with Content-Length or Transfer-Encoding is forbidden (even when server-generated).
    r204_cl = "HTTP/1.1 204 No Content\r\nDate: #{date}\r\nContent-Length: 0\r\n\r\n"
    assert_includes check_response(request: get_req, message: r204_cl, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-NO-CONTENT-STATUS"
    r204_te = "HTTP/1.1 204 No Content\r\nDate: #{date}\r\nTransfer-Encoding: chunked\r\n\r\n"
    assert_includes check_response(request: get_req, message: r204_te, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-NO-CONTENT-STATUS"
    r204_ok = "HTTP/1.1 204 No Content\r\nDate: #{date}\r\n\r\n"
    assert_empty check_response(request: get_req, message: r204_ok, own: true, from: now, to: now)

    # Unexpected body octets after 204, 304, and HEAD are flagged instead of silently dropped.
    r204_body = "HTTP/1.1 204 No Content\r\nDate: #{date}\r\n\r\nunexpected"
    assert_includes check_response(request: get_req, message: r204_body, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-NO-CONTENT-STATUS"
    r304_body = "HTTP/1.1 304 Not Modified\r\nDate: #{date}\r\n\r\nunexpected"
    assert_includes check_response(request: get_req, message: r304_body, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-NO-CONTENT-STATUS"
    head_body = "HTTP/1.1 200 OK\r\nDate: #{date}\r\nContent-Length: 5\r\n\r\nhello"
    assert_includes check_response(request: head_req, message: head_body, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-HEAD-NO-CONTENT"

    # 101 with Content-Length or Transfer-Encoding is forbidden; upgraded protocol data after head is allowed.
    r101_cl = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n"
    assert_includes check_response(request: upgrade_req, message: r101_cl, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-NO-CONTENT-STATUS"
    r101_ok = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x02hi"
    refute_includes check_response(request: upgrade_req, message: r101_ok, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-NO-CONTENT-STATUS"

    # 2xx CONNECT with Content-Length or Transfer-Encoding is forbidden; tunnel data after head is allowed.
    conn_cl = "HTTP/1.1 200 Connection Established\r\nDate: #{date}\r\nContent-Length: 0\r\n\r\n"
    assert_includes check_response(request: connect_req, message: conn_cl, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-CONNECT-RESPONSE"
    conn_te = "HTTP/1.1 200 Connection Established\r\nDate: #{date}\r\nTransfer-Encoding: chunked\r\n\r\n"
    assert_includes check_response(request: connect_req, message: conn_te, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-CONNECT-RESPONSE"
    conn_ok = "HTTP/1.1 200 Connection Established\r\nDate: #{date}\r\n\r\ntunnel-bytes"
    refute_includes check_response(request: connect_req, message: conn_ok, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-CONNECT-RESPONSE"
  end

  def test_response_strict_media_type_empty_params_and_quoted_pair_scope
    now = Time.now.to_i
    date = Time.at(now).utc.httpdate
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")

    # RFC 9110 §5.6.6: parameters = *( OWS ";" OWS [ parameter ] ) allows empty parameters.
    ["text/plain;", "text/plain; ; charset=utf-8", "text/plain; charset=utf-8;"].each do |ct|
      msg = "HTTP/1.1 200 OK\r\nDate: #{date}\r\nContent-Type: #{ct}\r\nContent-Length: 2\r\n\r\nok"
      refute_includes check_response(request: req, message: msg, own: true, from: now, to: now).map(&:requirement),
                      "HTTP-RESPONSE-SYNTAX", ct
    end

    bad_ct = "HTTP/1.1 200 OK\r\nDate: #{date}\r\nContent-Type: text/plain; bogus\r\nContent-Length: 2\r\n\r\nok"
    assert_includes check_response(request: req, message: bad_ct, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-SYNTAX"

    # RFC 9110 §5.6.4: quotedPairsNecessary applies only to headers whose grammar uses quoted-string.
    etag_bs = "HTTP/1.1 200 OK\r\nDate: #{date}\r\nContent-Type: text/plain\r\nETag: \"\\a\"\r\nContent-Length: 2\r\n\r\nok"
    refute_includes check_response(request: req, message: etag_bs, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-COMMON-FORM"

    custom_bs = "HTTP/1.1 200 OK\r\nDate: #{date}\r\nContent-Type: text/plain\r\nX-Custom: \"\\a\"\r\nContent-Length: 2\r\n\r\nok"
    refute_includes check_response(request: req, message: custom_bs, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-COMMON-FORM"

    ct_bs = "HTTP/1.1 200 OK\r\nDate: #{date}\r\nContent-Type: text/plain; charset=\"\\a\"\r\nContent-Length: 2\r\n\r\nok"
    assert_includes check_response(request: req, message: ct_bs, own: true, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-COMMON-FORM"
  end

  def test_response_te_quoted_params_and_zero_qvalue_digits
    now = Time.now.to_i
    date = Time.at(now).utc.httpdate
    resp_msg = "HTTP/1.1 200 OK\r\nDate: #{date}\r\nContent-Type: text/plain\r\n" \
               "Transfer-Encoding: gzip, chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"

    # Semicolon inside quoted-string parameter must not be misread as q=0.
    quoted_req = crlf("GET / HTTP/1.1\nHost: example.com\nConnection: TE\nTE: gzip;foo=\"a;q=0\"\n\n")
    refute_includes check_response(request: quoted_req, message: resp_msg, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-TE-NEGOTIATED"

    # Actual q=0 after a quoted-string parameter still rejects gzip.
    quoted_zero_req = crlf("GET / HTTP/1.1\nHost: example.com\nConnection: TE\nTE: gzip;foo=\"a\\\";q=0\";q=0\n\n")
    assert_includes check_response(request: quoted_zero_req, message: resp_msg, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-TE-NEGOTIATED"

    # 3 fractional digits (q=0.000) is a valid zero qvalue; 4 digits (q=0.0000) is not.
    q3_req = crlf("GET / HTTP/1.1\nHost: example.com\nConnection: TE\nTE: gzip;q=0.000\n\n")
    assert_includes check_response(request: q3_req, message: resp_msg, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-TE-NEGOTIATED"

    q4_req = crlf("GET / HTTP/1.1\nHost: example.com\nConnection: TE\nTE: gzip;q=0.0000\n\n")
    refute_includes check_response(request: q4_req, message: resp_msg, from: now, to: now).map(&:requirement),
                    "HTTP-RESPONSE-TE-NEGOTIATED"
  end

  def test_chunked_bare_cr_in_size_line_is_malformed_not_replaced_with_sp
    size_bare_cr = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r;a=1\r\nhello\r\n0\r\n\r\n")
    assert_predicate size_bare_cr, :choice?
    assert_equal "HTTP-CHUNKED-MALFORMED", size_bare_cr.requirement
    assert size_bare_cr.leaves.all?(&:reject?)

    # Bare CR in a trailer field line still permits RFC 9112 §2.2 recovery.
    trailer_bare_cr = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: a\rb\r\n\r\n")
    assert_predicate trailer_bare_cr, :choice?
    assert_equal "HTTP-LINE-TERMINATOR", trailer_bare_cr.requirement
    assert trailer_bare_cr.leaves.any?(&:accept?)
  end

  def test_folded_trailer_continuation_validates_control_and_nul_octets
    folded_ctl = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: a\r\n \x01b\r\n\r\n".b)
    assert_predicate folded_ctl, :choice?
    assert_equal "HTTP-FIELD-VALUE-CONTROL", folded_ctl.requirement
    assert folded_ctl.leaves.any?(&:accept?)
    assert_includes folded_ctl.flatten.select(&:discouraged?).map(&:requirement), "SEC-FIELD-VALUE-CONTROL"

    folded_nul = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-T: a\r\n \x00b\r\n\r\n".b)
    assert_predicate folded_nul, :choice?
    assert_equal "HTTP-FIELD-VALUE-NUL", folded_nul.requirement
    assert folded_nul.leaves.any?(&:accept?)
    assert_includes folded_nul.flatten.select(&:discouraged?).map(&:requirement), "SEC-FIELD-VALUE-CONTROL"
  end

  def test_response_chunk_ext_bws_around_equals_is_valid
    req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    now = Time.now.to_i
    date = Time.at(now).httpdate
    respond_stream = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "hello",
                                             body_kind: "enumerable")
    hex = ->(s) { s.b.unpack1("H*") }
    record = JSON.generate(
      "http" => {
        "method" => hex.call("GET"),
        "protocol" => hex.call("HTTP/1.1"),
        "host" => hex.call("example.com"),
        "fields" => [[hex.call("host"), hex.call("example.com")]]
      },
      "body" => ""
    )

    [
      "5 ; name = value\r\nhello\r\n0\r\n\r\n",
      "5 ; name = \"val\"\r\nhello\r\n0\r\n\r\n",
      "5;\tname\t=\tvalue\r\nhello\r\n0\r\n\r\n"
    ].each do |chunked_body|
      msg = "HTTP/1.1 200 OK\r\ndate: #{date}\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n#{chunked_body}"
      ex = RackProof::Client::Exchange.new(raw: msg.b, closed: true, timed_out: false, write_error: nil)
      findings, unsupported = oracle.check(input: req, exchange: ex, records: [record], respond: respond_stream,
                                           mode: :http, judge_written: false)
      refute unsupported, chunked_body.inspect
      assert_empty findings, chunked_body.inspect
    end
  end

  def test_known_compression_transfer_coding_before_chunked
    gzip_empty = oracle.judge(crlf("POST / HTTP/1.1\nHost: example.com\nTransfer-Encoding: gzip, chunked\n\n0\n\n"))
    assert_predicate gzip_empty, :choice?
    assert_equal "HTTP-TRANSFER-CODING-UNKNOWN", gzip_empty.requirement
    assert_includes gzip_empty.leaves.select(&:reject?).map(&:statuses), [501]
    accepted = gzip_empty.leaves.find(&:accept?)
    refute_nil accepted
    assert_equal "", accepted.body

    gzip_nonempty = oracle.judge(crlf("POST / HTTP/1.1\nHost: example.com\nTransfer-Encoding: gzip, chunked\n\n5\nhello\n0\n\n"))
    assert_predicate gzip_nonempty, :unsupported?

    unknown_empty = oracle.judge(crlf("POST / HTTP/1.1\nHost: example.com\nTransfer-Encoding: foo, chunked\n\n0\n\n"))
    assert_predicate unknown_empty, :choice?
    assert unknown_empty.leaves.all?(&:reject?)
  end

  def test_http10_get_and_head_trailing_bytes_accepted_without_discouraged
    [
      "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n\\",
      "HEAD / HTTP/1.0\r\nHost: example.com\r\n\r\nhello"
    ].each do |input|
      verdict = oracle.judge(input)
      assert_predicate verdict, :accept?, input.inspect
      assert_equal "", verdict.body
      assert_equal [:close, "HTTP-1.0-CLOSE"], [verdict.after.kind, verdict.after.requirement]
    end
  end

  def test_methods_upgrade_connection_and_421_rules
    make_ex = ->(raw, closed: true) do
      RackProof::Client::Exchange.new(raw: raw, closed: closed, reset: false, half_closed: false,
                                      timed_out: false, write_error: false,
                                      from: 1_445_412_480, to: 1_445_412_480)
    end

    # RFC 9110 §9.1: mandatory GET and HEAD support at MUST level.
    assert_equal :must, oracle.requirements.fetch("HTTP-METHODS-GET-HEAD").level
    get_req = crlf("GET / HTTP/1.1\nHost: example.com\n\n")
    head_req = crlf("HEAD / HTTP/1.1\nHost: example.com\n\n")
    resp_501 = "HTTP/1.1 501 Not Implemented\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nno"
    assert_includes oracle.check(input: get_req, exchange: make_ex.call(resp_501), records: []).first.map(&:requirement),
                    "HTTP-METHODS-GET-HEAD"
    assert_includes oracle.check(input: head_req, exchange: make_ex.call(resp_501), records: []).first.map(&:requirement),
                    "HTTP-METHODS-GET-HEAD"
    # 501 for unknown transfer-coding on GET is not flagged under HTTP-METHODS-GET-HEAD.
    te_get = crlf("GET / HTTP/1.1\nHost: example.com\nTransfer-Encoding: gzip, chunked\n\n0\n\n")
    refute_includes oracle.check(input: te_get, exchange: make_ex.call(resp_501), records: []).first.map(&:requirement),
                    "HTTP-METHODS-GET-HEAD"

    # RFC 9110 §7.8 & §7.6.1: Upgrade without Connection: upgrade does not populate rack.protocol or permit 101.
    no_conn_upg = crlf("GET /chat HTTP/1.1\nHost: example.com\nUpgrade: websocket\n\n")
    v_no_conn = oracle.judge(no_conn_upg)
    proto_fact = v_no_conn.facts.find { |f| f.key == "rack.protocol" }
    assert_equal [""], proto_fact.values
    assert_equal "HTTP-UPGRADE-ONLY-OFFERED", proto_fact.requirement

    # When the app asks to switch protocols without Connection: upgrade, oracle does not permit 101.
    switch_resp = RackProof::Response.new(status: 200, headers: [%w[content-type text/plain]], body: "", protocol: "websocket")
    v_switch = oracle.judge(no_conn_upg, respond: switch_resp)
    assert_predicate v_switch, :accept?
    assert_equal 200, v_switch.expected_response.status

    # judgeWritten rejects 101 when Connection: upgrade was absent in the request.
    resp_101 = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n"
    assert_includes oracle.check(input: no_conn_upg, exchange: make_ex.call(resp_101), records: []).first.map(&:requirement),
                    "HTTP-UPGRADE-ONLY-OFFERED"

    # RFC 9110 §9.3.8: TRACE with a body permits 400 without marking it discouraged under HTTP-METHOD-NOT-IMPLEMENTED.
    trace_body = crlf("TRACE / HTTP/1.1\nHost: example.com\nContent-Length: 5\n\n") + "hello"
    resp_400 = "HTTP/1.1 400 Bad Request\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nbad"
    findings, unsupported = oracle.check(input: trace_body, exchange: make_ex.call(resp_400), records: [])
    refute unsupported
    assert_empty findings

    # RFC 9112 §9.3: non-persistent server Connection: close is MUST.
    assert_equal :must, oracle.requirements.fetch("HTTP-NON-PERSISTENT-CLOSE").level
    pipelined = crlf("GET /one HTTP/1.1\nHost: example.com\n\nGET /two HTTP/1.1\nHost: example.com\n\n")
    assert_equal "HTTP-NON-PERSISTENT-CLOSE", oracle.judge(pipelined).after.non_persistent_close

    # RFC 9110 §7.4 & §15.5.20: 421 Misdirected Request is permitted for https:// over plain TCP.
    https_req = crlf("GET https://example.org/x HTTP/1.1\nHost: example.com\n\n")
    resp_421 = "HTTP/1.1 421 Misdirected Request\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nmisdirected"
    findings_421, unsupported_421 = oracle.check(input: https_req, exchange: make_ex.call(resp_421), records: [])
    refute unsupported_421
    assert_empty findings_421
  end

  def test_304_may_omit_application_content_length
    req = crlf("GET /page HTTP/1.1\nHost: example.com\nIf-None-Match: \"v1\"\n\n")
    respond = RackProof::Response.new(status: 304, headers: [["etag", "\"v1\""], ["content-length", "5"]], body: "")
    verdict = oracle.judge(req, respond: respond)
    assert_predicate verdict, :accept?
    assert_includes verdict.expected_response.headers, ["etag", "\"v1\""]
    refute_includes verdict.expected_response.headers, ["content-length", "5"]
  end

  def test_head_rejection_with_body_is_head_no_content_not_close_or_octet_parsing
    make_ex = ->(raw, closed: true) do
      RackProof::Client::Exchange.new(raw: raw, closed: closed, reset: false, half_closed: false,
                                      timed_out: false, write_error: false,
                                      from: 1_445_412_480, to: 1_445_412_480)
    end
    resp_400_body = "HTTP/1.1 400 Bad Request\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\n" \
                    "Connection: close\r\nContent-Length: 11\r\n\r\nBad Request"

    # Missing Host on HEAD: body on 400 violates HTTP-HEAD-NO-CONTENT, not HTTP-CLOSE-AFTER-CLOSE-SENT.
    missing_host = "HEAD /missing-host HTTP/1.1\r\n\r\n"
    reqs = oracle.check(input: missing_host, exchange: make_ex.call(resp_400_body), records: []).first.map(&:requirement)
    assert_includes reqs, "HTTP-HEAD-NO-CONTENT"
    refute_includes reqs, "HTTP-CLOSE-AFTER-CLOSE-SENT"

    # Bare LF + obs-text on HEAD: rejecting bare LF with a 400 body must not blame HTTP-OCTET-PARSING.
    bare_lf_obs = "HEAD /obs HTTP/1.1\nHost: example.com\r\nX-Bin: a\xFFb\r\n\r\n".b
    reqs_obs = oracle.check(input: bare_lf_obs, exchange: make_ex.call(resp_400_body), records: []).first.map(&:requirement)
    assert_includes reqs_obs, "HTTP-HEAD-NO-CONTENT"
    refute_includes reqs_obs, "HTTP-OCTET-PARSING"
    refute_includes reqs_obs, "HTTP-CLOSE-AFTER-CLOSE-SENT"
  end

  def test_205_with_body_and_invalid_content_length_blames_205_not_syntax
    req = crlf("GET /reset HTTP/1.1\nHost: example.com\n\n")
    respond = RackProof::Response.new(status: 205, headers: [%w[content-length 2abc]], body: "hello")
    raw = "HTTP/1.1 205 Reset Content\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Length: 5\r\n\r\nhello"
    ex = RackProof::Client::Exchange.new(raw: raw, closed: false, reset: false, half_closed: false,
                                         timed_out: false, write_error: false,
                                         from: 1_445_412_480, to: 1_445_412_480)
    rec = JSON.generate({ "http" => { "method" => "474554", "target" => "2f7265736574", "protocol" => "485454502f312e31",
                                      "fields" => [["686f7374", "6578616d706c652e636f6d"]] }, "body" => "" })
    findings, _ = oracle.check(input: req, exchange: ex, records: [rec], respond: [respond], mode: :http)
    reqs = findings.map(&:requirement)
    assert_includes reqs, "HTTP-RESPONSE-205-NO-CONTENT"
    refute_includes reqs, "HTTP-RESPONSE-SYNTAX"
  end

  def test_connect_app_405_without_allow_does_not_blame_server_for_405_allow
    req = crlf("CONNECT example.com:443 HTTP/1.1\nHost: example.com:443\n\nGET /after HTTP/1.1\nHost: example.com\n\n")
    respond = RackProof::Response.new(status: 405, headers: [%w[content-type text/plain], %w[content-length 2]], body: "no")
    raw = "HTTP/1.1 405 Method Not Allowed\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nno" \
          "HTTP/1.1 200 OK\r\nDate: Wed, 21 Oct 2015 07:28:00 GMT\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
    ex = RackProof::Client::Exchange.new(raw: raw, closed: false, reset: false, half_closed: false,
                                         timed_out: false, write_error: false,
                                         from: 1_445_412_480, to: 1_445_412_480)
    recs = [
      JSON.generate({ "http" => { "method" => "434f4e4e454354", "target" => "6578616d706c652e636f6d3a343433",
                                  "protocol" => "485454502f312e31", "fields" => [["686f7374", "6578616d706c652e636f6d3a343433"]] }, "body" => "" }),
      JSON.generate({ "http" => { "method" => "474554", "target" => "2f6166746572",
                                  "protocol" => "485454502f312e31", "fields" => [["686f7374", "6578616d706c652e636f6d"]] }, "body" => "" })
    ]
    findings, _ = oracle.check(input: req, exchange: ex, records: recs, respond: [respond], mode: :http)
    reqs = findings.map(&:requirement)
    assert_includes reqs, "HTTP-CONNECT-REJECT-CLOSE"
    refute_includes reqs, "HTTP-RESPONSE-405-ALLOW"
  end
end
