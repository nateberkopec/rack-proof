# frozen_string_literal: true

require_relative "test_helper"

# The suite against servers: the unmutated toy server must pass, and every
# mutant must be caught.
class ConformanceTest < Minitest::Test
  include RackProofTest

  parallelize_me!
  # Each test mostly waits on a server, so many run at once.
  Minitest.parallel_executor = Minitest::Parallel::Executor.new(Integer(ENV.fetch("MT_CPU", 16)))

  # CONFORMANCE_SHARD=i/n runs every n-th test, from the i-th, so that
  # several processes, each with an oracle of its own, can share the work.
  def self.runnable_methods
    methods = super
    shard = ENV["CONFORMANCE_SHARD"] or return methods
    index, count = shard.split("/").map { Integer(_1) }
    methods.sort.select.with_index { |_, k| k % count == index }
  end

  SCENARIOS = (AUTHORED + GRAMMAR + GENERATED).freeze

  # The unmodified toy server passes every scenario. The scenarios are run in
  # slices, each against a server of its own, so that they run side by side.
  SLICES = 8
  SCENARIOS.each_slice(SCENARIOS.length.fdiv(SLICES).ceil).with_index do |slice, i|
    define_method("test_unmutated_toy_server_conforms_#{i}") do
      results = run_against("toy", slice)

      assert_empty results.select(&:fail?), describe_failures(results)
      assert_operator results.count(&:pass?), :>, slice.length / 2
    end
  end

  def test_unmutated_toy_server_conforms_adversarial_response_matrix
    matrix = RackProof::Generator.adversarial_response_matrix
    results = run_against("toy", matrix)

    assert_empty results.select(&:fail?), describe_failures(results)
    assert_equal matrix.length, results.count(&:pass?)
  end

  # Which requirement each deliberate defect must be caught under.
  EXPECTED = {
    "ws-before-colon" => "HTTP-FIELD-WS-BEFORE-COLON",
    "no-host-check" => "HTTP-HOST-MISSING",
    "duplicate-host" => "HTTP-HOST-DUPLICATE",
    "last-field-wins" => "RACK-ENV-HTTP-FIELDS",
    "comma-join-cookie" => "RACK-ENV-HTTP-FIELDS",
    "keep-trailing-ows" => "RACK-ENV-HTTP-FIELDS",
    "drop-query" => "RACK-ENV-QUERY-STRING",
    "path-includes-query" => "RACK-ENV-PATH-INFO",
    "decode-path" => "RACK-ENV-PATH-INFO",
    "http-content-length" => "RACK-ENV-NO-HTTP-CONTENT",
    "lenient-content-length" => "HTTP-CONTENT-LENGTH-INVALID",
    "protocol-always-1.1" => "RACK-ENV-SERVER-PROTOCOL",
    "eager-dispatch" => "SEC-INCOMPLETE-HEAD",
    "split-crlf" => "RACK-APP-INVOKED-ONCE",
    "control-in-target" => "SEC-TARGET-CONTROL-OCTET",
    "ignore-bad-field-line" => "SEC-FIELD-LINE-SYNTAX",
    "missing-version" => "SEC-REQUEST-LINE-SYNTAX",
    "upcase-method" => "RACK-METHOD-FAITHFUL",
    "absolute-form-raw" => "RACK-ENV-PATH-INFO",
    "reject-absolute-form" => "HTTP-TARGET-ABSOLUTE-FORM",
    "underscore-collision" => "SEC-FIELD-NAME-UNDERSCORE",
    "unfold-without-space" => "HTTP-OBS-FOLD",
    "keep-nul" => "HTTP-FIELD-VALUE-NUL",
    "short-body" => "RACK-INPUT-BODY",
    "raw-chunked-body" => "RACK-INPUT-BODY",
    "content-length-over-chunked" => "HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH",
    "ignore-transfer-coding" => "HTTP-TRANSFER-ENCODING-NOT-CHUNKED",
    "ignore-connection-close" => "HTTP-CONNECTION-CLOSE",
    "http10-keep-open" => "HTTP-1.0-CLOSE",
    "head-body" => "HTTP-HEAD-NO-CONTENT",
    "chunked-to-http10" => "HTTP-NO-CHUNKED-TO-1.0",
    "length-in-204" => "HTTP-NO-CONTENT-STATUS",
    "unread-body-desync" => "HTTP-READ-BODY-OR-CLOSE",
    "lenient-chunk-line" => "HTTP-CHUNKED-MALFORMED",
    "merge-trailers" => "HTTP-TRAILER-NOT-MERGED",
    "host-not-validated" => "HTTP-HOST-INVALID",
    "chunk-size-wrap" => "HTTP-CHUNK-SIZE-OVERFLOW",
    "truncated-body" => "HTTP-BODY-INCOMPLETE",
    "host-header-over-target" => "HTTP-TARGET-ABSOLUTE-FORM",
    "frozen-env" => "RACK-ENV-HASH",
    "no-rack-errors" => "RACK-ERRORS-INTERFACE",
    "input-eof-empty" => "RACK-INPUT-EOF",
    "text-input" => "RACK-INPUT-INTERFACE",
    "scheme-from-target" => "RACK-URL-SCHEME",
    "naive-host-split" => "RACK-SERVER-NAME",
    "protocol-string" => "RACK-PROTOCOL",
    "uncallable-hijack" => "RACK-CALLABLES",
    "connect-length" => "HTTP-CONNECT-RESPONSE",
    "deliver-asterisk" => "HTTP-METHOD-SPECIFIC-TARGET-FORMS",
    "connect-any-port" => "HTTP-CONNECT-PORT",
    "expect-400" => "HTTP-EXPECT-UNKNOWN",
    "accept-empty-host" => "HTTP-URI-EMPTY-HOST",
    "strict-list" => "HTTP-LIST-EMPTY-ELEMENTS",
    "connect-keep-open" => "HTTP-CONNECT-REJECT-CLOSE",
    "carry-fields" => "HTTP-CONNECTION-NO-CARRYOVER",
    "content-length-zero" => "RACK-ENV-CONTENT-LENGTH-PRESENCE",
    "upgrade-in-1.0" => "HTTP-UPGRADE-IGNORED-IN-1.0",
    "symbol-cgi-value" => "RACK-ENV-CGI-STRING-VALUES",
    "reserved-rack-key" => "RACK-ENV-RACK-PREFIX-RESERVED",
    "bad-logger" => "RACK-ENV-LOGGER",
    "bad-session" => "RACK-ENV-SESSION",
    "bad-multipart-buffer-size" => "RACK-ENV-MULTIPART-BUFFER-SIZE",
    "bad-multipart-tempfile-factory" => "RACK-ENV-MULTIPART-TEMPFILE-FACTORY",
    "bad-multipart-tempfile-factory-return" => "RACK-ENV-MULTIPART-TEMPFILE-FACTORY",
    "loose-ipv6" => "HTTP-HOST-INVALID",
    "deliver-userinfo" => "HTTP-TARGET-USERINFO",
    "deliver-chunked-params" => "HTTP-CHUNKED-PARAMETERS",
    "strict-http10-line" => "HTTP-1.0-REQUEST-LINE-TOLERANT",
    "unknown-coding-400" => "HTTP-TRANSFER-CODING-UNKNOWN",
    "short-request-line" => "HTTP-REQUEST-LINE-8000",
    "no-date" => "HTTP-DATE-ORIGIN",
    "asctime-date" => "HTTP-RESPONSE-DATE-FORMAT",
    "no-reason-space" => "HTTP-RESPONSE-SYNTAX",
    "echo-version" => "HTTP-RESPONSE-VERSION-CONFORMANT",
    "duplicate-content-type" => "HTTP-RESPONSE-FIELD-NOT-REPEATED",
    "length-and-chunked" => "HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE",
    "double-chunked" => "HTTP-RESPONSE-CHUNKED-ONCE",
    "gzip-te-keep-open" => "HTTP-RESPONSE-TRANSFER-CODING-FINAL",
    "http10-empty-no-length" => "HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH",
    "connection-empty-element" => "HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT",
    "keep-alive-unlisted" => "HTTP-RESPONSE-HOP-FIELD-LISTED",
    "connection-names-date" => "HTTP-RESPONSE-CONNECTION-OPTION-HOP-ONLY",
    "own-405" => "HTTP-RESPONSE-405-ALLOW",
    "own-401" => "HTTP-RESPONSE-401-CHALLENGE",
    "own-426" => "HTTP-UPGRADE-426",
    "adds-via" => "HTTP-RESPONSE-ROLE-ELEMENTS",
    "switch-without-upgrade" => "HTTP-UPGRADE-101-HEADER",
    "switch-to-h2c" => "HTTP-UPGRADE-ONLY-OFFERED",
    "switch-skips-continue" => "HTTP-UPGRADE-EXPECT-CONTINUE",
    "adds-extensions" => "HTTP-WEBSOCKET-EXTENSIONS-REQUESTED",
    "rack-headers-sent" => "RACK-RESPONSE-RACK-HEADERS-HIDDEN",
    "trailer-content-type" => "HTTP-RESPONSE-TRAILER-FIELDS",
    "304-content-length" => "HTTP-RESPONSE-CONTENT-LENGTH-304",
    "early-hints-to-1.0" => "HTTP-NO-1XX-TO-1.0",
    "early-hints-length" => "HTTP-NO-CONTENT-STATUS",
    "early-hints-drops-header" => "RACK-EARLY-HINTS-PAYLOAD",
    "304-drops-etag" => "HTTP-RESPONSE-304-FIELDS",
    "stale-date" => "HTTP-DATE-ACCURATE",
    "close-delimited" => "HTTP-RESPONSE-LENGTH-DELIMITED",
    "always-chunked" => "HTTP-RESPONSE-CONTENT-LENGTH-KNOWN",
    "silent-400" => "HTTP-ERROR-RESPONSE-EXPLANATION",
    "untyped-400" => "HTTP-RESPONSE-CONTENT-TYPE",
    "no-space-after-colon" => "HTTP-RESPONSE-COMMON-FORM",
    "own-511" => "HTTP-RESPONSE-511-NOT-GENERATED",
    "431-unnamed" => "HTTP-RESPONSE-431-FIELD-NAMED",
    "guess-content-type" => "RACK-RFC3875-RESPONSE-CONTENT-TYPE-NOT-ADDED",
    "undeclared-trailer" => "HTTP-RESPONSE-TRAILER-DECLARED",
    "304-content-type" => "HTTP-RESPONSE-304-NO-ADDED-METADATA",
    "get-only-field" => "HTTP-HEAD-SAME-FIELDS",
    "no-continue" => "HTTP-EXPECT-CONTINUE",
    "ignore-half-close" => "HTTP-CLIENT-CLOSE-HONORED",
    "linger-incomplete" => "HTTP-BODY-INCOMPLETE",
    "keep-open-after-close" => "HTTP-CLOSE-AFTER-CLOSE-SENT",
    "close-without-announcing" => "HTTP-CLOSE-ANNOUNCED",
    "one-request-per-connection" => "HTTP-PERSISTENT-CONNECTIONS",
    "abrupt-close" => "HTTP-LINGERING-CLOSE",
    "fold-set-cookie" => "HTTP-SET-COOKIE-NOT-FOLDED",
    "adds-subprotocol" => "HTTP-WEBSOCKET-SUBPROTOCOL-NOT-ADDED",
    "no-body-close" => "RACK-BODY-CLOSED",
    "each-twice" => "RACK-BODY-EACH-ONCE",
    "call-before-each" => "RACK-BODY-EACH-PREFERRED",
    "each-after-close" => "RACK-BODY-NOT-CONSUMED-AFTER-CLOSE",
    "call-twice" => "RACK-STREAMING-BODY-CALL",
    "thin-stream" => "RACK-STREAMING-BODY-STREAM",
    "stream-drops-write" => "RACK-STREAMING-BODY-WRITE",
    "hijack-preamble" => "RACK-FULL-HIJACK",
    "hijack-write-only" => "RACK-FULL-HIJACK-READ",
    "partial-write-only" => "RACK-PARTIAL-HIJACK-BIDIRECTIONAL",
    "closes-unasked" => "RACK-STREAMING-BODY-NO-CLOSE",
    "partial-sends-body" => "RACK-PARTIAL-HIJACK",
    "partial-iterates-body" => "RACK-PARTIAL-HIJACK",
    "finished-not-called" => "RACK-RESPONSE-FINISHED",
    "finished-fifo" => "RACK-RESPONSE-FINISHED-ORDER",
    "finished-not-called-on-error" => "RACK-RESPONSE-FINISHED-ERROR",
    "input-read-ignores-length" => "RACK-INPUT-READ",
    "input-read-ignores-buffer" => "RACK-INPUT-READ",
    "input-gets-whole-body" => "RACK-INPUT-GETS",
    "input-each-non-string" => "RACK-INPUT-EACH",
    "input-no-close" => "RACK-INPUT-CLOSE",
    "broken-rack-errors" => "RACK-ERRORS-WRITABLE",
    "to-path-sends-path" => "RACK-BODY-TO-PATH",
    "to-path-no-close" => "RACK-BODY-TO-PATH",
    "last-response-header-wins" => "RACK-RESPONSE-ARRAY-HEADERS",
    "ignore-rack-protocol" => "RACK-RESPONSE-PROTOCOL-UPGRADE",
    "drop-if-none-match" => "HTTP-PRECONDITION-FIELDS-DELIVERED",
    "accept-version-major" => "SEC-VERSION-MAJOR",
    "unfold-with-space" => "SEC-OBS-FOLD",
    "keep-ctl" => "SEC-FIELD-VALUE-CONTROL",
    "deliver-te-and-cl" => "SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH",
    "duplicate-request-chunked" => "HTTP-TRANSFER-ENCODING-NOT-CHUNKED",
    "bad-te-syntax" => "HTTP-TRANSFER-ENCODING-NOT-CHUNKED",
    "connect-port-overflow" => "HTTP-CONNECT-PORT",
    "bad-userinfo" => "RACK-PATH-INFO-FORM",
    "early-hints-no-reason-space" => "HTTP-RESPONSE-SYNTAX",
    "wrong-weekday-date" => "HTTP-RESPONSE-DATE-FORMAT",
    "truncated-response-cl" => "HTTP-RESPONSE-SYNTAX",
    "trailer-ctl" => "SEC-FIELD-VALUE-CONTROL",
    "unsolicited-gzip-te" => "HTTP-RESPONSE-TE-NEGOTIATED",
    "adds-te-response" => "HTTP-RESPONSE-ROLE-ELEMENTS",
    "wrong-continue-status" => "HTTP-EXPECT-CONTINUE",
    "206-drops-content-range" => "HTTP-RESPONSE-206-CONTENT-RANGE",
    "206-drops-etag" => "HTTP-RESPONSE-206-FIELDS",
    "416-drops-content-range" => "HTTP-RESPONSE-416-CONTENT-RANGE",
    "own-301-no-location" => "HTTP-RESPONSE-301-LOCATION",
    "own-trace-bad-type" => "HTTP-TRACE-LOOPBACK",
    "own-trace-leaks-credentials" => "HTTP-TRACE-LOOPBACK",
    "408-no-close" => "HTTP-RESPONSE-408-CLOSE",
    "buffers-body" => "SEC-STREAMING-NOT-BUFFERED",
    "holds-early-hints" => "SEC-STREAMING-NOT-BUFFERED",
    "completes-failed-body" => "SEC-BODY-ERROR-NOT-COMPLETED",
    "500-after-head" => "SEC-BODY-ERROR-NOT-COMPLETED",
    "short-body-keep-open" => "SEC-RESPONSE-LENGTH-MISMATCH",
    "long-body-overrun" => "SEC-RESPONSE-LENGTH-MISMATCH",
    "raw-response-fields" => "SEC-RESPONSE-FIELD-INJECTION",
    "raw-status" => "SEC-RESPONSE-STATUS-INVALID",
    "ignore-client-abort" => "SEC-CLIENT-ABORT-STOPS-BODY",
    "abort-no-body-close" => "RACK-BODY-CLOSED",
    "abort-skips-finished" => "RACK-RESPONSE-FINISHED",
    "shared-response" => "SEC-CONNECTION-ISOLATION",
    "app-204-content-length" => "HTTP-NO-CONTENT-STATUS",
    "app-connection-close-keep-open" => "HTTP-CLOSE-AFTER-CLOSE-SENT",
    "buffers-request-body" => "SEC-REQUEST-STREAMING-NOT-BUFFERED",
    "upgrade-drops-headers" => "RACK-RESPONSE-PROTOCOL-UPGRADE",
    "upgrade-write-only" => "RACK-RESPONSE-PROTOCOL-UPGRADE",
    "app-205-content" => "HTTP-RESPONSE-205-NO-CONTENT",
    "app-101-body" => "HTTP-NO-CONTENT-STATUS",
    "app-malformed-content-length" => "HTTP-RESPONSE-SYNTAX",
    "app-te-with-cl" => "HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE",
    "omit-server-port" => "RACK-RFC3875-SERVER-PORT",
    "wrong-server-port" => "RACK-RFC3875-SERVER-PORT",
    "accept-multi-digit-version" => "HTTP-VERSION-SYNTAX",
    "206-multipart-no-boundary" => "HTTP-RESPONSE-206-MULTIPART",
    "own-options-no-allow" => "HTTP-RESPONSE-OPTIONS-ALLOW",
    "500-after-hijack" => "RACK-FULL-HIJACK",
    "500-after-body-close" => "RACK-APP-INVOKED-ONCE",
    "strip-gzip-te" => "RACK-INPUT-BODY",
    "case-sensitive-expect" => "HTTP-EXPECT-CONTINUE"
  }.freeze

  def test_every_mutation_has_an_expected_requirement
    assert_equal RackProof::ToyServer::MUTATIONS.keys.sort, EXPECTED.keys.sort
  end

  EXPECTED.each do |mutation, requirement|
    define_method("test_mutant_is_caught_#{mutation.gsub(/\W/, "_")}") do
      results = run_against("toy:#{mutation}", SCENARIOS, until_violated: requirement)
      # A recommendation the mutant ignores counts too.
      violated = results.flat_map { |r| (r.failures + r.recommendations).map(&:requirement) }.uniq

      assert_includes violated, requirement,
                      "the suite did not catch a server that #{RackProof::ToyServer::MUTATIONS.fetch(mutation)}"
    end
  end

  { "node" => "node", "go" => "go", "hyper" => "cargo", "nginx" => "cc", "verilith" => "cargo" }.each do |server_name, bin|
    define_method("test_http_only_adapter_smoke_#{server_name}") do
      skip "#{bin} not available in PATH" unless system("which", bin, out: File::NULL, err: File::NULL)

      smoke = [
        RackProof::Scenario.new(id: "smoke/get", input: crlf("GET /hello?a=1 HTTP/1.1\nHost: example.com\n\n")),
        RackProof::Scenario.new(id: "smoke/post",
                                input: crlf("POST /echo HTTP/1.1\nHost: example.com\nContent-Length: 5\n\n") + "hello"),
        RackProof::Scenario.new(id: "smoke/ws-before-colon",
                                input: crlf("GET / HTTP/1.1\nHost: example.com\nX-Bad : 1\n\n")),
        RackProof::Scenario.new(id: "smoke/rack-streaming",
                                input: crlf("GET / HTTP/1.1\nHost: example.com\n\n"),
                                respond: RackProof::Response.new(body_kind: "streaming"))
      ]
      results = run_against(server_name, smoke)

      assert_equal :pass, results[0].status, describe_failures([results[0]])
      assert_equal :pass, results[1].status, describe_failures([results[1]])
      assert_equal :unsupported, results[3].status
      # HTTP-only mode never emits Rack-category findings.
      all_findings = results.flat_map { |r| r.failures + r.recommendations }
      assert(all_findings.none? { |f| oracle.requirements.fetch(f.requirement).category == :rack },
             all_findings.map(&:requirement).inspect)
    end
  end

  %w[hyper verilith].each do |name|
    define_method("test_#{name}_scripted_responses") do
      skip "cargo not available in PATH" unless system("which", "cargo", out: File::NULL, err: File::NULL)

      server = RackProof::Server.new(RackProof::Adapters.fetch(name)).start
      server.respond_with([
        RackProof::Response.new(status: 201, headers: [%w[content-length 2], %w[x-test first]], body: "ok"),
        RackProof::Response.new(status: 202, body: "next")
      ])
      # A sync marker must leave both scripted responses for the application.
      input = crlf("GET /__rack_proof__/sync HTTP/1.1\nHost: h\n\n" \
                   "POST /one HTTP/1.1\nHost: h\nContent-Length: 2\n\nhi" \
                   "GET /two HTTP/1.1\nHost: h\nConnection: close\n\n")
      plan = [RackProof::Step.new(parts: [[input, 0]])]
      expect = RackProof::Client::Expectation.new(responses: 3, head: [false] * 3, close: true)
      exchange = RackProof::Client.exchange(server.host, server.port, plan, expect: expect, timeout: 2, quiet: 0)
      pos = 0
      responses = 3.times.map do
        response, pos = RackProof::ResponseParser.parse(exchange.raw, pos, head: false, closed: exchange.closed)
        response
      end
      assert_equal [200, 201, 202], responses.map(&:status)
      assert_equal ["first"], responses[1].header("x-test")
      assert_equal %w[ok next], responses.drop(1).map(&:body)
      records = File.readlines(server.observation_log).map { |line| JSON.parse(line) }
      assert_equal 0, records.first.fetch("in_flight")
      assert_equal RackProof::Bytes.hex("hi"), records[1].fetch("body")
    ensure
      server&.stop
    end
  end
end
