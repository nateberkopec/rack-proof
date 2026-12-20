# frozen_string_literal: true

require "zlib"
require_relative "test_helper"

# Verifies RFC 1951 fixed-Huffman + stored-block DEFLATE decoding in the Lean
# oracle for standard Zlib.gzip / Zlib.deflate payloads and non-empty framing
# scenarios.
class NonemptyFramingTest < Minitest::Test
  include RackProofTest

  Exchange = RackProof::Client::Exchange

  GOOD_FACTS = {
    "env.hash" => "true", "env.frozen" => "false", "env.string_keys" => "true", "cgi.binary" => "true",
    "rack.input.responds" => "each,gets,read", "rack.input.encoding" => "ASCII-8BIT",
    "rack.input.gets_at_eof" => "nil", "rack.input.read_length_at_eof" => "nil",
    "rack.input.read_at_eof" => "\"\"", "rack.errors.responds" => "flush,puts,write",
    "cgi.strings" => "true", "rack.keys" => "rack.errors,rack.input,rack.url_scheme"
  }.freeze

  def chunked(payload)
    "#{payload.bytesize.to_s(16)}\r\n#{payload}\r\n0\r\n\r\n".b
  end

  def te_request(te_header, payload)
    "POST / HTTP/1.1\r\nHost: example.com\r\n#{te_header}\r\n\r\n".b + chunked(payload)
  end

  def response(status, body = "", headers = { "content-type" => "application/json" })
    fields = headers.merge("content-length" => body.bytesize.to_s).map { |k, v| "#{k}: #{v}\r\n" }.join
    "HTTP/1.1 #{status} X\r\n#{fields}\r\n#{body}"
  end

  GOOD_ENV = {
    "REQUEST_METHOD" => "POST",
    "SCRIPT_NAME" => "",
    "PATH_INFO" => "/",
    "QUERY_STRING" => "",
    "SERVER_NAME" => "example.com",
    "SERVER_PORT" => "80",
    "SERVER_PROTOCOL" => "HTTP/1.1",
    "HTTP_HOST" => "example.com",
    "rack.url_scheme" => "http"
  }.freeze

  def record(body, content_length: body.bytesize.to_s)
    env = GOOD_ENV.merge("CONTENT_LENGTH" => content_length)
    JSON.generate(
      "env" => env.transform_values { |v| RackProof::Bytes.hex(v) },
      "body" => RackProof::Bytes.hex(body),
      "facts" => GOOD_FACTS.transform_values { |v| RackProof::Bytes.hex(v) }
    )
  end

  def check(input, raw, records, closed: true)
    verdict = oracle.judge(input)
    checker = RackProof::Checker.new(
      ->(id) { oracle.requirements.fetch(id).level == :must },
      input: input, oracle: oracle
    )
    checker.check(verdict, Exchange.new(raw: raw.b, closed: closed, timed_out: false, write_error: nil), records).first
  end

  def test_default_zlib_gzip_hello_is_decoded_not_unsupported
    gz = Zlib.gzip("hello")
    [
      "Transfer-Encoding: gzip, chunked",
      "Transfer-Encoding: x-gzip, chunked",
      "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked"
    ].each do |te|
      req = te_request(te, gz)
      verdict = oracle.judge(req)

      assert_predicate verdict, :choice?, "expected choice (not unsupported) for #{te}"
      accepted = verdict.leaves.find(&:accept?)
      refute_nil accepted, "expected an accept alternative decoding gzip for #{te}"
      assert_equal "hello", accepted.body
      assert_equal ["5"], accepted.env.find { |e| e.key == "CONTENT_LENGTH" }.values
      assert_includes verdict.leaves.select(&:reject?).map(&:statuses), [501]

      # 501 refusal passes.
      assert_empty check(req, response(501), [], closed: true)

      # Decoded "hello" passes.
      decoded_rec = record("hello")
      assert_empty check(req, response(200, decoded_rec), [decoded_rec])

      # Delivering raw compressed gzip bytes to rack.input violates RACK-INPUT-BODY.
      raw_rec = record(gz)
      findings = check(req, response(200, raw_rec), [raw_rec])
      assert_includes findings.map(&:requirement), "RACK-INPUT-BODY"
    end
  end

  def test_default_zlib_deflate_hello_is_decoded_not_unsupported
    df = Zlib.deflate("hello")
    req = te_request("Transfer-Encoding: deflate, chunked", df)
    verdict = oracle.judge(req)

    assert_predicate verdict, :choice?
    accepted = verdict.leaves.find(&:accept?)
    refute_nil accepted
    assert_equal "hello", accepted.body
    assert_equal ["5"], accepted.env.find { |e| e.key == "CONTENT_LENGTH" }.values
    assert_includes verdict.leaves.select(&:reject?).map(&:statuses), [501]

    assert_empty check(req, response(501), [], closed: true)

    decoded_rec = record("hello")
    assert_empty check(req, response(200, decoded_rec), [decoded_rec])

    raw_rec = record(df)
    findings = check(req, response(200, raw_rec), [raw_rec])
    assert_includes findings.map(&:requirement), "RACK-INPUT-BODY"
  end

  def test_fixed_huffman_lz77_backreferences_and_run_length_overlap
    [
      "hello hello hello",
      "a" * 30,
      "abcabcabcabcabcabcabc",
      ""
    ].each do |plain|
      gz_req = te_request("Transfer-Encoding: gzip, chunked", Zlib.gzip(plain))
      gz_accepted = oracle.judge(gz_req).leaves.find(&:accept?)
      refute_nil gz_accepted, "expected gzip decode for #{plain.inspect}"
      assert_equal plain, gz_accepted.body

      df_req = te_request("Transfer-Encoding: deflate, chunked", Zlib.deflate(plain))
      df_accepted = oracle.judge(df_req).leaves.find(&:accept?)
      refute_nil df_accepted, "expected deflate decode for #{plain.inspect}"
      assert_equal plain, df_accepted.body
    end
  end

  def test_stored_block_and_stacked_gzip_deflate_codings
    stored_df = Zlib::Deflate.deflate("hello", Zlib::NO_COMPRESSION)
    stored_req = te_request("Transfer-Encoding: deflate, chunked", stored_df)
    assert_equal "hello", oracle.judge(stored_req).leaves.find(&:accept?)&.body

    stacked = Zlib.deflate(Zlib.gzip("hello"))
    stacked_req = te_request("Transfer-Encoding: gzip, deflate, chunked", stacked)
    assert_equal "hello", oracle.judge(stacked_req).leaves.find(&:accept?)&.body
  end

  def test_corrupt_or_uncompressed_payload_under_gzip_stays_unsupported
    raw_req = te_request("Transfer-Encoding: gzip, chunked", "hello")
    assert_predicate oracle.judge(raw_req), :unsupported?

    # Corrupt gzip ISIZE trailer
    bad_isize = Zlib.gzip("hello").dup
    bad_isize.setbyte(bad_isize.bytesize - 4, 99)
    assert_predicate oracle.judge(te_request("Transfer-Encoding: gzip, chunked", bad_isize)), :unsupported?
  end

  def test_nonempty_framing_scenarios_are_supported_and_match_expect
    path = File.join(RackProof::ROOT, "scenarios/http11/framing-nonempty.json")
    scenarios = RackProof::Scenario.load_file(path)
    refute_empty scenarios

    scenarios.each do |scenario|
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      refute_predicate verdict, :unsupported?, "#{scenario.id} should not be unsupported"
      assert_equal scenario.expect, verdict.kind, scenario.id
    end
  end
end
