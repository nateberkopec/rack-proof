# frozen_string_literal: true

require_relative "test_helper"
require "rack_proof/cli"

class GrammarTest < Minitest::Test
  include RackProofTest

  def derivations_for(production_name)
    RackProof::Grammar.production(production_name).derivations.map(&:value)
  end

  def test_all_expected_productions_are_registered
    names = RackProof::Grammar::PRODUCTIONS.map(&:name)

    %i[
      http_version method host content_length transfer_encoding
      expect field_name chunk_size request_target
    ].each do |name|
      assert_includes names, name
    end
  end

  def test_http_version_derives_symmetric_major_and_minor_mutations
    values = derivations_for(:http_version)

    # Multi-digit major AND multi-digit minor derived symmetrically from single-DIGIT Repeat.
    assert_includes values, "HTTP/01.1".b
    assert_includes values, "HTTP/10.1".b
    assert_includes values, "HTTP/1.01".b
    assert_includes values, "HTTP/1.10".b
    # Wrong char class on both major and minor.
    assert_includes values, "HTTP/a.1".b
    assert_includes values, "HTTP/1.a".b
    # Empty major and minor.
    assert_includes values, "HTTP/.1".b
    assert_includes values, "HTTP/1.".b
    # Case variants on case-sensitive "HTTP/".
    assert_includes values, "http/1.1".b
    # Delimiter violations and trailing garbage.
    assert_includes values, "HTTP/11".b
    assert_includes values, "HTTP/1.1.1".b
    assert_includes values, "HTTP/1.1x".b

    # Verify Lean oracle rejects multi-digit minor version under RFC 9112 §2.3 HTTP-VERSION-SYNTAX.
    verdict = oracle.judge("GET / HTTP/1.10\r\nHost: example.com\r\n\r\n")
    assert_equal "HTTP-VERSION-SYNTAX", verdict.requirement
  end

  def test_host_derives_port_and_ip_literal_negative_cases
    values = derivations_for(:host)

    assert_includes values, "example.com:".b
    assert_includes values, "example.com:abc".b
    assert_includes values, "example.com:80abc".b
    assert_includes values, "example.com:80:90".b
    assert_includes values, ":".b
    assert_includes values, "[::1]:abc".b
    assert_includes values, "[::1]:80:90".b
    assert_includes values, "[::1]:".b

    %w[example.com:abc example.com:80:90 [::1]:abc].each do |host|
      verdict = oracle.judge("GET / HTTP/1.1\r\nHost: #{host}\r\n\r\n")
      assert_predicate verdict, :reject?, "expected reject for Host: #{host}"
      assert_equal "HTTP-HOST-INVALID", verdict.requirement, host
    end
  end

  def test_content_length_derives_garbage_arity_and_overflow
    values = derivations_for(:content_length)

    assert_includes values, "".b
    assert_includes values, "abc".b
    assert_includes values, "2abc".b
    assert_includes values, "abc2".b
    assert_includes values, "2-".b
    assert_includes values, "18446744073709551621".b
    assert_includes values, "2, 2".b
    assert_includes values, "2, 5".b

    verdict = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2abc\r\n\r\nhi")
    assert_predicate verdict, :reject?
    assert_equal "HTTP-CONTENT-LENGTH-INVALID", verdict.requirement
  end

  def test_expect_derives_case_variants_and_invalid_framing_combinations
    values = derivations_for(:expect)

    assert_includes values, "100-CONTINUE".b
    assert_includes values, "100-CoNtInUe".b
    assert_includes values, "100-continue, other-expectation".b

    scenarios = RackProof::Grammar.scenarios_for(:expect)
    assert scenarios.any? { |s| s.input.include?("Expect: 100-CONTINUE") && s.input.include?("Content-Length: 2abc") }
    assert scenarios.any? { |s| s.input.include?("Expect: 100-CONTINUE") && s.input.include?("Transfer-Encoding: gzip") }

    upper = oracle.judge("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 2\r\nExpect: 100-CONTINUE\r\n\r\nhi")
    accepted = upper.leaves.find(&:accept?)
    refute_nil accepted
    assert_equal "HTTP-EXPECT-CONTINUE", accepted.expected_response.expect_continue
  end

  def test_field_name_derives_non_tchar_and_reserved_underscores
    values = derivations_for(:field_name)

    assert_includes values, "".b
    assert_includes values, "X-Custom(".b
    assert_includes values, "X-Custom ".b
    assert_includes values, "Content_Type".b
    assert_includes values, "Content_Length".b
    assert_includes values, "Transfer_Encoding".b

    %w[Content_Type Content_Length].each do |name|
      verdict = oracle.judge("GET / HTTP/1.1\r\nHost: example.com\r\n#{name}: val\r\n\r\n")
      assert_equal "SEC-FIELD-NAME-UNDERSCORE", verdict.requirement, name
    end
  end

  def test_chunk_size_derives_overflow_hex_case_and_extension_errors
    values = derivations_for(:chunk_size)

    assert_includes values, "".b
    assert_includes values, "g".b
    assert_includes values, "5g".b
    assert_includes values, "5 ".b
    assert_includes values, "100000005".b
    assert_includes values, "10000000000000000".b
    assert_includes values, "a".b
    assert_includes values, "A".b
    assert_includes values, "5;".b
  end

  def test_request_target_derives_origin_absolute_connect_and_asterisk_mutations
    values = derivations_for(:request_target)

    assert_includes values, "example.com:0".b
    assert_includes values, "example.com:65536".b
    assert_includes values, "example.com:abc".b
    assert_includes values, "example.com:443:90".b
    assert_includes values, "http://a@b@example.com/abs".b
    assert_includes values, "*".b
  end

  def test_grammar_scenarios_are_unique_deterministic_and_judged_by_oracle
    scenarios = RackProof::Grammar.scenarios
    assert_equal scenarios, RackProof::Grammar.scenarios

    ids = scenarios.map(&:id)
    assert_equal ids.uniq, ids, "grammar scenario IDs must be unique"

    kinds = scenarios.map { |s| oracle.judge(s.input, respond: s.respond).kind }.tally
    %i[accept reject choice incomplete].each do |kind|
      assert_operator kinds.fetch(kind, 0), :>, 0, "expected grammar scenarios to reach #{kind}"
    end
    assert_equal 0, kinds.fetch(:unsupported, 0), "grammar scenarios should not produce unsupported verdicts"
  end

  def test_grammar_scenarios_cover_all_structural_derivation_categories
    categories = RackProof::Grammar::PRODUCTIONS.flat_map { |p| p.derivations.map(&:category) }.uniq

    %i[wrong_char_class arity boundary case_variant garbage delimiter overflow].each do |cat|
      assert_includes categories, cat
    end
  end

  def test_cli_collect_scenarios_respects_grammar_flag
    cli = RackProof::CLI.new([])
    base = { scenarios: File.join(RackProof::ROOT, "scenarios"), authored: false, grammar: true, generated: false, count: 0 }

    with_grammar = cli.send(:collect_scenarios, base, 1)
    assert_equal RackProof::Grammar.scenarios.size, with_grammar.size

    without_grammar = cli.send(:collect_scenarios, base.merge(grammar: false), 1)
    assert_empty without_grammar
  end
end
