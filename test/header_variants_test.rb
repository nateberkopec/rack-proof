# frozen_string_literal: true

require_relative "test_helper"

class HeaderVariantsTest < Minitest::Test
  include RackProofTest

  SCENARIOS = RackProof::Scenario.load_file(
    File.join(RackProof::ROOT, "scenarios/connection/header-variants.json")
  ).freeze

  def test_all_header_variant_scenarios_match_pinned_oracle_verdicts
    refute_empty SCENARIOS

    SCENARIOS.each do |scenario|
      refute_nil scenario.expect, "#{scenario.id} must pin an expect verdict"
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      assert_equal scenario.expect, verdict.kind,
                   "#{scenario.id}: expected #{scenario.expect}, got #{verdict.kind} (#{verdict.raw})"
    end
  end

  def test_expect_continue_chunked_variants_decode_body_and_expect_continue_in_oracle
    expect_scenarios = SCENARIOS.select { |s| s.id.start_with?("connection/expect-continue-chunked-") }
    assert_equal 5, expect_scenarios.length

    expect_scenarios.each do |scenario|
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      assert_predicate verdict, :choice?, "#{scenario.id} should be a choice verdict"
      accept = verdict.leaves.find(&:accept?)
      refute_nil accept, "#{scenario.id} should have an accept leaf"
      assert_equal "hello".b, accept.body, "#{scenario.id} should decode chunked body"
      refute_nil accept.expected_response.expect_continue,
                 "#{scenario.id} should recognize Expect: 100-continue in oracle"
    end
  end

  def test_connection_close_variants_close_in_oracle
    close_scenarios = SCENARIOS.select { |s| s.id.start_with?("connection/close-") }
    assert_equal 8, close_scenarios.length

    close_scenarios.each do |scenario|
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      assert_predicate verdict, :accept?, "#{scenario.id} should be accepted"
      assert_equal :close, verdict.after.kind, "#{scenario.id} should require closing the connection"
      assert_equal "HTTP-CONNECTION-CLOSE", verdict.after.requirement,
                   "#{scenario.id} should cite HTTP-CONNECTION-CLOSE"
    end
  end

  def test_transfer_encoding_chunked_variants_decode_body_in_oracle
    te_scenarios = SCENARIOS.select { |s| s.id.start_with?("connection/te-chunked-") }
    assert_equal 6, te_scenarios.length

    te_scenarios.each do |scenario|
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      assert_predicate verdict, :choice?, "#{scenario.id} should be a choice verdict"
      accept = verdict.leaves.find(&:accept?)
      refute_nil accept, "#{scenario.id} should have an accept leaf"
      expected_body = scenario.id.end_with?("-streaming") ? "firstsecon".b : "helloworld".b
      assert_equal expected_body, accept.body, "#{scenario.id} should decode chunked body"
    end
  end

  def test_upgrade_variants_permit_101_switch_in_oracle
    upgrade_scenarios = SCENARIOS.select { |s| s.id.start_with?("connection/upgrade-connection-") }
    assert_equal 3, upgrade_scenarios.length

    upgrade_scenarios.each do |scenario|
      verdict = oracle.judge(scenario.input, respond: scenario.respond)
      assert_predicate verdict, :choice?, "#{scenario.id} should be a choice verdict"
      accepts = verdict.leaves.select(&:accept?)
      refute_empty accepts, "#{scenario.id} should have accept leaves"
      assert accepts.any? { |b| b.expected_response.status == 101 },
             "#{scenario.id} should include a 101 Switching Protocols branch"
    end
  end

  def test_toy_server_conforms_to_all_header_variant_scenarios
    results = run_against("toy", SCENARIOS)

    assert_empty results.select(&:fail?), describe_failures(results)
    assert_equal SCENARIOS.length, results.count(&:pass?), describe_failures(results)

    # Verify ToyServer took the preferred 101 Switching Protocols branch (no discouraged fallback).
    upgrade_results = results.select { |r| r.scenario.id.start_with?("connection/upgrade-connection-") }
    assert_equal 3, upgrade_results.length
    upgrade_results.each do |result|
      assert_empty result.recommendations,
                   "#{result.scenario.id} should switch protocols with 101 rather than taking a discouraged branch"
    end
  end
end
