# frozen_string_literal: true

require_relative "test_helper"
require "rack_proof/probe_app"

class ProbeAppTest < Minitest::Test
  def test_recording_body_does_not_define_close_by_default
    recorded = []
    body = RackProof::ProbeApp::RecordingBody.new("hello".b, ->(h) { recorded << h })

    refute_respond_to body, :close,
                      "RecordingBody must not define #close by default so non-closable bodies are not masked"
  end

  def test_enumerable_no_close_body_inherits_recording_body_without_close
    recorded = []
    body = RackProof::ProbeApp::EnumerableNoCloseBody.new("hello".b, ->(h) { recorded << h })

    assert_kind_of RackProof::ProbeApp::RecordingBody, body
    refute_respond_to body, :close

    chunks = []
    body.each { |c| chunks << c }
    assert_equal ["hello".b], chunks
    assert_equal [{ "body.calls" => "each" }], recorded
  end

  def test_bodies_without_close_report_a_server_that_calls_it_anyway
    bodies = RackProof::ProbeApp
    [bodies::EnumerableNoCloseBody, bodies::EachAndCallNoCloseBody, bodies::StreamingNoCloseBody,
     bodies::EchoInputNoCloseBody].each do |klass|
      recorded = []
      body = klass.new(nil, ->(h) { recorded << h })

      refute_respond_to body, :close
      assert_raises(NoMethodError) { body.close }
      assert_equal [{ "body.calls" => "close" }], recorded
    end
  end

  def test_closable_bodies_explicitly_respond_to_close
    recorded = []
    late = ->(h) { recorded << h }

    [
      RackProof::ProbeApp::EnumerableBody.new("a".b, late),
      RackProof::ProbeApp::EachAndCallBody.new("a".b, late),
      RackProof::ProbeApp::StreamingBody.new("a".b, late),
      RackProof::ProbeApp::EchoInputBody.new(nil, late),
      RackProof::ProbeApp::EndlessBody.new("a".b, late),
      RackProof::ProbeApp::ProtocolEchoBody.new("a".b, late),
      RackProof::ProbeApp::WebSocketEchoBody.new("a".b, late),
      RackProof::ProbeApp::GatedBody.new("a".b, late, nil),
      RackProof::ProbeApp::GatedStreamBody.new("a".b, late, nil),
      RackProof::ProbeApp::EachRaisesBody.new("a".b, late),
      RackProof::ProbeApp::CallRaisesBody.new("a".b, late),
      RackProof::ProbeApp::ProtocolRaisesBody.new("a".b, late)
    ].each do |body|
      assert_respond_to body, :close, "#{body.class} must include ClosableBody"
      body.close
    end

    assert_equal "close", recorded.last["body.calls"]
  end

  def test_closable_and_non_closable_body_kinds_are_disjoint
    overlap = RackProof::ProbeApp::CLOSABLE_BODY_KINDS & RackProof::ProbeApp::NON_CLOSABLE_BODY_KINDS
    assert_empty overlap

    RackProof::ProbeApp::NON_CLOSABLE_BODY_KINDS.each do |kind|
      respond = RackProof::Response.new(body_kind: kind)
      refute RackProof::ProbeApp.expects_body_close?(respond, {}),
             "expects_body_close? must be false for non-closable body_kind #{kind}"
    end
  end
end
