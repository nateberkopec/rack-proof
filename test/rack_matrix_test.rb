# frozen_string_literal: true

require_relative "test_helper"

class RackMatrixTest < Minitest::Test
  def test_rack_matrix_has_no_unrecognized_body_kinds
    result = RackProof::RackMatrix.audit(RackProof::ROOT)
    assert_empty result[:errors], "RackMatrix errors:\n#{result[:errors].join("\n")}"
    assert_operator result[:covered].size, :>, 0
  end

  def test_rack_matrix_exposes_known_rack_conform_gaps
    result = RackProof::RackMatrix.audit(RackProof::ROOT)
    open_ids = result[:open].map { |e| e[:id] }

    assert_includes open_ids, "body_close:streaming/no_close"
    assert_includes open_ids, "body_close:each_and_call/no_close"
    assert_includes open_ids, "body_close:echo_input/no_close"
    assert_includes open_ids, "stream_direction:hijack_partial/bidirectional"
    assert_includes open_ids, "stream_direction:hijack_full/bidirectional"
    assert_includes open_ids, "request_echo:GET/echo_input"
  end

  def test_rack_matrix_covered_cells_reference_real_scenarios
    result = RackProof::RackMatrix.audit(RackProof::ROOT)
    covered_ids = result[:covered].map { |e| e[:id] }

    assert_includes covered_ids, "body_close:enumerable/close"
    assert_includes covered_ids, "body_close:enumerable/no_close"
    assert_includes covered_ids, "body_close:streaming/close"
    assert_includes covered_ids, "stream_direction:rack.protocol/bidirectional"
    assert_includes covered_ids, "stream_direction:hijack_partial/write"

    result[:covered].each do |entry|
      refute_empty entry[:scenarios], "#{entry[:id]} reported covered without matching scenarios"
    end
  end

  def test_rack_matrix_format_report_includes_covered_and_open_sections
    result = RackProof::RackMatrix.audit(RackProof::ROOT)
    report = RackProof::RackMatrix.format_report(result)

    assert_includes report, "Rack Body/Stream Interface Matrix:"
    assert_includes report, "[ok]   body_close:enumerable/no_close"
    assert_includes report, "[open] body_close:streaming/no_close"
    assert_includes report, "[open] stream_direction:hijack_partial/bidirectional"
  end
end
