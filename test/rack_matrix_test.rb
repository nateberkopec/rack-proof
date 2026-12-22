# frozen_string_literal: true

require_relative "test_helper"
require "fileutils"
require "json"
require "tmpdir"

class RackMatrixTest < Minitest::Test
  def test_rack_matrix_has_no_unrecognized_body_kinds
    result = RackProof::RackMatrix.audit(RackProof::ROOT)
    assert_empty result[:errors], "RackMatrix errors:\n#{result[:errors].join("\n")}"
    assert_operator result[:covered].size, :>, 0
  end

  def test_rack_matrix_has_no_open_gaps
    result = RackProof::RackMatrix.audit(RackProof::ROOT)

    assert_empty result[:open].map { |e| e[:id] }
    assert_equal result[:total], result[:covered].size
  end

  # A cell no scenario reaches is reported as open.
  def test_rack_matrix_reports_a_cell_without_scenarios_as_open
    Dir.mktmpdir do |root|
      FileUtils.mkdir_p(File.join(root, "scenarios"))
      kept = RackProof::RackMatrix.load_scenarios
                                  .reject { |s| s["respond"].is_a?(Hash) && s["respond"]["body_kind"] == "streaming_no_close" }
      File.write(File.join(root, "scenarios/all.json"), JSON.generate("scenarios" => kept))
      result = RackProof::RackMatrix.audit(root)

      assert_equal ["body_close:streaming/no_close"], result[:open].map { |e| e[:id] }
      assert_includes RackProof::RackMatrix.format_report(result), "[open] body_close:streaming/no_close"
    end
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

  def test_rack_matrix_format_report_lists_covered_cells
    result = RackProof::RackMatrix.audit(RackProof::ROOT)
    report = RackProof::RackMatrix.format_report(result)

    assert_includes report, "Rack Body/Stream Interface Matrix:"
    assert_includes report, "[ok]   body_close:enumerable/no_close"
    assert_includes report, "[ok]   body_close:streaming/no_close"
    assert_includes report, "[ok]   stream_direction:hijack_partial/bidirectional"
    refute_includes report, "[open]"
  end
end
