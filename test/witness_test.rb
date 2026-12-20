# frozen_string_literal: true

require_relative "test_helper"
require_relative "witnesses"

# Fast, CI-enforced bi-directional non-vacuity suite covering every requirement
# in the Lean oracle (`oracle.requirements.keys`).
class WitnessTest < Minitest::Test
  include RackProofTest

  Witnesses = RackProofTest::Witnesses

  def test_every_oracle_requirement_has_a_bidirectional_witness
    all_ids = oracle.requirements.keys.sort
    direct_ids = Witnesses::DIRECT.keys
    exempt_ids = Witnesses::PERMISSION_EXEMPTIONS.keys

    assert_empty direct_ids & exempt_ids,
                 "requirements cannot appear in both DIRECT and PERMISSION_EXEMPTIONS"
    assert_equal all_ids, (direct_ids + exempt_ids).sort,
                 "every oracle requirement must have a registered bi-directional witness"
  end

  def test_permission_exemptions_are_audited_and_should_level
    Witnesses::PERMISSION_EXEMPTIONS.each do |id, entry|
      req = oracle.requirements.fetch(id)
      assert_equal :should, req.level,
                   "#{id} is mandatory (:must) and must have a direct failing witness, not a permission exemption"
      refute_empty entry.fetch(:rationale).to_s.strip, "#{id} exemption must document a rationale"
    end
  end

  Witnesses::DIRECT.each_key do |id|
    define_method("test_witness_#{id.downcase.gsub(/\W/, "_")}") do
      assert Witnesses.verify!(oracle, id)
    end
  end

  Witnesses::PERMISSION_EXEMPTIONS.each_key do |id|
    define_method("test_permission_witness_#{id.downcase.gsub(/\W/, "_")}") do
      assert Witnesses.verify!(oracle, id)
    end
  end
end
