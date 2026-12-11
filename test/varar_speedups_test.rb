# frozen_string_literal: true

require_relative "test_helper"
require_relative "varar_speedups"

# The replacements in test/varar_speedups.rb must give exactly the answers of
# the varar-core code they replace.
class VararSpeedupsTest < Minitest::Test
  OFFSETS = Varar::Core::Offsets
  DRIFTS = Varar::Core::Drifts
  MATCHER = Varar::Core::Matcher

  def original(mod, name) = mod.singleton_class.instance_method(name).super_method.bind(mod)

  def assert_agrees(source, offsets)
    offsets.each do |u16|
      %i[cp_index_for_utf16 line_col].each do |name|
        assert_equal original(OFFSETS, name).call(source, u16), OFFSETS.public_send(name, source, u16),
                     "#{name}(#{source[0, 20].inspect}..., #{u16})"
      end
    end
  end

  def test_offsets_agree_on_every_offset_of_mixed_text
    source = "a\r\n😀b\n\néx😀😀\nend"
    assert_agrees(source, (-1..(OFFSETS.utf16_len(source) + 2)).to_a)
    assert_agrees("", [-1, 0, 1])
    assert_agrees("\n", [0, 1, 2])
  end

  def test_offsets_agree_on_a_documentation_page
    source = File.read(File.join(RackProof::ROOT, "docs", "how-it-works.md"), encoding: "UTF-8")
    length = OFFSETS.utf16_len(source)
    assert_agrees(source, (0..length).step(37).to_a + [length, length + 1])
    # The same text in another string object, as after the page is read again.
    assert_agrees(source.dup, [0, length / 2, length])
  end

  # Lock entries of every kind: an example's own name, the same words in
  # another order, a name reworded in part, and one that matches nothing.
  def test_drift_detection_agrees
    path = "docs/security.md"
    doc = Varar::Core::Parse.parse(path, File.read(File.join(RackProof::ROOT, path), encoding: "UTF-8"))
    entries = doc.examples.each_with_index.flat_map do |example, i|
      words = Varar::Core::Plan.derive_example_name(example.body).split
      [words.join(" "), words.reverse.join(" "), "#{words.first((words.length * 0.7).ceil).join(" ")} changed",
       "nothing of the kind #{i}"].map.with_index { |name, k| Varar::Core::BaselineExample.new(name: name, line: (i * 7) + k) }
    end
    baseline = Varar::Core::OathBaseline.new(source_hash: "x", examples: entries)
    plan = Data.define(:examples)
    [plan.new(examples: []), plan.new(examples: doc.examples), plan.new(examples: doc.examples.each_slice(2).map(&:first))].each do |p|
      assert_equal original(DRIFTS, :detect_drift).call(baseline, doc, p), DRIFTS.detect_drift(baseline, doc, p)
    end
    assert_empty DRIFTS.detect_drift(nil, doc, plan.new(examples: []))
  end

  def test_matcher_unanchored_pattern_agrees
    require "varar/runner"
    loaded = Varar::Runner.load_steps(["test/varar/rack_proof.steps.rb"], RackProof::ROOT)
    refute_empty loaded.registry.steps
    loaded.registry.steps.each do |step|
      assert_equal original(MATCHER, :unanchored_pattern).call(step), MATCHER.unanchored_pattern(step)
    end
  end
end
