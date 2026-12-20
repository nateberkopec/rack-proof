# frozen_string_literal: true

require_relative "spec_rules"
require_relative "http_spec.steps" unless defined?(HttpSpecSteps::RULES)
require_relative "rack_spec.steps" unless defined?(RackSpecSteps::RULES)
require_relative "security_policy.steps" unless defined?(SecurityPolicySteps::RULES)

# Unified Varar sensor registration across HTTP, Rack, and Security Policy
# registries. Registering once per unique verbatim sentence avoids step
# ambiguity when requirements in different registries cite the same sentence,
# and verifies any attached fenced ABNF / code block via Varar doc_strings.
all_registries = [
  [HttpSpecSteps, HttpSpecSteps::RULES],
  [RackSpecSteps, RackSpecSteps::RULES],
  [SecurityPolicySteps, SecurityPolicySteps::RULES]
]

by_sentence = Hash.new { |h, k| h[k] = [] }
code_by_intro = Hash.new { |h, k| h[k] = [] }

all_registries.each do |mod, rules|
  rules.each_value do |rule|
    rule.all_varar_sentences.each do |sentence|
      by_sentence[sentence] << [mod, rule.id]
    end
    rule.varar_code_expectations.each do |intro, codes|
      codes.each { |code| code_by_intro[intro] << [rule.id, code] }
    end
  end
end

steps(-> { {} }) do
  by_sentence.each do |sentence, targets|
    expected_codes = code_by_intro[sentence]
    sensor(SpecRules.escape_cucumber(sentence)) do |_state, *slots|
      targets.each { |mod, id| mod.verify!(id) }
      if !expected_codes.empty?
        doc_str = slots.find { |s| s.is_a?(String) }
        if doc_str && expected_codes.none? { |_id, code| doc_str.include?(code) }
          raise "fenced ABNF/code block after #{sentence.inspect} did not match any bound code block for #{expected_codes.map(&:first).uniq.join(", ")}\n\nActual:\n#{doc_str}"
        end
      end
      slots.empty? ? nil : (slots.size == 1 ? slots.first : slots)
    end
  end
end
