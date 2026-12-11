# frozen_string_literal: true

require "varar/core"

module RackProofTest
  # Faster replacements for parts of varar-core 0.8.1 whose cost grows with
  # the square of a page's size, which made the documentation suite take
  # minutes. Each gives exactly the answers of the code it replaces, and
  # test/varar_speedups_test.rb checks that it does. Remove them once Varar
  # does this itself.
  #
  # Offsets: Varar converts between UTF-16 offsets and code-point indexes by
  # walking the source from its first character on every call. These answer
  # from an index built once per source: the UTF-16 offset before each
  # character, and where each newline is.
  module VararOffsets
    Index = Data.define(:prefix, :newlines) do
      # The number of characters before the first one at or past +u16+.
      def chars_before(u16)
        (0...(prefix.length - 1)).bsearch { |i| prefix[i] >= u16 } || (prefix.length - 1)
      end
    end

    @cache = {}
    @last = nil

    module_function

    def index(source)
      # The same page is asked about many times in a row.
      return @last[1] if @last && @last[0].equal?(source) && @last[2] == source.length

      @cache.clear if @cache.size > 64
      index = @cache[source] ||= begin
        prefix = [0]
        newlines = []
        source.each_char.with_index do |ch, i|
          prefix << (prefix.last + (ch.ord > 0xFFFF ? 2 : 1))
          newlines << i if ch == "\n"
        end
        Index.new(prefix: prefix.freeze, newlines: newlines.freeze)
      end
      @last = [source, index, source.length]
      index
    end

    def cp_index_for_utf16(source, u16)
      index(source).chars_before(u16)
    end

    def line_col(source, offset_u16)
      idx = index(source)
      consumed = idx.chars_before(offset_u16)
      lines = idx.newlines.bsearch_index { |i| i >= consumed } || idx.newlines.length
      line_start = lines.zero? ? 0 : idx.newlines[lines - 1] + 1
      [lines + 1, idx.prefix[consumed] - idx.prefix[line_start] + 1]
    end
  end

  # Drift detection: for every example the lock file records, Varar scores
  # every paragraph of the page, and asks of every paragraph whether it is
  # still an example. A score of 1 means the same set of words, and nothing
  # scores higher, so when such paragraphs exist the nearest of them is the
  # answer and the rest need no scoring; and only the paragraph chosen needs
  # asking about.
  module VararDrift
    D = Varar::Core::Drifts

    module_function

    def detect_drift(baseline, doc, plan)
      return [] if baseline.nil?

      candidates = doc.examples
      tokens = candidates.map { |c| D.tokenize(Varar::Core::Plan.derive_example_name(c.body)) }
      same = Hash.new { |h, k| h[k] = [] }
      tokens.each_with_index { |t, i| same[t] << i }

      baseline.examples.filter_map do |b|
        b_tokens = D.tokenize(b.name)
        best_idx = nearest(same.fetch(b_tokens, []), candidates, b.line) || scan(b_tokens, tokens, candidates, b.line)
        next if best_idx.negative?
        next if D.live?(candidates[best_idx].span, plan)

        Varar::Core::Drift.new(name: b.name, line: candidates[best_idx].span.start_line,
                               span: candidates[best_idx].span)
      end
    end

    # The first of +indexes+ nearest to +line+, or nil if there are none.
    def nearest(indexes, candidates, line)
      indexes.min_by { |i| [(candidates[i].span.start_line - line).abs, i] }
    end

    # Varar's own scan, for an example no paragraph matches word for word.
    def scan(b_tokens, tokens, candidates, b_line)
      best_idx = -1
      best_score = 0.0
      candidates.each_with_index do |candidate, i|
        score = D.similarity(b_tokens, tokens[i])
        next if score < D::SIMILARITY_THRESHOLD

        line = candidate.span.start_line
        best_line = best_idx >= 0 ? candidates[best_idx].span.start_line : 0
        next unless best_idx.negative? || score > best_score ||
                    (score == best_score && (line - b_line).abs < (best_line - b_line).abs)

        best_idx = i
        best_score = score
      end
      best_idx
    end
  end

  # Matcher: Varar recompiles each step's unanchored Regexp on every sentence
  # scanned across every document. Caching the compiled Regexp per step_def
  # gives identical results ~10x faster on full RFC documents.
  module VararMatcher
    @cache = {}.compare_by_identity

    module_function

    def unanchored_pattern(step)
      @cache[step] ||= begin
        regexp = step.compiled.instance_variable_get(:@tree_regexp).regexp
        source = regexp.source
        source = source[1..] if source.start_with?("^")
        source = source[0...-1] if source.end_with?("$")
        Regexp.new(source, regexp.options)
      end
    end
  end

  if Varar::Core::VERSION == "0.8.1"
    Varar::Core::Offsets.singleton_class.prepend(Module.new do
      def cp_index_for_utf16(source, u16) = VararOffsets.cp_index_for_utf16(source, u16)
      def line_col(source, offset_u16) = VararOffsets.line_col(source, offset_u16)
    end)
    Varar::Core::Drifts.singleton_class.prepend(Module.new do
      def detect_drift(baseline, doc, plan) = VararDrift.detect_drift(baseline, doc, plan)
    end)
    Varar::Core::Matcher.singleton_class.prepend(Module.new do
      def unanchored_pattern(step) = VararMatcher.unanchored_pattern(step)
    end)
  end
end
