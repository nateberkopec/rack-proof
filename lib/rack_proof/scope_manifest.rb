# frozen_string_literal: true

require_relative "doc_sources"

module RackProof
  # Parses and verifies docs/scope.md — the forward specification coverage
  # manifest covering every imported verbatim source in docs/sources.json.
  #
  # Every imported source file is partitioned into contiguous character spans
  # [start_char, end_char) covering 0...content.length with zero gaps and zero
  # overlaps. Each span is classified as one of four first-class states:
  #   - "in-scope"     — modeled in Lean (directly wired or definitional/covered)
  #   - "partial"      — partially modeled in Lean, with explicit open gap(s)
  #   - "unmodeled"    — in scope, with normative server rules not yet formalized
  #   - "out-of-scope" — explicitly excluded with a rationale (collapsed in HTML)
  module ScopeManifest
    MANIFEST_REL = "docs/scope.md"
    VALID_SCOPES = %w[in-scope partial unmodeled out-of-scope].freeze
    REQ_ID_RE = /`((?:HTTP|RACK)-[A-Z0-9.-]+)`/

    # Maps Lean Quote.document labels to their imported verbatim source path.
    QUOTE_DOC_PATHS = {
      "RFC 1945" => "docs/http/rfc1945.md",
      "RFC 2119" => "docs/http/rfc2119.md",
      "RFC 3875" => "docs/rack/rfc3875.md",
      "RFC 3986" => "docs/http/rfc3986.md",
      "RFC 5234" => "docs/http/rfc5234.md",
      "RFC 5789" => "docs/http/rfc5789.md",
      "RFC 6265" => "docs/http/rfc6265.md",
      "RFC 6455" => "docs/http/rfc6455.md",
      "RFC 6585" => "docs/http/rfc6585.md",
      "RFC 6874" => "docs/http/rfc6874.md",
      "RFC 7239" => "docs/http/rfc7239.md",
      "RFC 7405" => "docs/http/rfc7405.md",
      "RFC 8297" => "docs/http/rfc8297.md",
      "RFC 9110" => "docs/http/rfc9110.md",
      "RFC 9111" => "docs/http/rfc9111.md",
      "RFC 9112" => "docs/http/rfc9112.md",
      "RFC 9931" => "docs/http/rfc9931.md",
      "Rack SPEC" => "docs/rack/SPEC.md"
    }.freeze

    SectionSpan = Data.define(:index, :level, :title, :anchor, :start_char, :end_char) do
      def length = end_char - start_char
    end

    ScopeEntry = Data.define(:section, :scope, :requirements, :rationale, :raw_requirements) do
      def in_scope? = scope == "in-scope"
      def partial? = scope == "partial"
      def modeled? = in_scope? || partial?
      def unmodeled? = scope == "unmodeled"
      def out_of_scope? = scope == "out-of-scope"
    end

    module_function

    def slugify(text)
      text.gsub(/`([^`]*)`/, '\1')
          .gsub(/\*\*([^*]*)\*\*/, '\1')
          .gsub(/\*([^*]*)\*/, '\1')
          .strip.downcase.gsub(/[^a-z0-9_ -]/, "").tr(" ", "-")
    end

    # Partition a verbatim Markdown document into contiguous, non-overlapping
    # character spans covering every single character [0, content.length).
    def parse_document_sections(content)
      spans = []
      used_anchors = Hash.new(0)
      in_code = false
      offset = 0
      raw_headings = []

      content.each_line do |line|
        stripped = line.chomp
        if stripped.start_with?("```")
          in_code = !in_code
        elsif !in_code && (m = stripped.match(/\A(\#{1,6})\s+(.+?)\s*\z/))
          level = m[1].length
          title = m[2]
          base = slugify(title)
          used_anchors[base] += 1
          anchor = used_anchors[base] == 1 ? base : "#{base}-#{used_anchors[base]}"
          raw_headings << [level, title, anchor, offset]
        end
        offset += line.length
      end

      if raw_headings.empty?
        return [SectionSpan.new(index: 0, level: 0, title: "(preamble)", anchor: "preamble",
                                start_char: 0, end_char: content.length)]
      end

      if raw_headings.first[3].positive?
        spans << SectionSpan.new(
          index: 0, level: 0, title: "(preamble)", anchor: "preamble",
          start_char: 0, end_char: raw_headings.first[3]
        )
      end

      raw_headings.each_with_index do |(level, title, anchor, start_char), idx|
        end_char = idx + 1 < raw_headings.length ? raw_headings[idx + 1][3] : content.length
        spans << SectionSpan.new(
          index: spans.length, level: level, title: title, anchor: anchor,
          start_char: start_char, end_char: end_char
        )
      end

      spans
    end

    # Parse a Varar table (array of row arrays, with header row at index 0) into
    # ScopeEntry values.
    def entries_from_table(table)
      table.drop(1).map do |row|
        section = (row[0] || "").strip
        scope = (row[1] || "").strip
        req_col = (row[2] || "").strip
        rationale = (row[3] || "").strip
        rationale = "" if rationale == "—" || rationale == "-"
        reqs = req_col == "—" || req_col == "-" || req_col.empty? ? [] : req_col.scan(REQ_ID_RE).flatten
        ScopeEntry.new(section: section, scope: scope, requirements: reqs, rationale: rationale, raw_requirements: req_col)
      end
    end

    # Parse docs/scope.md into a hash of { doc_path => [ScopeEntry, ...] }.
    def parse_manifest(root = RackProof::ROOT)
      path = File.join(root, MANIFEST_REL)
      raise "missing #{MANIFEST_REL}" unless File.exist?(path)

      lines = File.readlines(path, chomp: true, encoding: "UTF-8")
      docs = {}
      i = 0

      while i < lines.length
        if (m = lines[i].match(/\AThe scope of "([^"]+)" is:\s*\z/))
          doc_path = m[1]
          raise "duplicate scope table for #{doc_path} in #{MANIFEST_REL}" if docs.key?(doc_path)

          i += 1
          i += 1 while i < lines.length && lines[i].strip.empty?
          table = []
          while i < lines.length && lines[i].lstrip.start_with?("|")
            cells = split_table_row(lines[i])
            table << cells unless separator_row?(cells)
            i += 1
          end
          docs[doc_path] = entries_from_table(table)
        else
          i += 1
        end
      end

      docs
    end

    def split_table_row(line)
      inner = line.strip
      inner = inner[1..] if inner.start_with?("|")
      inner = inner[0...-1] if inner.end_with?("|")
      cells = []
      current = +""
      escaped = false
      inner.each_char do |ch|
        if escaped
          current << (ch == "|" ? "|" : "\\#{ch}")
          escaped = false
        elsif ch == "\\"
          escaped = true
        elsif ch == "|"
          cells << current.strip
          current = +""
        else
          current << ch
        end
      end
      current << "\\" if escaped
      cells << current.strip
      cells
    end

    def separator_row?(cells)
      !cells.empty? && cells.all? { |c| c.match?(/\A:?-{3,}:?\z/) }
    end

    # Load HTTP and Rack wired rules from test/varar/{http,rack}_spec.steps.rb
    # without registering top-level Varar steps.
    def load_wired_rules(root = RackProof::ROOT)
      spec_rules_path = File.join(root, "test/varar/spec_rules.rb")
      require spec_rules_path

      rules = {}
      %w[test/varar/http_spec.steps.rb test/varar/rack_spec.steps.rb].each do |rel|
        path = File.join(root, rel)
        next unless File.exist?(path)

        source = File.read(path, encoding: "UTF-8")
        sandbox = Module.new do
          def self.steps(*, &); end
          def self.require_relative(*); end
        end
        sandbox.module_eval(source, path)
        sandbox.constants(false).each do |const_name|
          mod = sandbox.const_get(const_name)
          next unless mod.is_a?(Module) && mod.const_defined?(:RULES, false)

          rules.merge!(mod::RULES)
        end
      end
      rules
    end

    # Load planned (unmodeled) requirements from test/varar/unmodeled_spec.steps.rb
    # without registering Varar steps.
    def load_unmodeled_rules(root = RackProof::ROOT)
      spec_rules_path = File.join(root, "test/varar/spec_rules.rb")
      require spec_rules_path

      path = File.join(root, "test/varar/unmodeled_spec.steps.rb")
      return {} unless File.exist?(path)

      source = File.read(path, encoding: "UTF-8")
      sandbox = Module.new do
        def self.steps(*, &); end
        def self.require_relative(*); end
      end
      sandbox.module_eval(source, path)
      rules = {}
      sandbox.constants(false).each do |const_name|
        mod = sandbox.const_get(const_name)
        next unless mod.is_a?(Module) && mod.const_defined?(:RULES, false)

        rules.merge!(mod::RULES)
      end
      rules
    end

    # Verify one document's scope table against the verbatim file on disk,
    # guaranteeing 100% character coverage (every single character in 0...length
    # is classified as in-scope, partial, unmodeled, or out-of-scope) and exact
    # requirement wiring.
    def verify_document(doc_path, entries, root: RackProof::ROOT, oracle_reqs: nil, wired_rules: nil, unmodeled_rules: nil)
      errors = []
      manifest_paths = DocSources.load_manifest(root).fetch("documents").map { |d| d.fetch("path") }
      unless manifest_paths.include?(doc_path)
        errors << "#{doc_path}: not listed in #{DocSources::MANIFEST_REL}"
      end

      full_path = File.join(root, doc_path)
      unless File.exist?(full_path)
        errors << "#{doc_path}: file does not exist on disk"
        return {
          errors: errors, total_chars: 0, covered_chars: 0,
          in_scope_chars: 0, partial_chars: 0, unmodeled_chars: 0, out_of_scope_chars: 0,
          section_count: 0, in_scope_sections: 0, partial_sections: 0, unmodeled_sections: 0, out_of_scope_sections: 0,
          partial_items: [], unmodeled_items: [], open_gaps: []
        }
      end

      content = File.read(full_path, encoding: "UTF-8")
      sections = parse_document_sections(content)

      if entries.length != sections.length
        expected_titles = sections.map(&:title)
        actual_titles = entries.map(&:section)
        missing = expected_titles - actual_titles
        extra = actual_titles - expected_titles
        errors << "#{doc_path}: scope manifest has #{entries.length} sections, document has #{sections.length}" \
                  "#{" (missing: #{missing.first(5).join(", ")})" unless missing.empty?}" \
                  "#{" (extra: #{extra.first(5).join(", ")})" unless extra.empty?}"
      end

      rules_by_anchor = Hash.new { |h, k| h[k] = [] }
      extra_bindings_by_anchor = Hash.new { |h, k| h[k] = [] }
      if wired_rules
        wired_rules.each_value do |rule|
          spec_file, anchor = rule.spec.split("#", 2)
          if "docs/#{spec_file}" == doc_path
            if anchor.nil? || anchor.empty?
              errors << "#{doc_path}: rule #{rule.id} spec #{rule.spec.inspect} is missing a #section anchor"
            else
              rules_by_anchor[anchor] << rule
            end
          end

          rule.extra_specs.each do |sp, sents|
            ef, ea = sp.split("#", 2)
            next unless "docs/#{ef}" == doc_path

            if ea.nil? || ea.empty?
              errors << "#{doc_path}: rule #{rule.id} extra_specs #{sp.inspect} is missing a #section anchor"
            else
              sents.each { |s| extra_bindings_by_anchor[ea] << [rule.id, s] }
            end
          end

          rule.code_blocks.each do |sp, cb_entries|
            cf, ca = sp.split("#", 2)
            next unless "docs/#{cf}" == doc_path

            if ca.nil? || ca.empty?
              errors << "#{doc_path}: rule #{rule.id} code_blocks #{sp.inspect} is missing a #section anchor"
            else
              cb_entries.each do |cb|
                code = cb.is_a?(Hash) ? cb.fetch(:code) : cb
                extra_bindings_by_anchor[ca] << [rule.id, code]
              end
            end
          end
        end
      end

      unmodeled_by_anchor = Hash.new { |h, k| h[k] = [] }
      if unmodeled_rules
        unmodeled_rules.each_value do |rule|
          rule.all_bindings.each do |sp, snippets|
            uf, ua = sp.split("#", 2)
            next unless "docs/#{uf}" == doc_path

            if ua.nil? || ua.empty?
              errors << "#{doc_path}: unmodeled rule #{rule.id} spec #{sp.inspect} is missing a #section anchor"
            else
              snippets.each { |snippet| unmodeled_by_anchor[ua] << [rule.id, snippet] }
            end
          end
        end
      end

      valid_anchors = sections.each_with_object({}) { |s, h| h[s.anchor] = s }
      rules_by_anchor.each do |anchor, rules|
        next if valid_anchors.key?(anchor)

        errors << "#{doc_path}: wired rule(s) #{rules.map(&:id).join(", ")} target unknown anchor ##{anchor}"
      end
      extra_bindings_by_anchor.each do |anchor, pairs|
        next if valid_anchors.key?(anchor)

        errors << "#{doc_path}: secondary binding(s) for #{pairs.map(&:first).uniq.join(", ")} target unknown anchor ##{anchor}"
      end
      unmodeled_by_anchor.each do |anchor, pairs|
        next if valid_anchors.key?(anchor)

        errors << "#{doc_path}: unmodeled rule(s) #{pairs.map(&:first).uniq.join(", ")} target unknown anchor ##{anchor}"
      end

      covered_cursor = 0
      in_scope_chars = 0
      partial_chars = 0
      unmodeled_chars = 0
      out_of_scope_chars = 0
      in_scope_sections = 0
      partial_sections = 0
      unmodeled_sections = 0
      out_of_scope_sections = 0
      partial_items = []
      unmodeled_items = []
      open_gaps = []

      sections.each_with_index do |section, idx|
        entry = entries[idx]
        if entry.nil?
          errors << "#{doc_path}: section #{section.title.inspect} (chars #{section.start_char}...#{section.end_char}) is unclassified"
          next
        end

        if entry.section != section.title
          errors << "#{doc_path}: row #{idx + 1} names #{entry.section.inspect}, expected #{section.title.inspect}"
        end

        unless VALID_SCOPES.include?(entry.scope)
          errors << "#{doc_path} [#{section.title}]: invalid scope #{entry.scope.inspect} (must be #{VALID_SCOPES.join(", ")})"
          next
        end

        if section.start_char != covered_cursor
          errors << "#{doc_path} [#{section.title}]: character coverage gap/overlap at offset #{covered_cursor}..#{section.start_char}"
        end
        covered_cursor = section.end_char

        unless entry.raw_requirements == "—" || entry.raw_requirements == "-" || entry.raw_requirements.empty?
          canonical = entry.requirements.map { |id| "`#{id}`" }.join(", ")
          if entry.raw_requirements != canonical
            errors << "#{doc_path} [#{section.title}]: malformed Requirements cell #{entry.raw_requirements.inspect} (expected comma-separated backticked HTTP-*/RACK-* IDs or —)"
          end
        end

        if entry.out_of_scope? && entry.rationale.empty?
          errors << "#{doc_path} [#{section.title}]: out-of-scope section must state a rationale"
        end

        if entry.unmodeled? && entry.rationale.empty?
          errors << "#{doc_path} [#{section.title}]: unmodeled section must describe the missing requirement(s)"
        end

        if entry.partial? && entry.rationale.empty?
          errors << "#{doc_path} [#{section.title}]: partial section must describe the unmodeled gap(s)"
        end

        if entry.partial? && entry.requirements.empty?
          errors << "#{doc_path} [#{section.title}]: partial section has no wired requirements; classify it as unmodeled instead"
        end

        if entry.in_scope? && entry.requirements.empty? && entry.rationale.empty?
          errors << "#{doc_path} [#{section.title}]: in-scope section with no wired requirements must state a note/rationale"
        end

        if entry.in_scope? && entry.rationale.match?(/\bpartial\s+gap\b/i)
          errors << "#{doc_path} [#{section.title}]: in-scope section notes a partial gap; classify it as partial instead"
        end

        if entry.requirements.uniq.length != entry.requirements.length
          dups = entry.requirements.tally.select { |_, n| n > 1 }.keys
          errors << "#{doc_path} [#{section.title}]: duplicate requirement ID(s): #{dups.join(", ")}"
        end

        section_rules = rules_by_anchor[section.anchor]
        section_text = content[section.start_char...section.end_char]

        if entry.out_of_scope?
          out_of_scope_chars += section.length
          out_of_scope_sections += 1
          unless entry.requirements.empty?
            errors << "#{doc_path} [#{section.title}]: out-of-scope section must not list requirements (#{entry.requirements.join(", ")})"
          end
          unless section_rules.empty?
            errors << "#{doc_path} [#{section.title}]: out-of-scope section has wired requirements (#{section_rules.map(&:id).join(", ")})"
          end
          unless extra_bindings_by_anchor[section.anchor].empty?
            rids = extra_bindings_by_anchor[section.anchor].map(&:first).uniq.join(", ")
            errors << "#{doc_path} [#{section.title}]: out-of-scope section has secondary binding(s) for #{rids}"
          end
          unless unmodeled_by_anchor[section.anchor].empty?
            rids = unmodeled_by_anchor[section.anchor].map(&:first).uniq.join(", ")
            errors << "#{doc_path} [#{section.title}]: out-of-scope section has unmodeled rule(s) (#{rids})"
          end
        elsif entry.unmodeled?
          unmodeled_chars += section.length
          unmodeled_sections += 1
          planned_pairs = unmodeled_by_anchor[section.anchor]
          item = {
            doc_path: doc_path,
            section: section.title,
            anchor: section.anchor,
            scope: "unmodeled",
            chars: section.length,
            requirements: [],
            planned_requirements: planned_pairs.map(&:first).uniq,
            rationale: entry.rationale
          }
          unmodeled_items << item
          open_gaps << item
          unless entry.requirements.empty?
            errors << "#{doc_path} [#{section.title}]: unmodeled section must not list requirements (#{entry.requirements.join(", ")}); promote it to in-scope or partial"
          end
          unless section_rules.empty?
            errors << "#{doc_path} [#{section.title}]: unmodeled section has wired requirements (#{section_rules.map(&:id).join(", ")}); promote it to in-scope or partial"
          end
          unless extra_bindings_by_anchor[section.anchor].empty?
            rids = extra_bindings_by_anchor[section.anchor].map(&:first).uniq.join(", ")
            errors << "#{doc_path} [#{section.title}]: unmodeled section has wired secondary binding(s) (#{rids}); promote it to in-scope or partial"
          end
          if unmodeled_rules
            if planned_pairs.empty?
              errors << "#{doc_path} [#{section.title}]: unmodeled section has no planned requirement sentences in test/varar/unmodeled_spec.steps.rb"
            else
              planned_pairs.each do |rid, snippet|
                unless section_text.include?(snippet)
                  errors << "#{doc_path} [#{section.title}]: unmodeled rule #{rid} binding not found in section: #{snippet[0, 80].inspect}"
                end
              end
            end
          end
        else
          if entry.partial?
            partial_chars += section.length
            partial_sections += 1
            planned_pairs = unmodeled_by_anchor[section.anchor]
            item = {
              doc_path: doc_path,
              section: section.title,
              anchor: section.anchor,
              scope: "partial",
              chars: section.length,
              requirements: entry.requirements,
              planned_requirements: planned_pairs.map(&:first).uniq,
              rationale: entry.rationale
            }
            partial_items << item
            open_gaps << item
          else
            in_scope_chars += section.length
            in_scope_sections += 1
          end

          if oracle_reqs
            entry.requirements.each do |id|
              req = oracle_reqs[id]
              if req.nil?
                errors << "#{doc_path} [#{section.title}]: unknown Lean requirement #{id}"
              elsif !%i[http rack].include?(req.category)
                errors << "#{doc_path} [#{section.title}]: requirement #{id} has category #{req.category}, expected http or rack"
              end
            end
          end

          if wired_rules
            wired_ids = section_rules.map(&:id).sort
            listed_ids = entry.requirements.sort
            if listed_ids != wired_ids
              missing_ids = wired_ids - listed_ids
              extra_ids = listed_ids - wired_ids
              parts = []
              parts << "missing #{missing_ids.join(", ")}" unless missing_ids.empty?
              parts << "unexpected #{extra_ids.join(", ")}" unless extra_ids.empty?
              errors << "#{doc_path} [#{section.title}]: requirement list mismatch (#{parts.join("; ")})"
            end

            section_rules.each do |rule|
              unless rule.sentences.any? { |sentence| section_text.include?(sentence) }
                errors << "#{doc_path} [#{section.title}]: none of #{rule.id}'s bound sentences appear in this section"
              end
              rule.sentences.each do |sentence|
                next if section_text.include?(sentence)

                # Multi-section rules must still land in a modeled (in-scope or partial) section.
                modeled_match = sections.each_with_index.any? do |other, other_idx|
                  entries[other_idx]&.modeled? && content[other.start_char...other.end_char].include?(sentence)
                end
                unless modeled_match
                  errors << "#{doc_path} [#{section.title}]: bound sentence for #{rule.id} not found in any in-scope section: #{sentence[0, 80].inspect}"
                end
              end
            end
          end

          extra_bindings_by_anchor[section.anchor].each do |rid, snippet|
            unless entry.modeled?
              errors << "#{doc_path} [#{section.title}]: #{entry.scope} section has secondary binding for #{rid}"
            end
            unless section_text.include?(snippet)
              errors << "#{doc_path} [#{section.title}]: secondary binding for #{rid} not found in section: #{snippet[0, 80].inspect}"
            end
          end

          if wired_rules && entry.in_scope? && section_rules.empty? && extra_bindings_by_anchor[section.anchor].empty?
            errors << "#{doc_path} [#{section.title}]: in-scope section has no linked sentences or code blocks; bind it, mark it unmodeled, or mark it out-of-scope"
          end

          if entry.in_scope? && !unmodeled_by_anchor[section.anchor].empty?
            rids = unmodeled_by_anchor[section.anchor].map(&:first).uniq.join(", ")
            errors << "#{doc_path} [#{section.title}]: in-scope section has unmodeled rule(s) (#{rids}); classify as partial or promote them"
          elsif entry.partial?
            unmodeled_by_anchor[section.anchor].each do |rid, snippet|
              unless section_text.include?(snippet)
                errors << "#{doc_path} [#{section.title}]: unmodeled rule #{rid} binding not found in section: #{snippet[0, 80].inspect}"
              end
            end
          end
        end
      end

      if covered_cursor != content.length
        errors << "#{doc_path}: incomplete character coverage (#{covered_cursor}/#{content.length} chars covered)"
      end

      {
        errors: errors,
        total_chars: content.length,
        covered_chars: covered_cursor,
        in_scope_chars: in_scope_chars,
        partial_chars: partial_chars,
        unmodeled_chars: unmodeled_chars,
        out_of_scope_chars: out_of_scope_chars,
        section_count: sections.length,
        in_scope_sections: in_scope_sections,
        partial_sections: partial_sections,
        unmodeled_sections: unmodeled_sections,
        out_of_scope_sections: out_of_scope_sections,
        partial_items: partial_items,
        unmodeled_items: unmodeled_items,
        open_gaps: open_gaps
      }
    end

    # Verify the entire scope manifest across all imported sources in
    # docs/sources.json, all HTTP/Rack requirements in the Lean oracle, and
    # every normative Lean Quote referencing an imported source.
    def verify_all(root = RackProof::ROOT, oracle: nil, wired_rules: nil, unmodeled_rules: nil)
      errors = []
      source_paths = DocSources.load_manifest(root).fetch("documents").map { |d| d.fetch("path") }.sort
      manifest_docs = parse_manifest(root)
      manifest_paths = manifest_docs.keys.sort

      missing_docs = source_paths - manifest_paths
      unless missing_docs.empty?
        errors << "imported sources missing from #{MANIFEST_REL}: #{missing_docs.join(", ")}"
      end

      extra_docs = manifest_paths - source_paths
      unless extra_docs.empty?
        errors << "documents in #{MANIFEST_REL} not in #{DocSources::MANIFEST_REL}: #{extra_docs.join(", ")}"
      end

      oracle_reqs = oracle&.requirements
      wired = wired_rules || load_wired_rules(root)
      unmodeled = unmodeled_rules || load_unmodeled_rules(root)

      unmodeled.each_key do |uid|
        if wired.key?(uid) || oracle_reqs&.key?(uid)
          errors << "unmodeled rule #{uid} is already formalized; remove it from test/varar/unmodeled_spec.steps.rb"
        end
      end

      doc_results = {}
      total_chars = 0
      covered_chars = 0
      in_scope_chars = 0
      partial_chars = 0
      unmodeled_chars = 0
      out_of_scope_chars = 0
      in_scope_sections = 0
      partial_sections = 0
      unmodeled_sections = 0
      out_of_scope_sections = 0
      all_listed_reqs = []
      partial_items = []
      unmodeled_items = []
      open_gaps = []

      manifest_docs.each do |doc_path, entries|
        res = verify_document(doc_path, entries, root: root, oracle_reqs: oracle_reqs,
                                                 wired_rules: wired, unmodeled_rules: unmodeled)
        doc_results[doc_path] = res
        errors.concat(res[:errors])
        total_chars += res[:total_chars]
        covered_chars += res[:covered_chars]
        in_scope_chars += res[:in_scope_chars]
        partial_chars += res[:partial_chars]
        unmodeled_chars += res[:unmodeled_chars]
        out_of_scope_chars += res[:out_of_scope_chars]
        in_scope_sections += res[:in_scope_sections]
        partial_sections += res[:partial_sections]
        unmodeled_sections += res[:unmodeled_sections]
        out_of_scope_sections += res[:out_of_scope_sections]
        partial_items.concat(res[:partial_items])
        unmodeled_items.concat(res[:unmodeled_items])
        open_gaps.concat(res[:open_gaps])
        entries.each { |e| all_listed_reqs.concat(e.requirements) }
      end

      dup_reqs = all_listed_reqs.tally.select { |_, n| n > 1 }.keys.sort
      unless dup_reqs.empty?
        errors << "requirement IDs mapped in multiple sections of #{MANIFEST_REL}: #{dup_reqs.join(", ")}"
      end

      if oracle_reqs
        expected_reqs = oracle_reqs.values.select { |r| %i[http rack].include?(r.category) }.map(&:id).sort
        actual_reqs = all_listed_reqs.uniq.sort
        missing_reqs = expected_reqs - actual_reqs
        extra_reqs = actual_reqs - expected_reqs
        unless missing_reqs.empty?
          errors << "Lean HTTP/Rack requirements missing from #{MANIFEST_REL}: #{missing_reqs.join(", ")}"
        end
        unless extra_reqs.empty?
          errors << "unknown requirements in #{MANIFEST_REL}: #{extra_reqs.join(", ")}"
        end

        errors.concat(verify_lean_quotes_not_out_of_scope(manifest_docs, oracle_reqs))
      end

      if covered_chars != total_chars
        errors << "total character coverage mismatch: #{covered_chars}/#{total_chars}"
      end

      {
        errors: errors,
        total_chars: total_chars,
        covered_chars: covered_chars,
        in_scope_chars: in_scope_chars,
        partial_chars: partial_chars,
        unmodeled_chars: unmodeled_chars,
        out_of_scope_chars: out_of_scope_chars,
        section_count: in_scope_sections + partial_sections + unmodeled_sections + out_of_scope_sections,
        in_scope_sections: in_scope_sections,
        partial_sections: partial_sections,
        unmodeled_sections: unmodeled_sections,
        out_of_scope_sections: out_of_scope_sections,
        partial_items: partial_items,
        unmodeled_items: unmodeled_items,
        open_gaps: open_gaps,
        documents: doc_results
      }
    end

    # Ensure no section quoted as normative authority by an HTTP or Rack
    # requirement in Lean is classified as out-of-scope in docs/scope.md.
    def verify_lean_quotes_not_out_of_scope(manifest_docs, oracle_reqs)
      sec_lookup = {}
      manifest_docs.each do |doc_path, entries|
        entries.each do |entry|
          sec_lookup[[doc_path, entry.section]] = entry
          sec_lookup[[doc_path, entry.section.gsub("`", "")]] = entry
          if entry.section =~ /\A(?:Appendix\s+)?([A-Z](?:\.[0-9]+)*|[0-9]+(?:\.[0-9]+)*)\.\s/
            sec_lookup[[doc_path, Regexp.last_match(1)]] = entry
          end
        end
      end

      violations = Hash.new { |h, k| h[k] = [] }
      oracle_reqs.each_value do |req|
        next unless %i[http rack].include?(req.category)

        req.quotes.each do |quote|
          doc_path = QUOTE_DOC_PATHS[quote.document]
          next unless doc_path

          entry = sec_lookup[[doc_path, quote.section]] ||
                  sec_lookup[[doc_path, quote.section.sub(/\A§/, "")]]
          next unless entry&.out_of_scope?

          violations[[doc_path, entry.section]] << req.id
        end
      end

      violations.sort.map do |(doc_path, section), ids|
        "#{doc_path} [#{section}]: marked out-of-scope but quoted as normative authority in Lean by #{ids.uniq.sort.join(", ")}"
      end
    end

    # Format the per-document and total inventory rows used in docs/scope.md
    # and enforced via Varar.
    def inventory_rows(result)
      rows = result[:documents].map do |doc_path, stats|
        [
          "`#{doc_path}`",
          stats[:in_scope_sections].to_s,
          stats[:partial_sections].to_s,
          stats[:unmodeled_sections].to_s,
          stats[:out_of_scope_sections].to_s,
          stats[:in_scope_chars].to_s,
          stats[:partial_chars].to_s,
          stats[:unmodeled_chars].to_s,
          stats[:out_of_scope_chars].to_s
        ]
      end
      rows << [
        "**Total**",
        result[:in_scope_sections].to_s,
        result[:partial_sections].to_s,
        result[:unmodeled_sections].to_s,
        result[:out_of_scope_sections].to_s,
        result[:in_scope_chars].to_s,
        result[:partial_chars].to_s,
        result[:unmodeled_chars].to_s,
        result[:out_of_scope_chars].to_s
      ]
      rows
    end

    # JSON-friendly scope coverage summary (including explicit open_gaps for
    # partial and unmodeled sections) computed directly from docs/scope.md.
    def coverage_summary(root = RackProof::ROOT)
      manifest_path = File.join(root, MANIFEST_REL)
      return nil unless File.exist?(manifest_path)

      docs = parse_manifest(root)
      in_scope_sections = 0
      partial_sections = 0
      unmodeled_sections = 0
      out_of_scope_sections = 0
      in_scope_chars = 0
      partial_chars = 0
      unmodeled_chars = 0
      out_of_scope_chars = 0
      open_gaps = []

      docs.each do |doc_path, entries|
        full_path = File.join(root, doc_path)
        next unless File.exist?(full_path)

        content = File.read(full_path, encoding: "UTF-8")
        sections = parse_document_sections(content)
        sections.each_with_index do |section, idx|
          entry = entries[idx]
          next unless entry

          case entry.scope
          when "in-scope"
            in_scope_sections += 1
            in_scope_chars += section.length
          when "partial"
            partial_sections += 1
            partial_chars += section.length
            open_gaps << {
              "doc_path" => doc_path,
              "section" => section.title,
              "anchor" => section.anchor,
              "scope" => "partial",
              "requirements" => entry.requirements,
              "rationale" => entry.rationale,
              "chars" => section.length
            }
          when "unmodeled"
            unmodeled_sections += 1
            unmodeled_chars += section.length
            open_gaps << {
              "doc_path" => doc_path,
              "section" => section.title,
              "anchor" => section.anchor,
              "scope" => "unmodeled",
              "requirements" => [],
              "rationale" => entry.rationale,
              "chars" => section.length
            }
          when "out-of-scope"
            out_of_scope_sections += 1
            out_of_scope_chars += section.length
          end
        end
      end

      {
        "manifest" => MANIFEST_REL,
        "sections" => {
          "total" => in_scope_sections + partial_sections + unmodeled_sections + out_of_scope_sections,
          "in_scope" => in_scope_sections,
          "partial" => partial_sections,
          "unmodeled" => unmodeled_sections,
          "out_of_scope" => out_of_scope_sections
        },
        "chars" => {
          "total" => in_scope_chars + partial_chars + unmodeled_chars + out_of_scope_chars,
          "in_scope" => in_scope_chars,
          "partial" => partial_chars,
          "unmodeled" => unmodeled_chars,
          "out_of_scope" => out_of_scope_chars
        },
        "open_gaps" => open_gaps
      }
    end

    # Return a hash mapping section anchor => ScopeEntry for a given document
    # (used by SpecViewer to collapse out-of-scope sections and badge unmodeled ones).
    def classifications_for(doc_path, root: RackProof::ROOT, manifest_docs: nil)
      docs = manifest_docs || parse_manifest(root)
      entries = docs[doc_path]
      return {} unless entries

      content = File.read(File.join(root, doc_path), encoding: "UTF-8")
      sections = parse_document_sections(content)
      result = {}
      sections.each_with_index do |section, idx|
        entry = entries[idx]
        result[section.anchor] = entry if entry && entry.section == section.title
      end
      result
    end

    NORMATIVE_CLAUSE_RE = /\b(?:must(?:\s+not)?|should(?:\s+not)?|bi-?directional|read\s+and\s+write)\b|\bif\b[^.\n]*\bresponds?\s+to\b/i

    # Audit modeled (in-scope and partial) sections of +doc_path+ at the
    # sentence level, returning any sentence with normative/dual-capability
    # cues that is not yet covered by a bound sentence in wired_rules or
    # unmodeled_rules.
    def unbound_normative_clauses(doc_path, root: RackProof::ROOT, wired_rules: nil, unmodeled_rules: nil)
      docs = parse_manifest(root)
      entries = docs.fetch(doc_path)
      content = File.read(File.join(root, doc_path), encoding: "UTF-8")
      sections = parse_document_sections(content)

      wired = wired_rules || load_wired_rules(root)
      unmodeled = unmodeled_rules || load_unmodeled_rules(root)

      bound_by_anchor = Hash.new { |h, k| h[k] = [] }
      (wired.values + unmodeled.values).each do |rule|
        rule.all_bindings.each do |sp, snippets|
          file, anchor = sp.split("#", 2)
          next unless "docs/#{file}" == doc_path && anchor

          bound_by_anchor[anchor].concat(snippets)
        end
      end

      findings = []
      sections.each_with_index do |section, idx|
        entry = entries[idx]
        next unless entry&.modeled?

        body = content[section.start_char...section.end_char]
        # Strip heading line and fenced code blocks before splitting prose.
        body = body.sub(/\A\#{1,6}[^\n]*\n?/, "")
        body = body.gsub(/```.*?```/m, " ")

        bound = bound_by_anchor[section.anchor]
        sentences = body.split(/(?<=[.!?])\s+|\n+/).map { |s| s.sub(/\A\*\s+/, "").strip }.reject(&:empty?)
        sentences.each do |sentence|
          next unless sentence.match?(NORMATIVE_CLAUSE_RE)
          next if bound.any? { |b| b.include?(sentence) || sentence.include?(b) }

          findings << {
            doc_path: doc_path,
            section: section.title,
            anchor: section.anchor,
            scope: entry.scope,
            sentence: sentence
          }
        end
      end

      findings
    end
  end
end
