# frozen_string_literal: true

require "cgi"
require "digest"
require "json"
require "net/http"
require "set"
require "uri"

module RackProof
  # Verbatim upstream specification importer and drift checker.
  #
  # Every checked-in verbatim specification document under docs/ (Rack's
  # SPEC.md and the RFC section files) is recorded in docs/sources.json with
  # its upstream origin, upstream SHA-256, and checked-in file SHA-256.
  module DocSources
    MANIFEST_REL = "docs/sources.json"

    module_function

    def sha256(content)
      Digest::SHA256.hexdigest(content)
    end

    # Verbatim mechanical conversion of Rack's SPEC.rdoc to Markdown.
    def convert_rack_spec(rdoc)
      rdoc.lines.map do |line|
        line = line.sub(/\A(=+)\s+/) { "#" * Regexp.last_match(1).length + " " }
        line = line.gsub(%r{<tt>(.*?)</tt>}, "`\\1`")
        line = line.gsub(/\{([^}]+)\}\[([^\]]+)\]/, "[\\1](\\2)")
        line.gsub(/(?<=\A|[\s(])\+([A-Za-z_][A-Za-z0-9_?!:.\-\/]*|""|<<)\+(?=[\s.,;:)!?]|-|\z)/, "`\\1`")
      end.join
    end

    # Remove RFC page breaks (\f), [Page N] footers, and running page headers
    # from pre-v3 plaintext RFCs while preserving paragraph boundaries.
    def strip_rfc_pages(raw)
      text = raw.gsub("\r\n", "\n")
      return text unless text.include?("\f")

      pages = text.split("\f")
      cleaned = pages.each_with_index.map do |page, idx|
        lines = page.lines
        lines.pop while lines.last && lines.last.strip.empty?
        if lines.last && lines.last =~ /\[Page \d+\]\s*\z/
          lines.pop
          lines.pop while lines.last && lines.last.strip.empty?
        end

        if idx.positive?
          lines.shift while lines.first && lines.first.strip.empty?
          if lines.first && running_header?(lines.first)
            lines.shift
            lines.shift while lines.first && lines.first.strip.empty?
          end
        end
        lines.join
      end
      result = +""
      cleaned.each_with_index do |page, idx|
        next if page.empty?

        if result.empty?
          result << page
        else
          prev_line = result.lines.reverse.find { |l| !l.strip.empty? }
          next_line = page.lines.find { |l| !l.strip.empty? }
          same_indent = prev_line && next_line &&
                        prev_line[/\A */].length == next_line[/\A */].length &&
                        prev_line[/\A */].length >= 3
          mid_sentence = prev_line && next_line &&
                         !prev_line.strip.match?(/[.?!:]\z/) &&
                         !next_line.strip.match?(/\A(?:[*o\-]|\d+[.)])\s/) &&
                         next_line.lstrip.match?(/\A[a-z("']/)
          if same_indent && mid_sentence
            result << page
          else
            result << "\n" << page
          end
        end
      end
      result
    end

    def running_header?(line)
      line.start_with?("RFC ") ||
        line.match?(/\s{4,}(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{4}\s*\z/) ||
        line.match?(/\A\S.*?\s{4,}\S/)
    end

    TOC_LINE_RE = /(?:\.{4,}|\s{4,})\d+\s*\z/
    NUMBERED_HEADING_RE = /\A((?:Appendix\s+)?[A-Z](?:\.[0-9]+)*\.?|[0-9]+(?:\.[0-9]+)*\.?)\s+([A-Za-z0-9].*?)\s*\z/
    UNNUMBERED_HEADING_RE = /\A(Abstract|Status of [Tt]his Memo|Copyright Notice|IESG Note:?|Table of Contents|Appendices|Acknowledgements?|Acknowledgments?|Index|Authors?' Addresses?|Author's Address)\s*\z/

    # Convert an entire official rfc-editor.org plaintext RFC deterministically
    # into a single verbatim Markdown document, preserving every section from
    # the header block through backmatter.
    def convert_rfc(raw_rfc, rfc_number:, title: nil)
      text = strip_rfc_pages(raw_rfc).sub(/\A\uFEFF/, "")
      lines = text.lines(chomp: true)

      sections = []
      current_level = 1
      current_heading = nil
      current_lines = []

      lines.each_with_index do |line, i|
        prev_blank = i.zero? || lines[i - 1].strip.empty?
        heading_match = nil

        if prev_blank && !line.empty? && !line.start_with?(" ") && !line.match?(TOC_LINE_RE)
          if (m = line.match(UNNUMBERED_HEADING_RE))
            heading_match = [2, m[1].chomp(":")]
          elsif (m = line.match(NUMBERED_HEADING_RE))
            num = m[1].chomp(".")
            heading_title = m[2].strip
            clean_num = num.sub(/\AAppendix\s+/, "")
            depth = clean_num.split(".").length
            level = [depth + 1, 6].min
            heading_match = [level, "#{num}. #{heading_title}"]
          end
        end

        if heading_match
          sections << [current_level, current_heading, current_lines]
          current_level, current_heading = heading_match
          current_lines = []
        else
          current_lines << line.rstrip
        end
      end
      sections << [current_level, current_heading, current_lines]

      doc_title = title || "RFC #{rfc_number}"
      out = ["# #{doc_title}"]

      sections.each do |level, heading, body_lines|
        if heading.nil?
          trimmed = trim_blank_lines(body_lines)
          out << "```\n#{trimmed.join("\n")}\n```" unless trimmed.empty?
        else
          out << "#{"#" * level} #{heading}"
          if heading == "Table of Contents" || heading == "Index"
            trimmed = trim_blank_lines(body_lines)
            out << "```\n#{trimmed.join("\n")}\n```" unless trimmed.empty?
          else
            blocks = split_rfc_blocks(body_lines)
            rendered = render_rfc_blocks(blocks)
            out.concat(rendered)
          end
        end
      end

      "#{out.join("\n\n")}\n"
    end

    def trim_blank_lines(lines)
      trimmed = lines.dup
      trimmed.shift while trimmed.first && trimmed.first.strip.empty?
      trimmed.pop while trimmed.last && trimmed.last.strip.empty?
      trimmed
    end

    # Extract a single numbered or appendix section verbatim from an official
    # rfc-editor.org plaintext RFC and format it deterministically as Markdown.
    # Returns [title, markdown].
    def extract_rfc_section(raw_rfc, rfc_number:, section:)
      text = strip_rfc_pages(raw_rfc)
      lines = text.lines

      sec_re = if section.match?(/\A[A-Z]\z/)
                 /\A(?:Appendix\s+)?#{Regexp.escape(section)}\.?\s{2,}(.+?)\s*\z/
               else
                 /\A#{Regexp.escape(section)}\.?\s{2,}(.+?)\s*\z/
               end
      any_heading_re = /\A(?:(?:Appendix\s+)?[A-Z](?:\.[0-9]+)*\.?|[0-9]+(?:\.[0-9]+)*\.?)\s{2,}\S/
      toc_re = /(?:\.{4,}|\s{4,})\d+\s*\z/

      start_idx = nil
      title = nil
      lines.each_with_index do |line, i|
        next if line.match?(toc_re)

        if (m = line.match(sec_re))
          start_idx = i
          title = m[1].strip
        end
      end
      raise ArgumentError, "RFC #{rfc_number} section #{section} not found" unless start_idx

      body_lines = []
      ((start_idx + 1)...lines.length).each do |i|
        line = lines[i]
        break if line.match?(any_heading_re) && !line.match?(toc_re)

        body_lines << line.rstrip
      end

      markdown = format_rfc_body(rfc_number, section, title, body_lines)
      [title, markdown]
    end

    def format_rfc_body(rfc_number, section, title, body_lines)
      blocks = split_rfc_blocks(body_lines)
      rendered = render_rfc_blocks(blocks)
      "# RFC #{rfc_number} §#{section} — #{title}\n\n#{rendered.join("\n\n")}\n"
    end

    # Render a sequence of plaintext RFC blocks, grouping consecutive
    # term + deeper-indented body pairs into semantic <dl><dt><dd> blocks.
    def render_rfc_blocks(blocks)
      out = []
      i = 0
      while i < blocks.length
        if definition_pair?(blocks, i)
          dl_parts = ["<dl>"]
          while i < blocks.length && definition_pair?(blocks, i)
            term_indent = blocks[i].first[/\A */].length
            term = blocks[i].first.strip
            dl_parts << "<dt>#{CGI.escapeHTML(term)}</dt>"
            i += 1
            dd_blocks = []
            while i < blocks.length && !definition_pair?(blocks, i)
              b_indent = blocks[i].map { |l| l[/\A */].length }.min
              break unless b_indent >= term_indent + 2

              rendered = render_rfc_block(blocks[i])
              dd_blocks << rendered unless rendered.empty?
              i += 1
            end
            dl_parts << "<dd>\n\n#{dd_blocks.join("\n\n")}\n\n</dd>"
          end
          dl_parts << "</dl>"
          out << dl_parts.join("\n")
        else
          rendered = render_rfc_block(blocks[i])
          out << rendered unless rendered.empty?
          i += 1
        end
      end
      out
    end

    def definition_pair?(blocks, idx)
      return false unless idx + 1 < blocks.length

      term_block = blocks[idx]
      body_block = blocks[idx + 1]
      return false unless term_block.length == 1

      term_line = term_block.first
      term_indent = term_line[/\A */].length
      return false unless term_indent.between?(2, 6)

      term = term_line.strip
      return false if term.empty? || term.length > 60
      return false if term.match?(/[.?!:]\z/)
      return false if term.include?(" = ") || term.match?(/\A(?:[*o\-]|\d+[.)])\s+/)
      return false if term.match?(/\A(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|CONNECT|TRACE|HTTP\/\d\.\d)\b/)

      body_indent = body_block.map { |l| l[/\A */].length }.min
      return false unless body_indent >= term_indent + 2
      return false if body_block.first.match?(/\A {2,10}(?:[*o\-]|\d+[.)])\s+/)

      # Body must look like prose (not an ABNF block or ASCII table).
      !code_block?(body_block, body_indent)
    end

    # Group non-blank lines into logical blocks.
    def split_rfc_blocks(lines)
      blocks = []
      current = []
      lines.each do |line|
        if line.strip.empty?
          unless current.empty?
            blocks << current
            current = []
          end
        else
          current << line
        end
      end
      blocks << current unless current.empty?
      blocks
    end

    def render_rfc_block(block)
      indents = block.map { |l| l[/\A */].length }
      min_indent = indents.min

      # RFC v3 aside blocks prefixed with "|  " -> Markdown blockquote.
      if block.all? { |l| l.match?(/\A\s*\|(?:\s|\z)/) }
        inner = block.map { |l| l.sub(/\A\s*\|\s*/, "") }
        return "> #{unwrap_prose(inner)}"
      end

      # ASCII tables, ABNF/grammar rules, or HTTP wire examples -> code block.
      if code_block?(block, min_indent)
        dedented = block.map { |l| l.length >= min_indent ? l[min_indent..] : l.lstrip }
        return "```\n#{dedented.join("\n")}\n```"
      end

      # Bullet or numbered list items inside a block (e.g. "   *  ...", "   1.  ...", "   o  ...").
      if block.first.match?(/\A {2,10}(?:[*o\-]|\d+[.)])\s+/)
        return render_list_block(block)
      end

      # Definition-style indented block in RFC 6455 (e.g. "/subprotocol/\n   Either...")
      if block.length >= 2 && block.first.strip.match?(/\A\/[^\/]+\/\z/)
        heading = block.first.strip
        body = unwrap_prose(block.drop(1))
        return "**#{heading}**\n\n#{body}"
      end

      unwrap_prose(block)
    end

    def code_block?(block, min_indent)
      return true if block.any? { |l| l.match?(/\A\s*\+[-=+]{3,}\+\s*\z/) }
      return true if block.first.match?(/\A\s*[A-Za-z0-9_-]+\s+=[\s\/]/)
      return true if block.all? { |l| l.include?(" = ") || l.match?(/\A\s+\//) }
      return true if block.first.lstrip.start_with?("#")
      return true if min_indent.between?(1, 2) && block.first.match?(/\A {1,2}\S/)

      stripped = block.map(&:strip)
      # HTTP wire examples (request-line, status-line, or header-field examples)
      # stay fenced even at indent 3-4 so they don't unwrap into a single prose line.
      if stripped.first.match?(/\A(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|CONNECT|TRACE)\s+\S+\s+HTTP\/\d\.\d\z/) ||
         stripped.first.match?(/\AHTTP\/\d\.\d\s+\d{3}\b/) ||
         (stripped.length >= 2 && stripped.all? { |l| l.match?(/\A[A-Za-z0-9-]+:\s/) })
        return true
      end

      return false if min_indent < 5

      # Indented blocks (>= 5 spaces): treat as prose if they look like wrapped
      # English sentences rather than wire examples / ABNF / diagrams.
      return false if stripped.first.start_with?("Note:")
      return true if stripped.first.match?(/\A(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|CONNECT|TRACE|HTTP\/\d\.\d|[A-Za-z0-9-]+:\s)/)
      return true if block.any? { |l| l.include?("   ") && !l.match?(/\A\s+/) }
      return false if block.first.match?(/\A {2,10}(?:[*o\-]|\d+[.)])\s+/)
      return false if block.length >= 2 && stripped.first.match?(/\A\/[^\/]+\/\z/)

      # Wrapped prose has normal sentence punctuation and lines near 60-72 cols.
      joined = stripped.join(" ")
      looks_like_prose = joined.match?(/[.?!]\z/) && stripped.first.length >= 40 && !stripped.first.include?(" = ")
      !looks_like_prose
    end

    def render_list_block(block)
      items = []
      block.each do |line|
        if (m = line.match(/\A {2,10}(?:([*o\-])|(\d+)[.)])\s+(.*)\z/))
          marker = m[1] ? (m[1] == "o" ? "-" : m[1]) : "#{m[2]}."
          items << [marker, [m[3]]]
        elsif !items.empty?
          items.last[1] << line.lstrip
        else
          items << ["-", [line.lstrip]]
        end
      end
      items.map { |marker, parts| "#{marker} #{unwrap_prose(parts)}" }.join("\n")
    end

    # Join soft-wrapped RFC prose lines into a single line, restoring
    # hyphenated words wrapped across line breaks (e.g. "Transfer-\nEncoding").
    def unwrap_prose(lines)
      out = +""
      lines.each do |raw|
        piece = raw.strip.gsub(/\s{2,}/, " ")
        next if piece.empty?

        if out.empty?
          out << piece
        elsif out.match?(/[A-Za-z0-9]-\z/) && piece.match?(/\A[A-Za-z0-9]/)
          out << piece
        else
          out << " " << piece
        end
      end
      out
    end

    # Convert an official rfc-editor.org RFCXML v3 document deterministically
    # into a verbatim Markdown document preserving semantic structure (<dl>,
    # GFM tables, fenced <sourcecode>/<artwork>, <aside> blockquotes, lists).
    def convert_rfc_xml(raw_xml, rfc_number:, title: nil)
      require "rexml/document"
      doc = REXML::Document.new(raw_xml)
      rfc = doc.root
      raise ArgumentError, "invalid RFCXML for RFC #{rfc_number}" unless rfc && rfc.name == "rfc"

      ref_anchors = Set.new
      rfc.get_elements("//reference | //referencegroup").each do |ref|
        a = ref.attributes["anchor"]
        ref_anchors << a if a
      end
      rfc.get_elements("//displayreference").each do |dr|
        ref_anchors << dr.attributes["target"] if dr.attributes["target"]
        ref_anchors << dr.attributes["to"] if dr.attributes["to"]
      end

      doc_title = title || "RFC #{rfc_number}"
      out = ["# #{doc_title}"]

      front = rfc.elements["front"]
      if front
        meta_lines = xml_front_meta(rfc, front, rfc_number)
        out << "```\n#{meta_lines.join("\n")}\n```" unless meta_lines.empty?

        abstract = front.elements["abstract"]
        if abstract
          out << "## Abstract"
          out.concat(xml_render_children(abstract, ref_anchors))
        end

        boilerplate = front.elements["boilerplate"]
        if boilerplate
          boilerplate.elements.each("section") do |sec|
            xml_append_section(sec, out, ref_anchors)
          end
        end

        toc = front.elements["toc"]
        if toc
          toc_sec = toc.elements["section"]
          if toc_sec
            out << "## Table of Contents"
            toc_lines = xml_toc_lines(toc_sec)
            out << "```\n#{toc_lines.join("\n")}\n```" unless toc_lines.empty?
          end
        end
      end

      middle = rfc.elements["middle"]
      if middle
        middle.elements.each("section") do |sec|
          xml_append_section(sec, out, ref_anchors)
        end
      end

      back = rfc.elements["back"]
      if back
        back.elements.each do |child|
          case child.name
          when "references"
            xml_append_references(child, out, ref_anchors)
          when "section"
            xml_append_section(child, out, ref_anchors)
          end
        end
      end

      "#{out.reject(&:empty?).join("\n\n")}\n"
    end

    def xml_front_meta(rfc, front, rfc_number)
      lines = []
      series = front.get_elements("seriesInfo").map { |s| "#{s.attributes["name"]} #{s.attributes["value"]}".strip }
      lines << series.join(" | ") unless series.empty?
      lines << "RFC #{rfc_number}" if lines.empty?
      cat = rfc.attributes["category"]
      lines << "Category: #{cat}" if cat && !cat.empty?
      date = front.elements["date"]
      if date
        date_str = [date.attributes["month"], date.attributes["year"]].compact.join(" ")
        lines << "Date: #{date_str}" unless date_str.empty?
      end
      authors = front.get_elements("author").map do |a|
        name = a.attributes["fullname"] || a.attributes["initials"]
        org = a.elements["organization"]&.text&.strip
        org && !org.empty? ? "#{name} (#{org})" : name
      end.compact
      lines << "Authors: #{authors.join(", ")}" unless authors.empty?
      lines
    end

    def xml_toc_lines(toc_sec)
      lines = []
      toc_sec.get_elements(".//li").each do |li|
        text = li.elements.to_a("t").map { |t| xml_inline_text(t, Set.new) }.join(" ").strip
        lines << text unless text.empty?
      end
      lines
    end

    def xml_heading_for(el)
      pn = el.attributes["pn"].to_s
      numbered = el.attributes["numbered"] != "false"
      name_el = el.elements["name"]
      name = name_el ? xml_inline_text(name_el, Set.new) : ""

      if numbered && pn =~ /\Asection-appendix\.([a-z])((?:\.\d+)*)\z/i
        letter = Regexp.last_match(1).upcase
        rest = Regexp.last_match(2)
        if rest.empty?
          [2, "Appendix #{letter}. #{name}"]
        else
          depth = 1 + rest.split(".").reject(&:empty?).length
          [[depth + 1, 6].min, "#{letter}#{rest}. #{name}"]
        end
      elsif numbered && pn =~ /\Asection-(\d+(?:\.\d+)*)\z/
        num = Regexp.last_match(1)
        depth = num.split(".").length
        [[depth + 1, 6].min, "#{num}. #{name}"]
      else
        [2, name]
      end
    end

    def xml_append_section(sec, out, ref_anchors)
      level, heading = xml_heading_for(sec)
      out << "#{"#" * level} #{heading}" unless heading.empty?

      sec.elements.each do |child|
        case child.name
        when "name"
          next
        when "section"
          xml_append_section(child, out, ref_anchors)
        else
          rendered = xml_render_block(child, ref_anchors)
          out << rendered unless rendered.empty?
        end
      end
    end

    def xml_append_references(refs_el, out, ref_anchors)
      level, heading = xml_heading_for(refs_el)
      out << "#{"#" * level} #{heading}" unless heading.empty?

      sub_refs = refs_el.elements.to_a("references")
      unless sub_refs.empty?
        sub_refs.each { |sub| xml_append_references(sub, out, ref_anchors) }
        return
      end

      items = []
      refs_el.elements.each do |child|
        next unless %w[reference referencegroup].include?(child.name)

        anchor = child.attributes["anchor"]
        rtitle = child.elements["front/title"]&.text&.strip || child.elements["reference/front/title"]&.text&.strip || ""
        items << "- [#{anchor}] #{rtitle.gsub(/\s+/, " ")}"
      end
      out << items.join("\n") unless items.empty?
    end

    def xml_render_children(parent, ref_anchors)
      blocks = []
      parent.elements.each do |child|
        next if child.name == "name"

        rendered = xml_render_block(child, ref_anchors)
        blocks << rendered unless rendered.empty?
      end
      blocks
    end

    def xml_render_block(el, ref_anchors)
      case el.name
      when "t"
        xml_inline_text(el, ref_anchors)
      when "sourcecode", "artwork"
        lang = el.attributes["type"].to_s.strip
        raw = el.texts.map(&:value).join
        lines = raw.gsub("\r\n", "\n").lines(chomp: true)
        lines.shift while lines.first && lines.first.strip.empty?
        lines.pop while lines.last && lines.last.strip.empty?
        return "" if lines.empty?

        non_empty = lines.reject { |l| l.strip.empty? }
        min_indent = non_empty.map { |l| l[/\A */].length }.min || 0
        dedented = lines.map { |l| l.length >= min_indent ? l[min_indent..] : l.lstrip }
        "```#{lang}\n#{dedented.join("\n")}\n```"
      when "figure"
        parts = []
        el.elements.each do |child|
          next if child.name == "name"

          r = xml_render_block(child, ref_anchors)
          parts << r unless r.empty?
        end
        parts.join("\n\n")
      when "dl"
        parts = ["<dl>"]
        el.elements.each do |child|
          case child.name
          when "dt"
            term = xml_inline_text(child, ref_anchors)
            parts << "<dt>#{CGI.escapeHTML(term)}</dt>"
          when "dd"
            dd_blocks = xml_render_container_blocks(child, ref_anchors)
            parts << "<dd>\n\n#{dd_blocks.join("\n\n")}\n\n</dd>"
          end
        end
        parts << "</dl>"
        parts.join("\n")
      when "ul"
        el.elements.to_a("li").map do |li|
          body = xml_render_list_item(li, ref_anchors)
          "* #{body}"
        end.join("\n\n")
      when "ol"
        start = (el.attributes["start"] || "1").to_i
        el.elements.to_a("li").each_with_index.map do |li, idx|
          body = xml_render_list_item(li, ref_anchors)
          "#{start + idx}. #{body}"
        end.join("\n\n")
      when "aside", "blockquote"
        inner = xml_render_children(el, ref_anchors)
        inner.map { |b| b.lines(chomp: true).map { |l| "> #{l}" }.join("\n") }.join("\n>\n")
      when "table"
        xml_render_table(el, ref_anchors)
      else
        ""
      end
    end

    def xml_render_container_blocks(el, ref_anchors)
      has_block_children = el.elements.any? { |c| %w[t dl ul ol sourcecode artwork figure aside blockquote table].include?(c.name) }
      if has_block_children
        xml_render_children(el, ref_anchors)
      else
        txt = xml_inline_text(el, ref_anchors)
        txt.empty? ? [] : [txt]
      end
    end

    def xml_render_list_item(li, ref_anchors)
      blocks = xml_render_container_blocks(li, ref_anchors)
      blocks.join("\n\n")
    end

    def xml_render_table(table, ref_anchors)
      rows = []
      header_count = 0
      thead = table.elements["thead"]
      if thead
        thead.elements.each("tr") do |tr|
          rows << tr.elements.map { |cell| xml_inline_text(cell, ref_anchors).gsub("|", "\\|") }
          header_count += 1
        end
      end
      tbody = table.elements["tbody"] || table
      tbody.elements.each("tr") do |tr|
        next if thead && tr.parent == thead

        rows << tr.elements.map { |cell| xml_inline_text(cell, ref_anchors).gsub("|", "\\|") }
      end
      return "" if rows.empty?

      cols = rows.map(&:length).max
      padded = rows.map { |r| r + Array.new(cols - r.length, "") }
      if header_count.zero?
        header = padded.first
        body = padded.drop(1)
      else
        header = padded.first
        body = padded.drop(header_count)
      end
      lines = [
        "| #{header.join(" | ")} |",
        "| #{Array.new(cols, "---").join(" | ")} |"
      ]
      body.each { |r| lines << "| #{r.join(" | ")} |" }
      lines.join("\n")
    end

    def xml_inline_text(el, ref_anchors)
      buf = +""
      el.children.each do |node|
        case node
        when REXML::Text
          buf << node.value
        when REXML::Element
          case node.name
          when "iref"
            next
          when "bcp14"
            buf << xml_inline_text(node, ref_anchors)
          when "em"
            inner = xml_inline_text(node, ref_anchors)
            buf << (inner.empty? ? "" : "*#{inner}*")
          when "strong"
            inner = xml_inline_text(node, ref_anchors)
            buf << (inner.empty? ? "" : "**#{inner}**")
          when "tt"
            inner = xml_inline_text(node, ref_anchors)
            buf << (inner.empty? ? "" : "`#{inner}`")
          when "sup"
            buf << "^#{xml_inline_text(node, ref_anchors)}"
          when "eref"
            inner = xml_inline_text(node, ref_anchors)
            target = node.attributes["target"].to_s
            buf << (inner.empty? ? target : inner)
          when "xref"
            buf << xml_render_xref(node, ref_anchors)
          else
            buf << xml_inline_text(node, ref_anchors)
          end
        end
      end
      buf.gsub(/\s+/, " ").strip
    end

    def xml_render_xref(node, ref_anchors)
      target = node.attributes["target"].to_s
      derived = node.attributes["derivedContent"].to_s
      section = node.attributes["section"].to_s
      sfmt = node.attributes["sectionFormat"].to_s
      fmt = node.attributes["format"].to_s
      inner = xml_inline_text(node, ref_anchors)

      is_ref = ref_anchors.include?(target)
      if is_ref
        ref_str = "[#{derived.empty? ? target : derived}]"
        if !section.empty?
          sec_label = section.match?(/\A[A-Z]/) ? "Appendix #{section}" : "Section #{section}"
          case sfmt
          when "comma"
            "#{ref_str}, #{sec_label}"
          when "parens"
            "#{ref_str} (#{sec_label})"
          when "bare"
            section
          else
            "#{sec_label} of #{ref_str}"
          end
        elsif !inner.empty?
          fmt == "none" ? inner : "#{inner} #{ref_str}"
        else
          ref_str
        end
      else
        return inner unless inner.empty?

        derived
      end
    end

    def load_manifest(root = RackProof::ROOT)
      JSON.parse(File.read(File.join(root, MANIFEST_REL), encoding: "UTF-8"))
    end

    # Offline integrity & pinned-gem drift check.
    # Returns an array of error strings (empty means everything matches).
    def verify_local(root = RackProof::ROOT)
      errors = []
      manifest_path = File.join(root, MANIFEST_REL)
      unless File.exist?(manifest_path)
        return ["missing #{MANIFEST_REL}"]
      end

      manifest = JSON.parse(File.read(manifest_path, encoding: "UTF-8"))
      entries = manifest.fetch("documents")
      listed_paths = entries.map { |e| e.fetch("path") }

      # Every verbatim doc under docs/rack/ and docs/http/ (except README.md) must be tracked.
      actual_paths = (Dir.glob(File.join(root, "docs/rack/**/*.md")) +
                      Dir.glob(File.join(root, "docs/http/**/*.md")))
                     .reject { |p| File.basename(p) == "README.md" }
                     .map { |p| p.delete_prefix("#{root}/") }
                     .sort

      missing_from_manifest = actual_paths - listed_paths
      unless missing_from_manifest.empty?
        errors << "untracked verbatim docs not in #{MANIFEST_REL}: #{missing_from_manifest.join(", ")}"
      end

      extra_in_manifest = listed_paths - actual_paths
      unless extra_in_manifest.empty?
        errors << "manifest entries missing on disk: #{extra_in_manifest.join(", ")}"
      end

      entries.each do |entry|
        rel = entry.fetch("path")
        full = File.join(root, rel)
        next unless File.exist?(full)

        actual_hash = sha256(File.read(full, encoding: "UTF-8"))
        expected_hash = entry.fetch("sha256")
        if actual_hash != expected_hash
          errors << "#{rel}: checked-in SHA-256 #{actual_hash} != manifest #{expected_hash}"
        end

        source = entry.fetch("source")
        next unless source["type"] == "gem"

        spec = Gem::Specification.find_by_name(source.fetch("gem"))
        if spec.version.to_s != source.fetch("version")
          errors << "#{rel}: installed #{source["gem"]} is #{spec.version}, manifest expects #{source["version"]}"
        end

        rdoc_path = File.join(spec.full_gem_path, source.fetch("file"))
        rdoc = File.read(rdoc_path, encoding: "UTF-8")
        rdoc_hash = sha256(rdoc)
        if rdoc_hash != source.fetch("upstream_sha256")
          errors << "#{rel}: installed #{source["gem"]} #{source["file"]} SHA-256 #{rdoc_hash} != manifest #{source["upstream_sha256"]}"
        end

        converted = convert_rack_spec(rdoc)
        if converted != File.read(full, encoding: "UTF-8")
          errors << "#{rel}: checked-in Markdown drifted from installed #{source["gem"]} #{source["file"]}"
        end
      end

      errors
    end

    # Fetch an upstream URL (following redirects) or read from an optional local cache directory.
    def fetch_url(url, cache_dir: nil)
      if cache_dir
        cached = File.join(cache_dir, File.basename(URI(url).path))
        return File.read(cached, encoding: "UTF-8") if File.exist?(cached)
      end

      uri = URI(url)
      5.times do
        response = Net::HTTP.get_response(uri)
        case response
        when Net::HTTPSuccess
          return response.body.force_encoding("UTF-8")
        when Net::HTTPRedirection
          uri = URI(response["location"])
        else
          raise "HTTP #{response.code} fetching #{url}"
        end
      end
      raise "too many redirects fetching #{url}"
    end

    RACK_GEM_API_URL = "https://rubygems.org/api/v1/gems/rack.json"
    RACK_RAW_SPEC_URL = "https://raw.githubusercontent.com/rack/rack/v%<version>s/%<file>s"

    # Check whether the latest released Rack gem on RubyGems has a newer
    # SPEC.rdoc than the one committed in docs/sources.json.
    # Returns an array of error strings (empty means up to date).
    def verify_rack_spec_latest(root = RackProof::ROOT, fetch: method(:fetch_url))
      errors = []
      manifest_path = File.join(root, MANIFEST_REL)
      return ["missing #{MANIFEST_REL}"] unless File.exist?(manifest_path)

      manifest = JSON.parse(File.read(manifest_path, encoding: "UTF-8"))
      entry = manifest.fetch("documents").find { |e| e.dig("source", "type") == "gem" && e.dig("source", "gem") == "rack" }
      return ["no rack gem entry found in #{MANIFEST_REL}"] unless entry

      source = entry.fetch("source")
      committed_version = source.fetch("version")
      latest_version = JSON.parse(fetch.call(RACK_GEM_API_URL)).fetch("version")
      return errors if latest_version == committed_version

      spec_url = format(RACK_RAW_SPEC_URL, version: latest_version, file: source.fetch("file"))
      latest_rdoc = fetch.call(spec_url)
      latest_hash = sha256(latest_rdoc)
      if latest_hash != source.fetch("upstream_sha256")
        errors << "#{entry["path"]}: Rack #{latest_version} has an updated #{source["file"]} " \
                  "(SHA-256 #{latest_hash}, committed #{committed_version} has #{source["upstream_sha256"]})"
      end

      errors
    end

    # Full upstream drift check: runs verify_local, then checks every RFC entry
    # against rfc-editor.org (upstream SHA-256 + deterministic re-extraction).
    def verify_upstream(root = RackProof::ROOT, cache_dir: nil)
      errors = verify_local(root)
      return errors unless File.exist?(File.join(root, MANIFEST_REL))

      errors.concat(verify_rack_spec_latest(root))

      manifest = load_manifest(root)
      rfc_cache = {}

      manifest.fetch("documents").each do |entry|
        source = entry.fetch("source")
        next unless source["type"] == "rfc"

        url = source.fetch("url")
        raw = (rfc_cache[url] ||= fetch_url(url, cache_dir: cache_dir))
        upstream_hash = sha256(raw)
        if upstream_hash != source.fetch("upstream_sha256")
          errors << "#{entry["path"]}: upstream #{url} SHA-256 #{upstream_hash} != manifest #{source["upstream_sha256"]}"
        end

        expected_md =
          if source["section"]
            _, md = extract_rfc_section(raw, rfc_number: source.fetch("rfc"), section: source.fetch("section"))
            md
          elsif url.end_with?(".xml")
            convert_rfc_xml(raw, rfc_number: source.fetch("rfc"), title: entry.fetch("title"))
          else
            convert_rfc(raw, rfc_number: source.fetch("rfc"), title: entry.fetch("title"))
          end
        actual_md = File.read(File.join(root, entry["path"]), encoding: "UTF-8")
        if actual_md != expected_md
          label = source["section"] ? "RFC #{source["rfc"]} §#{source["section"]}" : "RFC #{source["rfc"]}"
          errors << "#{entry["path"]}: checked-in Markdown drifted from upstream #{label}"
        end
      end

      errors
    end
  end
end
