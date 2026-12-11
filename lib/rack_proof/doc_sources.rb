# frozen_string_literal: true

require "digest"
require "json"
require "net/http"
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
      cleaned.join("\n")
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
            rendered = blocks.map { |block| render_rfc_block(block) }.reject(&:empty?)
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
      rendered = blocks.map { |block| render_rfc_block(block) }.reject(&:empty?)
      "# RFC #{rfc_number} §#{section} — #{title}\n\n#{rendered.join("\n\n")}\n"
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

      return false if min_indent < 5

      # Indented blocks (>= 5 spaces): treat as prose if they look like wrapped
      # English sentences rather than wire examples / ABNF / diagrams.
      stripped = block.map(&:strip)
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
