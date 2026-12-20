# frozen_string_literal: true

require_relative "test_helper"

# Verifies literal & constant traceability between the pinned RFC/Rack/Security
# documentation and the Lean 4 specification:
#   1. Every project-policy threshold in `RackProof.Policy` matches the exact
#      number documented in `docs/security.md` (or is explicitly audited as an
#      internal oracle constant).
#   2. Every standards-derived constant in `RackProof.Standards` carries a
#      provenance citation and appears in the verbatim imported sources/quotes.
#   3. Every HTTP status code and numeric limit cited in an `http`/`rack`
#      requirement's `text` or Lean rule appears verbatim in that requirement's
#      `quotes` in `formal/RackProof/Requirements.lean`, or is explicitly
#      anchored in an audited mapping verified against the verbatim sources.
#   4. Project-policy magic numbers are not hardcoded inline outside
#      `formal/RackProof/Constants.lean`.
class ConstantTraceabilityTest < Minitest::Test
  include RackProofTest

  ROOT = RackProof::ROOT
  CONSTANTS_PATH = File.join(ROOT, "formal/RackProof/Constants.lean")
  REQUIREMENTS_PATH = File.join(ROOT, "formal/RackProof/Requirements.lean")
  SECURITY_DOC_PATH = File.join(ROOT, "docs/security.md")

  # Policy constants in `docs/security.md` §SEC-SIZE-LIMITS paired with the
  # exact prose pattern that states each threshold.
  SECURITY_DOC_SIZE_LIMITS = {
    "limitRequestLine" => /request line of at most (\d+) octets/,
    "limitFieldName" => /field names of at most (\d+) octets/,
    "limitFieldLine" => /field lines of at most (\d+) octets/,
    "limitFieldCount" => /at most (\d+) field lines/,
    "limitFieldSection" => /totalling at most (\d+) octets/,
    "limitChunkExt" => /chunk extensions totalling at most (\d+) octets/,
    "limitRequestLineMin" => /request line longer than (\d+) octets/
  }.freeze

  # Policy constants in `RackProof.Policy` that are not currently stated as
  # numbers in `docs/security.md`, audited explicitly so no undocumented policy
  # threshold can be added silently.
  INTERNAL_POLICY_CONSTANTS = {
    "limitMethod" => {
      value: 64,
      reason: "Method token length limit folded into SEC-SIZE-LIMITS in sizeRefusals (formerly SEC-OVERSIZED-REQUEST)"
    },
    "int32OverflowThreshold" => {
      value: 2_147_483_648,
      reason: "2^31 signed 32-bit overflow boundary used to classify HTTP-CHUNK-SIZE-OVERFLOW / HTTP-CONTENT-LENGTH-OVERFLOW"
    }
  }.freeze

  # Audited anchors for status codes and numeric limits that appear in an
  # `http`/`rack` requirement's `text` (or Lean rule) without appearing
  # verbatim in that requirement's own `quotes` in `Requirements.lean`.
  #
  # Each entry is verified mechanically:
  # - `source: "docs/..."` -> the number must appear in that verbatim spec file.
  # - `policy: "<Policy constant>"` -> the number must equal that constant in
  #   `Constants.lean` and appear in `docs/security.md`.
  AUDITED_REQUIREMENT_CONSTANTS = {
    ["HTTP-CONTENT-LENGTH-REPEATED", "400"] => {
      source: "docs/http/rfc9112.md",
      citation: "RFC 9112 §6.3 (400 Bad Request for invalid request Content-Length)"
    },
    ["HTTP-METHOD-NOT-IMPLEMENTED", "405"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §9.1 / §15.5.6 (405 Method Not Allowed for known but disallowed method)"
    },
    ["HTTP-URI-EMPTY-HOST", "400"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.1 (400 Bad Request for invalid request-target syntax)"
    },
    ["HTTP-TARGET-USERINFO", "400"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.1 (400 Bad Request when treating userinfo as an error)"
    },
    ["HTTP-REQUEST-LINE-8000", "1024"] => {
      policy: "limitRequestLineMin",
      citation: "docs/security.md §SEC-SIZE-LIMITS (lower threshold above which refusal is discouraged)"
    },
    ["HTTP-CONTENT-TOO-LARGE", "413"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.14 (413 Content Too Large — section title/opening sentence)"
    },
    ["HTTP-UPGRADE-IGNORED-IN-1.0", "101"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §7.8 / §15.2.2 (101 Switching Protocols)"
    },
    ["HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH", "204"] => {
      source: "docs/http/rfc1945.md",
      citation: "RFC 1945 §7.2 / §9.3 (204 No Content never includes an entity body)"
    },
    ["HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH", "304"] => {
      source: "docs/http/rfc1945.md",
      citation: "RFC 1945 §7.2 / §9.4 (304 Not Modified never includes an entity body)"
    },
    ["HTTP-RESPONSE-431-FIELD-NAMED", "431"] => {
      source: "docs/http/rfc6585.md",
      citation: "RFC 6585 §5 (431 Request Header Fields Too Large — section title)"
    },
    ["HTTP-RESPONSE-431-FIELD-NAMED", "8000"] => {
      policy: "limitFieldLine",
      citation: "docs/security.md §SEC-SIZE-LIMITS (single field line size threshold)"
    },
    ["HTTP-UPGRADE-ONLY-OFFERED", "101"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §7.8 / §15.2.2 (101 Switching Protocols)"
    },
    ["HTTP-RESPONSE-304-NO-ADDED-METADATA", "304"] => {
      source: "docs/http/rfc1945.md",
      citation: "RFC 1945 §9.4 (304 Not Modified — section title)"
    },
    ["RACK-RESPONSE-PROTOCOL-UPGRADE", "101"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §7.8 / §15.2.2 (HTTP/1.1 connection upgrade uses 101 Switching Protocols)"
    },
    ["HTTP-RESPONSE-301-LOCATION", "301"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.4.2 (301 Moved Permanently — section title)"
    },
    ["HTTP-VERSION-SYNTAX", "400"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.1 (400 Bad Request for malformed HTTP-version syntax)"
    },
    ["HTTP-1.0-BODY-CONTENT-LENGTH", "411"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.12 (411 Length Required accepted alongside RFC 1945's 400)"
    },
    ["HTTP-1.0-POST-CONTENT-LENGTH", "411"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.12 (411 Length Required accepted alongside RFC 1945's 400)"
    },
    ["HTTP-HOST-IPV6-ZONE-ID", "400"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.1 / RFC 6874 §2 (400 Bad Request when rejecting IPv6 zone identifier)"
    },
    ["HTTP-RESPONSE-ROLE-ELEMENTS", "203"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.3.4 (203 Non-Authoritative Information is a transforming-proxy status)"
    },
    ["HTTP-RESPONSE-ROLE-ELEMENTS", "407"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.8 (407 Proxy Authentication Required is a proxy status)"
    },
    ["HTTP-RESPONSE-ROLE-ELEMENTS", "502"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.6.3 (502 Bad Gateway is a gateway/proxy status)"
    },
    ["HTTP-RESPONSE-ROLE-ELEMENTS", "504"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.6.5 (504 Gateway Timeout is a gateway/proxy status)"
    },
    ["HTTP-TRACE-LOOPBACK", "400"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §9.3.8 / §15.5.1 (400 Bad Request for TRACE request with content)"
    },
    ["HTTP-METHODS-GET-HEAD", "501"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §9.1 / §15.6.2 (501 Not Implemented forbidden for mandatory GET and HEAD)"
    }
  }.freeze

  # Audited status codes used in Lean `advising` / `.exactly` rules whose
  # associated requirement quote specifies "treat as an error" without naming
  # the exact HTTP status code.
  AUDITED_RULE_STATUS_CODES = {
    ["HTTP-COMPRESSION-CODING-PARAMS", "400"] => {
      source: "docs/http/rfc9110.md",
      citation: "RFC 9110 §15.5.1 (400 Bad Request for malformed transfer coding parameters)"
    },
    ["HTTP-COMPRESSION-CODING-PARAMS", "501"] => {
      source: "docs/http/rfc9112.md",
      citation: "RFC 9112 §6.3 (501 Not Implemented for unsupported transfer coding)"
    }
  }.freeze

  def test_policy_thresholds_match_security_policy_doc
    constants = parse_constants_lean
    policy = constants.fetch(:policy)
    security_doc = File.read(SECURITY_DOC_PATH, encoding: "UTF-8")
    size_section = extract_markdown_section(security_doc, "SEC-SIZE-LIMITS")
    refute_nil size_section, "docs/security.md must contain ## SEC-SIZE-LIMITS"

    # Every documented SEC-SIZE-LIMITS threshold must match Lean `Policy.*`.
    SECURITY_DOC_SIZE_LIMITS.each do |name, pattern|
      assert policy.key?(name), "RackProof.Policy.#{name} missing from formal/RackProof/Constants.lean"
      match = size_section.match(pattern)
      refute_nil match, "docs/security.md §SEC-SIZE-LIMITS must match #{pattern.inspect} for Policy.#{name}"
      assert_equal match[1].to_i, policy.fetch(name),
                   "Policy.#{name} (#{policy.fetch(name)}) disagrees with docs/security.md (#{match[1]})"
    end

    # Every `Policy.*` constant must be either verified against docs/security.md
    # or explicitly listed in INTERNAL_POLICY_CONSTANTS.
    extra = policy.keys - SECURITY_DOC_SIZE_LIMITS.keys - INTERNAL_POLICY_CONSTANTS.keys
    assert_empty extra, "Undocumented Policy constants in Constants.lean: #{extra.inspect}"

    INTERNAL_POLICY_CONSTANTS.each do |name, info|
      assert_equal info.fetch(:value), policy[name],
                   "Internal Policy.#{name} value drifted from audited value #{info.fetch(:value)}"
    end

    # Lean's SEC-SIZE-LIMITS requirement text must carry the exact same numbers
    # as docs/security.md.
    lean_size_text = oracle.requirements.fetch("SEC-SIZE-LIMITS").text
    SECURITY_DOC_SIZE_LIMITS.each do |name, pattern|
      match = lean_size_text.match(pattern)
      refute_nil match, "Requirements.lean SEC-SIZE-LIMITS text missing #{pattern.inspect} (#{name})"
      assert_equal policy.fetch(name), match[1].to_i,
                   "Requirements.lean SEC-SIZE-LIMITS disagrees with Policy.#{name}"
    end

    # Other numeric security policy rules.
    version_section = extract_markdown_section(security_doc, "SEC-VERSION-MAJOR")
    assert_match(/major version is not 1\b/, version_section)
    assert_equal 1, constants.dig(:standards, "Protocol.httpMajor1") - 48

    status_section = extract_markdown_section(security_doc, "SEC-RESPONSE-STATUS-INVALID")
    assert_match(/at least 100\b/, status_section)
    assert_equal 100, constants.dig(:standards, "Status.validMin")
  end

  def test_standards_constants_have_provenance_and_source_anchors
    src = File.read(CONSTANTS_PATH, encoding: "UTF-8")
    constants = parse_constants_lean
    standards = constants.fetch(:standards)
    refute_empty standards, "Expected RackProof.Standards constants in Constants.lean"

    # Every Standards constant must have a doc comment citing RFC or Rack SPEC.
    standards.each_key do |qualified|
      leaf = qualified.split(".").last
      pattern = %r{/--(?:(?!-/).)*(?:RFC \d+|Rack SPEC)(?:(?!-/).)*-/\s*\n@\[simp\]\s*abbrev\s+#{Regexp.escape(leaf)}\b}m
      assert_match pattern, src, "Standards.#{qualified} must carry an RFC or Rack SPEC provenance comment"
    end

    # Every concrete HTTP status code and RFC limit in Standards must appear in
    # the verbatim imported specs or verbatim Requirements.lean quotes.
    corpus = verbatim_corpus
    standards.each do |qualified, value|
      next unless qualified.start_with?("Status.", "Limits.")
      next if qualified.end_with?("Min", "Max")

      assert_match(/\b#{value}\b/, corpus,
                   "Standards.#{qualified} (#{value}) not found in imported verbatim RFC/Rack sources or quotes")
    end
  end

  def test_http_and_rack_requirement_text_numbers_are_quoted_or_audited
    constants = parse_constants_lean
    policy = constants.fetch(:policy)
    security_doc = File.read(SECURITY_DOC_PATH, encoding: "UTF-8")
    used_anchors = {}
    unanchored = []

    oracle.requirements.each_value do |req|
      next unless req.category == :http || req.category == :rack

      quotes_text = req.quotes.map(&:text).join(" ")
      extract_requirement_numbers(req.text).each do |num|
        next if quotes_text.match?(/\b#{Regexp.escape(num)}\b/)

        key = [req.id, num]
        anchor = AUDITED_REQUIREMENT_CONSTANTS[key]
        if anchor
          used_anchors[key] = true
          verify_anchor!(key, anchor, policy, security_doc)
        else
          unanchored << "#{req.id} cites #{num} in text, not in quotes and not in AUDITED_REQUIREMENT_CONSTANTS"
        end
      end
    end

    assert_empty unanchored, "Unanchored constants in http/rack requirement text:\n#{unanchored.join("\n")}"

    stale = AUDITED_REQUIREMENT_CONSTANTS.keys - used_anchors.keys
    assert_empty stale, "Stale entries in AUDITED_REQUIREMENT_CONSTANTS (already quoted or unused): #{stale.inspect}"
  end

  def test_lean_rule_status_codes_are_quoted_or_audited
    constants = parse_constants_lean
    status_map = constants.fetch(:standards).each_with_object({}) do |(k, v), h|
      h[k.delete_prefix("Status.")] = v.to_s if k.start_with?("Status.")
    end
    req_by_lean_name = parse_lean_requirement_names
    policy = constants.fetch(:policy)
    security_doc = File.read(SECURITY_DOC_PATH, encoding: "UTF-8")

    interpret = File.read(File.join(ROOT, "formal/RackProof/Rack/Interpret.lean"), encoding: "UTF-8")
    unanchored = []

    # 1. `advising <primary> <resp> [<codes>] <advice>` and `refuseAdvising <primary> [<codes>] <advice>`
    interpret.scan(/(?:advising\s+\S+\s+\S+|refuseAdvising\s+\S+)\s+\[([^\]]+)\]\s+Req\.(\w+)/) do |list, advice_name|
      check_rule_codes!(req_by_lean_name, advice_name, list, status_map, policy, security_doc, unanchored)
    end

    # 2. `Req.<name>, .exactly [<codes>]` or `Req.<name> (.exactly [<codes>])`
    interpret.scan(/Req\.(\w+)(?:,\s*|\s+\()\.exactly\s+\[([^\]]+)\]/) do |req_name, list|
      check_rule_codes!(req_by_lean_name, req_name, list, status_map, policy, security_doc, unanchored)
    end

    assert_empty unanchored.uniq, "Unanchored status codes in Lean rules:\n#{unanchored.uniq.join("\n")}"
  end

  def test_no_raw_policy_magic_numbers_outside_constants
    policy_numbers = %w[256 16000 4096 1024 2147483648]
    spec_files = %w[
      formal/RackProof/HTTP/Body.lean
      formal/RackProof/Rack/Interpret.lean
      formal/RackProof/Rack/Response.lean
      formal/RackProof/Rack/Connection.lean
      formal/RackProof/Rack/Check.lean
    ]

    violations = []
    spec_files.each do |rel|
      src = File.read(File.join(ROOT, rel), encoding: "UTF-8")
      stripped = strip_lean_comments_and_strings(src)
      stripped.lines.each_with_index do |line, idx|
        policy_numbers.each do |num|
          if line.match?(/\b#{num}\b/)
            violations << "#{rel}:#{idx + 1} hardcodes policy constant #{num} instead of RackProof.Policy.*"
          end
        end
      end
    end

    assert_empty violations, "Raw policy magic numbers found outside Constants.lean:\n#{violations.join("\n")}"
  end

  private

  def parse_constants_lean
    src = File.read(CONSTANTS_PATH, encoding: "UTF-8")
    standards = {}
    policy = {}
    ns_stack = []

    src.each_line do |line|
      if line =~ /^\s*namespace\s+(\w+)/
        ns_stack.push($1)
      elsif line =~ /^\s*end\s+(\w+)/
        ns_stack.pop if ns_stack.last == $1
      elsif line =~ /^\s*(?:@\[simp\]\s*)?(?:abbrev|def)\s+(\w+)\s*:\s*(?:Nat|Byte)\s*:=\s*(.+?)\s*$/
        name = $1
        raw_val = $2
        val =
          if raw_val =~ /^\d+$/
            raw_val.to_i
          elsif raw_val.start_with?("Standards.")
            standards.fetch(raw_val.delete_prefix("Standards."))
          else
            raise "Cannot parse constant #{name} := #{raw_val}"
          end

        if ns_stack.include?("Standards")
          sub = ns_stack[(ns_stack.index("Standards") + 1)..]
          standards[(sub + [name]).join(".")] = val
        elsif ns_stack.include?("Policy")
          policy[name] = val
        end
      end
    end

    { standards: standards, policy: policy }
  end

  def extract_markdown_section(markdown, heading)
    match = markdown.match(/^## #{Regexp.escape(heading)}\s*\n(.*?)(?=^## |\z)/m)
    match && match[1]
  end

  def verbatim_corpus
    files = Dir.glob(File.join(ROOT, "docs/http/*.md")) + Dir.glob(File.join(ROOT, "docs/rack/*.md"))
    docs = files.reject { |p| File.basename(p) == "README.md" }.map { |p| File.read(p, encoding: "UTF-8") }
    quotes = oracle.requirements.values.flat_map { |r| r.quotes.map(&:text) }
    (docs + quotes).join("\n")
  end

  def extract_requirement_numbers(text)
    cleaned = text
      .gsub(/HTTP\/\d+\.\d+/, "")
      .gsub(/Rack \d+(?:\.\d+)*/, "")
      .gsub(/RFC \d+(?:\s+section\s+\d+(?:\.\d+)*)?/, "")
      .gsub(/section \d+(?:\.\d+)*/, "")
      .gsub(/read\(\d+\)/, "")
      .gsub(/:\d+\//, "/")
    cleaned.scan(/\b\d{3,}\b/).uniq
  end

  def verify_anchor!(key, anchor, policy, security_doc)
    _req_id, num = key
    if anchor[:source]
      doc = File.read(File.join(ROOT, anchor[:source]), encoding: "UTF-8")
      assert_match(/\b#{Regexp.escape(num)}\b/, doc,
                   "Audited anchor for #{key.inspect} claims #{anchor[:source]}, which does not contain #{num}")
    elsif anchor[:policy]
      const_name = anchor[:policy]
      assert_equal num.to_i, policy.fetch(const_name),
                   "Audited policy anchor for #{key.inspect} disagrees with Policy.#{const_name}"
      assert_match(/\b#{Regexp.escape(num)}\b/, security_doc,
                   "Audited policy anchor for #{key.inspect} not found in docs/security.md")
    else
      flunk "Audited anchor for #{key.inspect} must specify :source or :policy"
    end
  end

  def parse_lean_requirement_names
    src = File.read(REQUIREMENTS_PATH, encoding: "UTF-8")
    map = {}
    src.scan(/^def (\w+)\s*:\s*Requirement\s*:=\s*\n\s*\{(.*?)\}\s*$/m) do |lean_name, body|
      id = body[/id\s*:=\s*"([^"]+)"/, 1]
      map[lean_name] = id if id
    end
    map
  end

  def check_rule_codes!(req_by_lean_name, lean_name, list, status_map, policy, security_doc, unanchored)
    req_id = req_by_lean_name[lean_name]
    return unless req_id

    req = oracle.requirements[req_id]
    return unless req && (req.category == :http || req.category == :rack)

    quotes_text = req.quotes.map(&:text).join(" ")
    codes = list.split(",").map(&:strip).filter_map do |item|
      if item =~ /^\d+$/
        item
      elsif item =~ /\bStatus\.(\w+)/
        status_map.fetch($1)
      end
    end

    codes.uniq.each do |code|
      next if quotes_text.match?(/\b#{Regexp.escape(code)}\b/)

      key = [req.id, code]
      anchor = AUDITED_REQUIREMENT_CONSTANTS[key] || AUDITED_RULE_STATUS_CODES[key]
      if anchor
        verify_anchor!(key, anchor, policy, security_doc)
      else
        unanchored << "#{req.id} (Req.#{lean_name}) uses status #{code} in Lean rule without quote or audited anchor"
      end
    end
  end

  def strip_lean_comments_and_strings(src)
    src
      .gsub(%r{/-.*?- /}m, "")
      .gsub(%r{/-.*?\-/}m, "")
      .gsub(/"(?:[^"\\]|\\.)*"/, '""')
      .gsub(/--.*$/, "")
  end
end
