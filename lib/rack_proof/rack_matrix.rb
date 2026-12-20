# frozen_string_literal: true

require "json"

module RackProof
  # Audits orthogonal Rack 3 body and stream interface dimensions against the
  # authored scenarios on disk so missing combinations (e.g. a Streaming Body
  # without #close, or bidirectional I/O over rack.hijack) are surfaced in the
  # open-gap inventory rather than hidden behind a single positive-path test.
  module RackMatrix
    Cell = Data.define(:dimension, :axis, :variant, :description, :matcher)

    # Orthogonal matrix cells derived from docs/rack/SPEC.md.
    CELLS = [
      # Body kind x optional #close ("if the Body responds to close")
      Cell.new(
        dimension: :body_close,
        axis: "enumerable",
        variant: "close",
        description: "Enumerable Body responding to #close",
        matcher: ->(s) { s.dig("respond", "body_kind") == "enumerable" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "enumerable",
        variant: "no_close",
        description: "Enumerable Body without #close (e.g. Enumerator)",
        matcher: ->(s) { s.dig("respond", "body_kind") == "enumerable_no_close" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "streaming",
        variant: "close",
        description: "Streaming Body responding to #close",
        matcher: ->(s) { s.dig("respond", "body_kind") == "streaming" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "streaming",
        variant: "no_close",
        description: "Streaming Body without #close (e.g. plain Proc)",
        matcher: ->(s) { s.dig("respond", "body_kind") == "streaming_no_close" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "each_and_call",
        variant: "close",
        description: "Body responding to #each, #call, and #close",
        matcher: ->(s) { s.dig("respond", "body_kind") == "each_and_call" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "each_and_call",
        variant: "no_close",
        description: "Body responding to #each and #call without #close (e.g. middleware returning self)",
        matcher: ->(s) { s.dig("respond", "body_kind") == "each_and_call_no_close" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "echo_input",
        variant: "close",
        description: "Lazy rack.input echo body responding to #close",
        matcher: ->(s) { s.dig("respond", "body_kind") == "echo_input" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "echo_input",
        variant: "no_close",
        description: "Lazy rack.input echo body without #close",
        matcher: ->(s) { s.dig("respond", "body_kind") == "echo_input_no_close" }
      ),
      Cell.new(
        dimension: :body_close,
        axis: "to_path",
        variant: "close",
        description: "Body responding to #to_path, #each, and #close",
        matcher: ->(s) { s.dig("respond", "body_kind") == "to_path" }
      ),

      # Stream mechanism x I/O direction
      Cell.new(
        dimension: :stream_direction,
        axis: "streaming",
        variant: "write",
        description: "Streaming Body writing response octets",
        matcher: ->(s) { %w[streaming gated_stream].include?(s.dig("respond", "body_kind")) }
      ),
      Cell.new(
        dimension: :stream_direction,
        axis: "rack.protocol",
        variant: "write",
        description: "Protocol upgrade handshake via rack.protocol",
        matcher: ->(s) { s.dig("respond", "protocol") && s.dig("respond", "body_kind").nil? }
      ),
      Cell.new(
        dimension: :stream_direction,
        axis: "rack.protocol",
        variant: "bidirectional",
        description: "Bidirectional read+write after rack.protocol 101 upgrade",
        matcher: ->(s) { %w[protocol_echo websocket_echo].include?(s.dig("respond", "body_kind")) }
      ),
      Cell.new(
        dimension: :stream_direction,
        axis: "hijack_partial",
        variant: "write",
        description: "Partial hijack writing response octets",
        matcher: ->(s) { %w[hijack_partial hijack_partial_nil].include?(s.dig("respond", "body_kind")) }
      ),
      Cell.new(
        dimension: :stream_direction,
        axis: "hijack_partial",
        variant: "bidirectional",
        description: "Partial hijack bidirectional read+write (e.g. WebSocket over rack.hijack)",
        matcher: ->(s) { %w[hijack_partial_echo hijack_partial_websocket].include?(s.dig("respond", "body_kind")) }
      ),
      Cell.new(
        dimension: :stream_direction,
        axis: "hijack_full",
        variant: "write",
        description: "Full hijack writing raw HTTP/1 response",
        matcher: ->(s) { s.dig("respond", "body_kind") == "hijack_full" }
      ),
      Cell.new(
        dimension: :stream_direction,
        axis: "hijack_full",
        variant: "bidirectional",
        description: "Full hijack bidirectional read+write on raw connection IO",
        matcher: ->(s) { %w[hijack_full_echo hijack_full_websocket].include?(s.dig("respond", "body_kind")) }
      ),

      # Request method x lazy rack.input echo
      Cell.new(
        dimension: :request_echo,
        axis: "POST",
        variant: "echo_input",
        description: "POST request body lazily echoed via rack.input.each",
        matcher: ->(s) { s.dig("respond", "body_kind") == "echo_input" && s["input"].to_s.start_with?("POST ") }
      ),
      Cell.new(
        dimension: :request_echo,
        axis: "GET",
        variant: "echo_input",
        description: "GET request body lazily echoed via rack.input.each",
        matcher: ->(s) { s.dig("respond", "body_kind") == "echo_input" && s["input"].to_s.start_with?("GET ") }
      )
    ].freeze

    # Body kinds that are error/timeliness/abort probes rather than primary
    # interface-matrix cells, so audit can flag any unrecognized body_kind.
    AUXILIARY_BODY_KINDS = %w[
      array
      call_raises
      close_raises
      each_raises
      early_hints_raises
      endless
      gated
      gated_stream
      hijack_full_raises
      hijack_partial_raises
      protocol_upgrade_raises
      response_finished_raises
      to_path_raises
    ].freeze

    module_function

    def load_scenarios(root = RackProof::ROOT)
      Dir.glob(File.join(root, "scenarios", "**", "*.json")).sort.flat_map do |path|
        JSON.parse(File.read(path, encoding: "UTF-8")).fetch("scenarios")
      end
    end

    def audit(root = RackProof::ROOT)
      scenarios = load_scenarios(root)
      covered = []
      open = []
      errors = []

      CELLS.each do |cell|
        matches = scenarios.select { |s| s["respond"].is_a?(Hash) && cell.matcher.call(s) }
                           .map { |s| s.fetch("id") }
        entry = {
          id: "#{cell.dimension}:#{cell.axis}/#{cell.variant}",
          dimension: cell.dimension,
          axis: cell.axis,
          variant: cell.variant,
          description: cell.description,
          scenarios: matches
        }
        if matches.empty?
          open << entry
        else
          covered << entry
        end
      end

      known_kinds = (AUXILIARY_BODY_KINDS + %w[
        enumerable enumerable_no_close streaming streaming_no_close
        each_and_call each_and_call_no_close echo_input echo_input_no_close
        to_path protocol_echo websocket_echo
        hijack_partial hijack_partial_nil hijack_partial_echo hijack_partial_websocket
        hijack_full hijack_full_echo hijack_full_websocket
      ]).uniq

      scenarios.each do |s|
        responds = s["respond"].is_a?(Array) ? s["respond"] : [s["respond"]].compact
        responds.each do |r|
          kind = r["body_kind"]
          next if kind.nil? || known_kinds.include?(kind)

          errors << "scenario #{s["id"]}: unrecognized body_kind #{kind.inspect} (add to RackMatrix)"
        end
      end

      {
        covered: covered,
        open: open,
        errors: errors,
        total: CELLS.size
      }
    end

    def format_report(result)
      lines = []
      lines << "Rack Body/Stream Interface Matrix: #{result[:covered].size}/#{result[:total]} cells covered, #{result[:open].size} open gap(s)"
      lines << ""
      lines << "Covered (#{result[:covered].size}):"
      result[:covered].each do |entry|
        lines << "  [ok]   #{entry[:id]} — #{entry[:description]} (#{entry[:scenarios].join(", ")})"
      end
      unless result[:open].empty?
        lines << ""
        lines << "Open gaps (#{result[:open].size}):"
        result[:open].each do |entry|
          lines << "  [open] #{entry[:id]} — #{entry[:description]}"
        end
      end
      lines.join("\n")
    end
  end
end
