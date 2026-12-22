# frozen_string_literal: true

require "json"
require_relative "bytes"

module RackProof
  # What the probe application returns to every request of a scenario, in
  # place of its default response (status 200 and a JSON body reporting what it
  # observed). +headers+ are [name, value] pairs, +body+ is the octets it
  # returns (nil means its default body), and +reads_body+ says whether it
  # reads the request body before answering.
  # +body_kind+ is "array" (the default), "enumerable", "enumerable_no_close",
  # "echo_input", "each_and_call", "streaming" (each also with "_no_close"),
  # "to_path", "hijack_full", "hijack_partial", "hijack_partial_nil",
  # "protocol_echo", "websocket_echo", "hijack_full_echo" or
  # "hijack_partial_echo" (which, for a client that offers an upgrade, switch
  # with 101 and +headers+, read as many octets as +body+ holds and write
  # them back; +reads_body+ is to be false, since a server may give an upgrade
  # request's rack.input the octets that follow it),
  # "each_raises"
  # or "call_raises" (an Enumerable or Streaming Body that produces its
  # content and then raises), "endless" (an Enumerable Body that keeps
  # yielding, for a client that goes away), or one of the gated kinds:
  # "gated" (an Enumerable Body) and "gated_stream" (a Streaming Body)
  # produce the first half of the content, wait at the gate until the client
  # has received it, and produce the rest;
  # +gate_hints+ makes the application wait at the gate after its calls to
  # rack.early_hints, until the client has received a 103;
  # +response_finished+ makes the application append callables to
  # rack.response_finished; +raise_error+ makes it raise RuntimeError;
  # +write_errors+ exercises puts/write/flush on rack.errors; +input_mode+
  # selects how it exercises rack.input ("read", "read_length", "gets",
  # "each", "close"); +protocol+ makes it ask to switch to that protocol
  # when the environment offers it; +delay_ms+ makes it wait that long before
  # it returns, so that invocations on several connections overlap.
  Response = Data.define(:status, :headers, :body, :reads_body, :body_kind, :response_finished, :protocol,
                         :early_hints, :input_mode, :raise_error, :write_errors, :gate_hints, :delay_ms,
                         :early_response) do
    # +early_hints+, when given, is a list of field lists the application
    # passes to rack.early_hints, one call each, before it responds.
    # Normalize [name, value] pairs while preserving Rack's header-value type
    # union: String or Array of Strings (including 0- and 1-element Arrays).
    def self.normalize_headers(fields)
      fields.map do |n, v|
        val = v.is_a?(Array) ? v.map { |item| item.to_s.b } : v.to_s.b
        [n.to_s.downcase.b, val]
      end
    end

    # Flatten normalized Rack headers to HTTP wire [name, value] pairs for the
    # Lean oracle: an Array value expands to one wire pair per element (0 for []).
    def self.wire_headers(fields)
      fields.flat_map do |n, v|
        v.is_a?(Array) ? v.map { |item| [n, item] } : [[n, v]]
      end
    end

    # Encode normalized Rack headers for ProbeApp, preserving String vs Array.
    def self.encode_headers_for_app(fields)
      fields.map do |n, v|
        [Bytes.hex(n), v.is_a?(Array) ? v.map { |item| Bytes.hex(item) } : Bytes.hex(v)]
      end
    end

    def initialize(status: 200, headers: [], body: nil, reads_body: true, body_kind: "array",
                   response_finished: false, protocol: nil, early_hints: nil,
                   input_mode: "read", raise_error: false, write_errors: false, gate_hints: false, delay_ms: 0,
                   early_response: false)
      super(status: Integer(status), headers: Response.normalize_headers(headers),
            body: body&.b, reads_body: reads_body, body_kind: body_kind, response_finished: response_finished,
            protocol: protocol&.b,
            early_hints: early_hints&.map { |fields| Response.normalize_headers(fields) },
            input_mode: input_mode.to_s, raise_error: raise_error, write_errors: write_errors,
            gate_hints: gate_hints, delay_ms: Integer(delay_ms), early_response: early_response)
    end

    # Whether the application waits at the gate (see Harness.gate_keeper).
    def gated? = body_kind.start_with?("gated") || gate_hints || input_mode == "gated_read"

    # The part of the body a gated kind produces before it waits: the first
    # half, rounded up. nil when the application returns its default body.
    def first_part = body && body.byteslice(0, (body.bytesize + 1) / 2)

    # Whether this response directive uses only plain HTTP status/headers/body
    # features that any HTTP server (not just Rack) can carry out.
    def http_compatible?
      body_kind == "array" && input_mode == "read" && !response_finished && !raise_error &&
        !write_errors && !gate_hints && !early_response && early_hints.nil? && protocol.nil? &&
        headers.none? { |_, v| v.is_a?(Array) }
    end

    def to_h_for_app
      { "status" => status, "headers" => Response.encode_headers_for_app(headers),
        "body" => body && Bytes.hex(body), "reads_body" => reads_body, "body_kind" => body_kind,
        "response_finished" => response_finished, "protocol" => protocol && Bytes.hex(protocol),
        "early_hints" => early_hints&.map { |fields| Response.encode_headers_for_app(fields) },
        "input_mode" => input_mode, "raise_error" => raise_error, "write_errors" => write_errors,
        "gate_hints" => gate_hints, "delay_ms" => delay_ms, "early_response" => early_response }
    end
  end

  # One write, or several separated by pauses, after which the client may wait
  # for a response before going on. +parts+ are [octets, pause in seconds].
  # +stop_on_final+ stops sending subsequent steps if a complete final response
  # arrives during the wait (e.g., an early final response to Expect: 100-continue).
  # +wait_for_input_gate+ waits for the application to signal it has read the
  # first part of rack.input before sending the next step.
  # +stop_unless_101+ stops sending subsequent steps unless a 101 response arrived.
  Step = Data.define(:parts, :wait_for_response, :stop_on_final, :wait_for_input_gate, :stop_unless_101) do
    def initialize(parts:, wait_for_response: false, stop_on_final: false, wait_for_input_gate: false,
                   stop_unless_101: false) = super

    def octets = parts.map(&:first).join.b
  end

  # One conformance scenario: the exact octets a client sends, how they are
  # split across writes, and optionally what the application answers.
  #
  # A scenario carries no expectation; that comes from the oracle. +expect+ is
  # an optional pin of the oracle's verdict kind for hand-authored scenarios,
  # used only to notice when the specification changes its mind.
  # +half_close+ makes the client shut down its sending side after the last
  # step, as a client does when it has nothing more to send.
  # +abort_after+, when set, makes the client reset the connection once it
  # has sent everything and received at least that many octets (0: at once),
  # as a client does that goes away in the middle of an exchange.
  # +connections+, when more than one, is how many connections are open at
  # once, each sending +input+ with every "{conn}" in it replaced by a token
  # of its own (see +inputs+).
  Scenario = Data.define(:id, :input, :splits, :description, :expect, :steps, :respond, :half_close,
                         :abort_after, :connections) do
    # What stands for a connection's token in the input of a scenario with
    # several connections.
    const_set(:PLACEHOLDER, "{conn}")

    # The token of the +index+-th connection. No token is part of another.
    def self.token(index) = format("rpc%02dx", index)

    def initialize(id:, input: nil, splits: [], description: nil, expect: nil, steps: nil, respond: nil,
                   half_close: false, abort_after: nil, connections: 1)
      connections = Integer(connections)
      raise ArgumentError, "a scenario has at least one connection" if connections < 1
      raise ArgumentError, "a scenario with several connections cannot have steps" if steps && connections > 1

      steps = steps&.map do |s|
        if s.is_a?(Step)
          s
        else
          Step.new(parts: s.fetch(:parts), wait_for_response: s.fetch(:wait_for_response, false),
                   stop_on_final: s.fetch(:stop_on_final, false),
                   wait_for_input_gate: s.fetch(:wait_for_input_gate, false),
                   stop_unless_101: s.fetch(:stop_unless_101, false))
        end
      end
      input = steps ? steps.map(&:octets).join.b : input.b
      splits = steps ? [] : splits.map(&:to_i).select { |i| i.positive? && i < input.bytesize }.uniq.sort
      super(id: id, input: input, splits: splits, description: description, expect: expect, steps: steps,
            respond: respond, half_close: half_close, abort_after: abort_after&.to_i, connections: connections)
    end

    def concurrent? = connections > 1

    # Whether this scenario exercises HTTP behavior without relying on
    # Rack-specific probe application features (such as hijacking, Rack body
    # protocols, early hints, or client-abort body tracking).
    def http_compatible?
      abort_after.nil? && Array(respond).all?(&:http_compatible?)
    end

    # The token of each connection, in order.
    def tokens = concurrent? ? Array.new(connections) { |i| self.class.token(i) } : []

    # What each connection sends: the input itself, or with several
    # connections the input with each connection's token in place of "{conn}".
    def inputs
      return [input] unless concurrent?

      tokens.map { |token| input.gsub(self.class::PLACEHOLDER.b) { token.b } }
    end

    # The fragments written to the socket, in order, when there are no steps.
    def chunks
      bounds = [0, *splits, input.bytesize]
      bounds.each_cons(2).map { |a, b| input.byteslice(a, b - a) }.reject(&:empty?)
    end

    # The steps to perform: those given, or one step writing the fragments.
    def plan
      steps || [Step.new(parts: chunks.map { |c| [c, 0] }, wait_for_response: false)]
    end

    def with(**changes)
      self.class.new(**to_h.merge(changes))
    end

    # Load hand-authored scenarios from a JSON file. Each entry has an "id", an
    # optional "description" and "expect", and either "input" (a JSON string;
    # escape CRLF as \r\n), "input_hex" for octets that are not valid UTF-8,
    # or "steps": [{"send" | "send_hex", "wait_for_response", "parts":
    # [{"send" | "send_hex", "pause_ms"}]}]. "respond" is {"status",
    # "headers": [[name, value]], "body", "reads_body", "body_kind",
    # "gate_hints", ...}: see Response. "half_close" and "abort_after" say
    # how the client leaves (see Scenario). "connections": N opens N
    # connections at once; "{conn}" in the input stands for each
    # connection's token.
    def self.load_file(path)
      data = JSON.parse(File.read(path, encoding: "UTF-8"))
      data.fetch("scenarios").map do |s|
        new(id: s.fetch("id"), input: s.key?("steps") ? nil : octets(s), splits: s.fetch("splits", []),
            steps: s["steps"]&.map { |step| step_from(step) }, respond: responses_from(s["respond"]),
            description: s["description"], expect: s["expect"]&.to_sym,
            half_close: s.fetch("half_close", false), abort_after: s["abort_after"],
            connections: s.fetch("connections", 1))
      end
    end

    # The octets of an input. "padding": N appends N octets "x", for inputs
    # too long to write out.
    def self.octets(h, key = "input")
      base = h.key?("#{key}_hex") ? Bytes.unhex(h.fetch("#{key}_hex")) : h.fetch(key).b
      base + ("x" * h.fetch("padding", 0)).b
    end

    def self.step_from(step)
      parts = if step.key?("parts")
                step.fetch("parts").map { |p| [octets(p, "send"), p.fetch("pause_ms", 0) / 1000.0] }
              else
                [[octets(step, "send"), step.fetch("pause_ms", 0) / 1000.0]]
              end
      { parts: parts, wait_for_response: step.fetch("wait_for_response", false),
        stop_on_final: step.fetch("stop_on_final", false),
        wait_for_input_gate: step.fetch("wait_for_input_gate", false),
        stop_unless_101: step.fetch("stop_unless_101", false) }
    end

    # "respond" is one response, or a list the application gives the
    # requests on a connection in turn (the last one answering any more).
    def self.responses_from(r)
      case r
      when nil then nil
      when Array then r.map { |one| response_from(one) }
      else response_from(r)
      end
    end

    def self.response_from(r)
      Response.new(status: r.fetch("status", 200), headers: r.fetch("headers", []),
                   body: r.key?("body_hex") ? Bytes.unhex(r["body_hex"]) : r["body"],
                   reads_body: r.fetch("reads_body", true), body_kind: r.fetch("body_kind", "array"),
                   response_finished: r.fetch("response_finished", false), protocol: r["protocol"],
                   early_hints: r["early_hints"], input_mode: r.fetch("input_mode", "read"),
                   raise_error: r.fetch("raise_error", false), write_errors: r.fetch("write_errors", false),
                   gate_hints: r.fetch("gate_hints", false), delay_ms: r.fetch("delay_ms", 0),
                   early_response: r.fetch("early_response", false))
    end

    def self.load_dir(dir)
      Dir.glob(File.join(dir, "**", "*.json")).sort.flat_map { |f| load_file(f) }
    end
  end
end
