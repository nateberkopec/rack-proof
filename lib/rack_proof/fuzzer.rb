# frozen_string_literal: true

require "json"
require "open3"
require "fileutils"
require_relative "bytes"
require_relative "scenario"

module RackProof
  # Coverage-guided fuzzer against the SanitizerCoverage-instrumented compiled
  # Lean oracle (`formal/.lake/build/bin/rackproof-oracle-cov`).
  #
  # Seeds from the existing `scenarios/` corpus, mutates raw HTTP/1.x byte
  # streams (including multi-request connections and optional Rack response
  # specs) to maximize CFG edge coverage across `formal/RackProof/HTTP/` and
  # `formal/RackProof/Rack/`, and minimizes + exports inputs that discover new
  # Lean oracle branches so they can be promoted into `scenarios/` or tested
  # directly against target servers.
  class Fuzzer
    # Persistent client for `rackproof-oracle-cov`.
    class CoverageOracle
      PROTOCOL = 1
      DEFAULT_PATH = File.expand_path("../../formal/.lake/build/bin/rackproof-oracle-cov", __dir__)

      class Error < StandardError; end

      EvalResult = Data.define(:verdict, :requirement, :new_edges, :new_symbols, :touched_count, :covered, :total)
      ProbeResult = Data.define(:hits_all, :hit_edges, :verdict, :requirement, :touched_count)
      ResponseResult = Data.define(:violations, :new_edges, :new_symbols, :touched_count, :covered, :total)

      def self.path
        ENV.fetch("RACK_PROOF_COV_ORACLE", DEFAULT_PATH)
      end

      def initialize(path: self.class.path)
        unless File.executable?(path)
          raise Error, "Coverage-instrumented Lean oracle not found at #{path}. " \
                       "Build it with `rake oracle:cov` (or `script/build-fuzz-oracle`), " \
                       "or set RACK_PROOF_COV_ORACLE."
        end
        @stdin, @stdout, @wait = Open3.popen2(path)
        @stdin.sync = true
        @stdin.set_encoding(Encoding::UTF_8)
        @stdout.set_encoding(Encoding::UTF_8)
        @next_id = 0
      end

      def stats
        reply = call("op" => "fuzz_stats")
        { covered: reply.fetch("covered"), total: reply.fetch("total") }
      end

      def reset!
        reply = call("op" => "fuzz_reset")
        { covered: reply.fetch("covered"), total: reply.fetch("total") }
      end

      def eval(input, respond: nil, commit: true)
        req = { "op" => "fuzz_eval", "input" => Bytes.hex(input), "commit" => commit }.merge(respond_args(respond))
        reply = call(req)
        EvalResult.new(
          verdict: reply.fetch("verdict").to_sym,
          requirement: reply["requirement"],
          new_edges: reply.fetch("new_edges"),
          new_symbols: reply.fetch("new_symbols"),
          touched_count: reply.fetch("touched_count"),
          covered: reply.fetch("covered"),
          total: reply.fetch("total")
        )
      end

      def probe(input, target_edges:, respond: nil)
        req = {
          "op" => "fuzz_probe",
          "input" => Bytes.hex(input),
          "target_edges" => target_edges
        }.merge(respond_args(respond))
        reply = call(req)
        ProbeResult.new(
          hits_all: reply.fetch("hits_all"),
          hit_edges: reply.fetch("hit_edges"),
          verdict: reply.fetch("verdict").to_sym,
          requirement: reply["requirement"],
          touched_count: reply.fetch("touched_count")
        )
      end

      def eval_response(request:, message:, respond: nil, own: false, closed: false, from: 0, to: 0, commit: true)
        req = {
          "op" => "fuzz_response",
          "request" => Bytes.hex(request),
          "message" => Bytes.hex(message),
          "own" => own,
          "closed" => closed,
          "from" => from,
          "until" => to,
          "commit" => commit
        }.merge(respond_args(respond))
        reply = call(req)
        ResponseResult.new(
          violations: reply.fetch("violations"),
          new_edges: reply.fetch("new_edges"),
          new_symbols: reply.fetch("new_symbols"),
          touched_count: reply.fetch("touched_count"),
          covered: reply.fetch("covered"),
          total: reply.fetch("total")
        )
      end

      def close
        @stdin.close unless @stdin.closed?
        @wait.value
      end

      private

      def respond_args(respond)
        return {} unless respond
        return { "respond" => respond.map { |one| respond_args(one).fetch("respond") } } if respond.is_a?(Array)

        {
          "respond" => {
            "status" => respond.status,
            "reads_body" => respond.reads_body,
            "body_kind" => respond.body_kind,
            "response_finished" => respond.response_finished,
            "raise_error" => respond.raise_error,
            "write_errors" => respond.write_errors,
            "input_mode" => respond.input_mode,
            "gate_hints" => respond.gate_hints,
            "early_response" => respond.early_response,
            "headers" => Response.wire_headers(respond.headers).map { |n, v| [Bytes.hex(n), Bytes.hex(v)] }
          }
            .merge(respond.protocol ? { "protocol" => Bytes.hex(respond.protocol) } : {})
            .merge(respond.body ? { "body" => Bytes.hex(respond.body) } : {})
            .merge(respond.early_hints ? { "early_hints" => respond.early_hints.map { |hs| Response.wire_headers(hs).map { |n, v| [Bytes.hex(n), Bytes.hex(v)] } } } : {})
        }
      end

      def call(request)
        id = (@next_id += 1)
        @stdin.puts(JSON.generate(request.merge("protocol" => PROTOCOL, "id" => id)))
        line = @stdout.gets
        raise Error, "coverage oracle exited unexpectedly" unless line

        reply = JSON.parse(line)
        raise Error, "coverage oracle error: #{reply["error"]}" if reply.key?("error")
        raise Error, "coverage oracle protocol #{reply["protocol"].inspect}, expected #{PROTOCOL}" unless reply["protocol"] == PROTOCOL
        raise Error, "coverage oracle answered #{reply["id"].inspect}, expected #{id}" unless reply["id"] == id

        reply
      end
    end

    CorpusEntry = Data.define(:id, :input, :respond, :weight)
    Discovery = Data.define(:id, :input, :original_size, :respond, :verdict, :requirement,
                            :new_edges, :new_symbols, :iteration)
    Summary = Data.define(:seed, :iterations, :seed_count, :baseline_covered, :final_covered,
                          :total_edges, :corpus_size, :discoveries, :elapsed_seconds)

    INTERESTING_BYTES = [0x00, 0x01, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x22, 0x23, 0x25, 0x2c,
                         0x2f, 0x3a, 0x3b, 0x3d, 0x3f, 0x40, 0x5b, 0x5c, 0x5d, 0x5f, 0x7f, 0x80, 0xff].freeze

    HTTP_TOKENS = [
      "GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE", "FOO",
      "HTTP/1.0", "HTTP/1.1", "HTTP/1.2", "HTTP/1.10", "HTTP/01.1", "HTTP/0.9", "HTTP/2.0", "http/1.1",
      "Host: example.com\r\n", "Host: example.com:abc\r\n", "Host: example.com:80:90\r\n",
      "Host: [::1]:8080\r\n", "Host: [v1.a+b]\r\n", "Host: :\r\n", "Host: \r\n",
      "Content-Length: 0\r\n", "Content-Length: 5\r\n", "Content-Length: 2abc\r\n",
      "Content-Length: 0, 5\r\n", "Content-Length: 18446744073709551621\r\n",
      "Transfer-Encoding: chunked\r\n", "Transfer-Encoding: gzip, chunked\r\n",
      "Transfer-Encoding: chunked, chunked\r\n", "Transfer-Encoding: chunked;a=\"x,y\"\r\n",
      "Transfer-Encoding: , chunked\r\n", "Transfer-Encoding: bogus, chunked\r\n",
      "Expect: 100-continue\r\n", "Expect: 100-CONTINUE\r\n", "Expect: other\r\n",
      "Connection: close\r\n", "Connection: keep-alive\r\n", "Connection: upgrade\r\n",
      "Upgrade: websocket\r\n", "TE: trailers\r\n", "Cookie: a=1\r\n", "Range: bytes=0-4\r\n",
      "If-None-Match: \"v1\"\r\n", "Content_Type: text/plain\r\n", "Content_Length: 0\r\n",
      "Transfer_Encoding: chunked\r\n", "X_Under: 1\r\n", "User-Agent: ua\r\n",
      "\r\n", "\n", "\r", "\r\n ", "\r\n\t", "\r\n\r\n",
      "0\r\n\r\n", "5\r\nhello\r\n0\r\n\r\n", "5;ext=\"v\"\r\nhello\r\n0\r\nX-Tr: 1\r\n\r\n",
      "http://example.com/", "http://user:pass@example.com/", "http://:80/", "*", "example.com:443",
      "%2F", "%2e%2e", "%00", "%zz", "#frag"
    ].map(&:b).freeze

    RESPONSE_STATUSES = [99, 100, 101, 103, 200, 204, 205, 206, 304, 400, 416, 500, 1000].freeze
    RESPONSE_BODY_KINDS = %w[
      array enumerable enumerable_no_close echo_input echo_input_no_close
      each_and_call each_and_call_no_close streaming streaming_no_close
      to_path hijack_full hijack_full_echo hijack_partial hijack_partial_nil
      hijack_partial_echo protocol_echo
      websocket_echo each_raises call_raises endless gated gated_stream
    ].freeze
    RESPONSE_INPUT_MODES = %w[read read_length gets each close gated_read].freeze
    RESPONSE_HEADERS = [
      ["content-type", "text/plain"],
      ["content-length", "2"],
      ["content-length", "10"],
      ["content-length", "2abc"],
      ["transfer-encoding", "chunked"],
      ["connection", "close"],
      ["etag", "\"v1\""],
      ["content-range", "bytes 0-1/5"],
      ["set-cookie", "a=1"],
      ["rack.internal", "x"],
      ["x-cgi-custom", "1"],
      ["bad name", "v"],
      ["x-bad", "a\r\nb"]
    ].freeze

    attr_reader :corpus, :discoveries

    def initialize(oracle:, seed: 20_261_202, minimize: true, mutate_respond: true,
                   max_input_bytes: 20_000, max_minimize_attempts: 120)
      @oracle = oracle
      @seed = Integer(seed)
      @random = Random.new(@seed)
      @minimize = minimize
      @mutate_respond = mutate_respond
      @max_input_bytes = max_input_bytes
      @max_minimize_attempts = max_minimize_attempts
      @corpus = []
      @discoveries = []
      @baseline_covered = 0
      @total_edges = 0
      @seed_count = 0
    end

    # Seed the coverage oracle and corpus queue from an array of Scenario objects
    # (typically `Scenario.load_dir("scenarios")`).
    def seed!(scenarios)
      @seed_count = scenarios.size
      scenarios.each do |s|
        s.inputs.each do |input|
          res = @oracle.eval(input, respond: s.respond, commit: true)
          @total_edges = res.total
          next if input.empty?

          weight = res.new_edges.empty? ? 1 : 3
          @corpus << CorpusEntry.new(id: s.id, input: input.b, respond: s.respond, weight: weight)
        end
      end
      # Warm any lazy one-time Lean closed-constant initialization checks so
      # fuzzing iterations only report genuine branch discoveries.
      @corpus.first(10).each do |entry|
        @oracle.eval(entry.input, respond: entry.respond, commit: true)
      end
      stats = @oracle.stats
      @baseline_covered = stats[:covered]
      @total_edges = stats[:total]
      if @corpus.empty?
        fallback = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".b
        @oracle.eval(fallback, commit: true)
        @corpus << CorpusEntry.new(id: "seed/default", input: fallback, respond: nil, weight: 1)
      end
      stats
    end

    # Run +iterations+ coverage-guided fuzzing iterations and return a Summary.
    def run(iterations: 1000)
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      if @corpus.empty?
        seed!([Scenario.new(id: "seed/default", input: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")])
      end

      iterations.times do |i|
        parent = pick_corpus_entry
        candidate_input, candidate_respond = mutate_entry(parent)
        res = @oracle.eval(candidate_input, respond: candidate_respond, commit: true)
        @total_edges = res.total
        next if res.new_edges.empty?

        # Confirm which newly discovered edges are deterministically reproducible
        # on a fresh probe (filtering out one-time Lean constant init guards).
        probe = @oracle.probe(candidate_input, target_edges: res.new_edges, respond: candidate_respond)
        stable_edges = probe.hit_edges
        next if stable_edges.empty?

        original_size = candidate_input.bytesize
        if @minimize
          minimized = minimize(candidate_input, target_edges: stable_edges, respond: candidate_respond)
          final_probe = @oracle.probe(minimized, target_edges: stable_edges, respond: candidate_respond)
        else
          minimized = candidate_input
          final_probe = probe
        end

        discovery_id = format("fuzz/%d/%04d", @seed, @discoveries.size + 1)
        @discoveries << Discovery.new(
          id: discovery_id,
          input: minimized,
          original_size: original_size,
          respond: candidate_respond,
          verdict: final_probe.verdict,
          requirement: final_probe.requirement,
          new_edges: stable_edges,
          new_symbols: res.new_symbols,
          iteration: i + 1
        )
        @corpus << CorpusEntry.new(id: discovery_id, input: minimized, respond: candidate_respond, weight: 5)
      end

      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      stats = @oracle.stats
      Summary.new(
        seed: @seed,
        iterations: iterations,
        seed_count: @seed_count,
        baseline_covered: @baseline_covered,
        final_covered: stats[:covered],
        total_edges: stats[:total],
        corpus_size: @corpus.size,
        discoveries: @discoveries.dup,
        elapsed_seconds: elapsed
      )
    end

    # Exact coverage-preserving minimizer: reduces +input+ while ensuring the
    # Lean oracle still hits every guard ID in +target_edges+.
    def minimize(input, target_edges:, respond: nil)
      return input if input.bytesize <= 1 || target_edges.empty?

      best = input.b
      attempts = 0
      try_candidate = lambda do |cand|
        return false if attempts >= @max_minimize_attempts
        return false if cand.empty? || cand.bytesize >= best.bytesize

        attempts += 1
        @oracle.probe(cand, target_edges: target_edges, respond: respond).hits_all
      end

      # Phase 1: Drop trailing body/continuations after head if not needed.
      head, sep, rest = best.partition("\r\n\r\n".b)
      if !sep.empty? && !rest.empty?
        head_only = head + sep
        best = head_only if try_candidate.call(head_only)
      end

      # Phase 2: Drop individual header lines while preserving target_edges.
      loop do
        reduced = false
        without_lines(best).each do |cand|
          next unless try_candidate.call(cand)

          best = cand
          reduced = true
          break
        end
        break unless reduced
      end

      # Phase 3: Binary-search slice deletion (ddmin-style).
      size = best.bytesize / 2
      while size >= 1 && attempts < @max_minimize_attempts
        pos = 0
        while pos + size <= best.bytesize && attempts < @max_minimize_attempts
          cand = best.byteslice(0, pos) + best.byteslice(pos + size..)
          if try_candidate.call(cand)
            best = cand
          else
            pos += size
          end
        end
        size /= 2
      end

      best
    end

    # Convert a Discovery into a Scenario suitable for running via Harness.
    def self.discovery_to_scenario(discovery)
      syms = discovery.new_symbols.first(3).join(", ")
      desc = "fuzz discovery (#{discovery.new_edges.size} new edges" \
             "#{syms.empty? ? "" : " in #{syms}"})"
      Scenario.new(
        id: discovery.id,
        input: discovery.input,
        expect: discovery.verdict,
        respond: discovery.respond,
        description: desc
      )
    end

    # Export discoveries to a deterministic scenario JSON file loadable by
    # `RackProof::Scenario.load_file`.
    def self.export_scenarios(discoveries, path)
      entries = discoveries.map { |d| discovery_to_json_hash(d) }
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, "#{JSON.pretty_generate("scenarios" => entries)}\n", encoding: "UTF-8")
      entries.size
    end

    def self.discovery_to_json_hash(discovery)
      syms = discovery.new_symbols.first(3).join(", ")
      desc = "fuzz discovery (#{discovery.new_edges.size} new edges" \
             "#{syms.empty? ? "" : " in #{syms}"})"
      h = {
        "id" => discovery.id,
        "description" => desc,
        "expect" => discovery.verdict.to_s
      }
      if printable_utf8?(discovery.input)
        h["input"] = discovery.input.dup.force_encoding(Encoding::UTF_8)
      else
        h["input_hex"] = Bytes.hex(discovery.input)
      end
      if discovery.respond
        h["respond"] = serialize_respond(discovery.respond)
      end
      h
    end

    def self.printable_utf8?(bytes)
      str = bytes.dup.force_encoding(Encoding::UTF_8)
      return false unless str.valid_encoding?

      bytes.each_byte.all? { |b| b == 9 || b == 10 || b == 13 || (b >= 32 && b < 127) }
    end

    def self.serialize_respond(respond)
      return respond.map { |r| serialize_respond(r) } if respond.is_a?(Array)

      out = { "status" => respond.status }
      out["headers"] = respond.headers.map { |n, v| [n.dup.force_encoding(Encoding::UTF_8), v.is_a?(Array) ? v.map { |x| x.dup.force_encoding(Encoding::UTF_8) } : v.dup.force_encoding(Encoding::UTF_8)] } unless respond.headers.empty?
      if respond.body
        if printable_utf8?(respond.body)
          out["body"] = respond.body.dup.force_encoding(Encoding::UTF_8)
        else
          out["body_hex"] = Bytes.hex(respond.body)
        end
      end
      out["reads_body"] = false unless respond.reads_body
      out["body_kind"] = respond.body_kind unless respond.body_kind == "array"
      out["response_finished"] = true if respond.response_finished
      out["raise_error"] = true if respond.raise_error
      out["write_errors"] = true if respond.write_errors
      out["input_mode"] = respond.input_mode unless respond.input_mode == "read"
      out["gate_hints"] = true if respond.gate_hints
      out["early_response"] = true if respond.early_response
      out["protocol"] = respond.protocol.dup.force_encoding(Encoding::UTF_8) if respond.protocol
      out["early_hints"] = respond.early_hints.map { |hs| hs.map { |n, v| [n.dup.force_encoding(Encoding::UTF_8), v.dup.force_encoding(Encoding::UTF_8)] } } if respond.early_hints
      out
    end

    private

    def pick_corpus_entry
      # Favor recently discovered and high-weight entries without starving seeds.
      if @random.rand < 0.35 && @discoveries.any?
        idx = @random.rand(@corpus.size)
        best = @corpus[idx]
        2.times do
          other = @corpus[@random.rand(@corpus.size)]
          best = other if other.weight > best.weight
        end
        best
      else
        @corpus[@random.rand(@corpus.size)]
      end
    end

    def mutate_entry(entry)
      bytes = entry.input.dup.b
      respond = entry.respond
      stacks = @random.rand(1..3)
      stacks.times do
        bytes = apply_byte_mutation(bytes)
        bytes = bytes.byteslice(0, @max_input_bytes) if bytes.bytesize > @max_input_bytes
      end
      if @mutate_respond && @random.rand < 0.18
        respond = mutate_respond_spec(respond)
      end
      [bytes, respond]
    end

    def apply_byte_mutation(bytes)
      return HTTP_TOKENS.sample(random: @random).dup.b if bytes.empty?

      case @random.rand(14)
      when 0 # bit flip
        pos = @random.rand(bytes.bytesize)
        bytes.setbyte(pos, bytes.getbyte(pos) ^ (1 << @random.rand(8)))
        bytes
      when 1 # interesting byte overwrite
        pos = @random.rand(bytes.bytesize)
        bytes.setbyte(pos, INTERESTING_BYTES.sample(random: @random))
        bytes
      when 2 # delete random slice
        len = @random.rand(1..[bytes.bytesize, 16].min)
        pos = @random.rand(0..bytes.bytesize - len)
        bytes.byteslice(0, pos) + bytes.byteslice(pos + len..)
      when 3 # insert HTTP dictionary token
        pos = @random.rand(0..bytes.bytesize)
        tok = HTTP_TOKENS.sample(random: @random)
        bytes.byteslice(0, pos) + tok + bytes.byteslice(pos..)
      when 4 # insert header line into head
        insert_header_line(bytes, HTTP_TOKENS.sample(random: @random))
      when 5 # flip case or swap hyphen/underscore
        mutate_casing_or_underscore(bytes)
      when 6 # duplicate a slice (triggers repeated headers/ports/delimiters)
        len = @random.rand(1..[bytes.bytesize, 32].min)
        pos = @random.rand(0..bytes.bytesize - len)
        slice = bytes.byteslice(pos, len)
        at = @random.rand(0..bytes.bytesize)
        bytes.byteslice(0, at) + slice + bytes.byteslice(at..)
      when 7 # splice two corpus inputs (creates multi-request / pipelined connections)
        other = @corpus[@random.rand(@corpus.size)].input
        if @random.rand < 0.5
          bytes + other
        else
          a = @random.rand(0..bytes.bytesize)
          b = @random.rand(0..other.bytesize)
          bytes.byteslice(0, a) + other.byteslice(b..)
        end
      when 8 # corrupt line endings (\r\n -> \n, \r, \r\n )
        replacement = ["\n", "\r", "\r\n ", "\r\n\t", "\r\n\r\n"].sample(random: @random).b
        bytes.sub("\r\n".b, replacement)
      when 9 # delete a header line
        lines = without_lines(bytes)
        lines.empty? ? bytes : lines.sample(random: @random)
      when 10 # overwrite with HTTP token at random position
        tok = HTTP_TOKENS.sample(random: @random)
        pos = @random.rand(0..bytes.bytesize)
        after = [pos + tok.bytesize, bytes.bytesize].min
        bytes.byteslice(0, pos) + tok + bytes.byteslice(after..)
      when 11 # insert random bytes
        pos = @random.rand(0..bytes.bytesize)
        extra = Array.new(@random.rand(1..4)) { @random.rand(256) }.pack("C*")
        bytes.byteslice(0, pos) + extra + bytes.byteslice(pos..)
      when 12 # prepend leading bytes or CRLF
        ["\r\n", "\n", " ", "x"].sample(random: @random).b + bytes
      else # repeat a byte run (can explore length limits / multi-digit boundaries)
        pos = @random.rand(bytes.bytesize)
        ch = bytes.byteslice(pos, 1)
        count = [1, 2, 4, 16, 65].sample(random: @random)
        bytes.byteslice(0, pos) + (ch * count) + bytes.byteslice(pos..)
      end
    end

    def insert_header_line(bytes, token)
      line = token.end_with?("\r\n".b) ? token : "#{token}\r\n".b
      idx = bytes.index("\r\n".b)
      return line + bytes unless idx

      insert_at = idx + 2
      bytes.byteslice(0, insert_at) + line + bytes.byteslice(insert_at..)
    end

    def mutate_casing_or_underscore(bytes)
      pos = @random.rand(bytes.bytesize)
      b = bytes.getbyte(pos)
      if b == 45 # '-' -> '_'
        bytes.setbyte(pos, 95)
      elsif b == 95 # '_' -> '-'
        bytes.setbyte(pos, 45)
      elsif b >= 65 && b <= 90 # 'A'..'Z' -> lowercase
        bytes.setbyte(pos, b + 32)
      elsif b >= 97 && b <= 122 # 'a'..'z' -> uppercase
        bytes.setbyte(pos, b - 32)
      else
        # Flip case across a short span.
        len = [bytes.bytesize - pos, 12].min
        len.times do |k|
          c = bytes.getbyte(pos + k)
          if c >= 97 && c <= 122
            bytes.setbyte(pos + k, c - 32)
          elsif c >= 65 && c <= 90
            bytes.setbyte(pos + k, c + 32)
          end
        end
      end
      bytes
    end

    def mutate_respond_spec(current)
      base = current.is_a?(Array) ? current.first : current
      base ||= Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "ok")
      case @random.rand(8)
      when 0 then nil
      when 1 then base.with(status: RESPONSE_STATUSES.sample(random: @random))
      when 2 then base.with(body_kind: RESPONSE_BODY_KINDS.sample(random: @random))
      when 3 then base.with(input_mode: RESPONSE_INPUT_MODES.sample(random: @random))
      when 4
        hdr = RESPONSE_HEADERS.sample(random: @random)
        base.with(headers: base.headers + [hdr])
      when 5
        base.with(
          reads_body: @random.rand < 0.5,
          response_finished: @random.rand < 0.5,
          raise_error: @random.rand < 0.3,
          early_response: @random.rand < 0.3
        )
      when 6
        base.with(
          early_hints: [[["link", "</a.css>; rel=preload"]]],
          gate_hints: @random.rand < 0.5
        )
      else
        # Multi-request response list (for cross-request rules like 200->206 / 200->304 / GET->HEAD).
        second = base.with(status: [200, 204, 206, 304].sample(random: @random))
        [base, second]
      end
    end

    def without_lines(input)
      head, separator, rest = input.partition("\r\n\r\n".b)
      return [] if separator.empty?

      lines = head.split("\r\n".b, -1)
      return [] if lines.length <= 1

      (1...lines.length).map { |i| (lines[0...i] + lines[i + 1..]).join("\r\n".b) + separator + rest }
    end
  end
end
