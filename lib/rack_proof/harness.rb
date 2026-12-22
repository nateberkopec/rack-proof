# frozen_string_literal: true

require "fileutils"
require "json"
require "securerandom"
require_relative "client"
require_relative "checker"
require_relative "probe_app"

module RackProof
  # The outcome of one scenario against one server.
  #
  # +status+ is :pass, :fail or :unsupported. A scenario the oracle does not
  # cover is :unsupported and is never counted as a pass. +failures+ are
  # findings against mandatory requirements; +recommendations+ are findings
  # against "should"-level requirements and do not fail a scenario.
  Result = Data.define(:scenario, :verdict, :status, :failures, :recommendations) do
    def pass? = status == :pass
    def fail? = status == :fail
    def unsupported? = status == :unsupported
  end

  # Runs scenarios against a started server and collects results.
  class Harness
    Timeouts = Data.define(:accept, :reject, :quiet, :sync, :settle) do
      def initialize(accept: 5.0, reject: 2.0, quiet: 0.25, sync: 5.0, settle: 1.0) = super
    end

    attr_reader :oracle

    def initialize(oracle:, server:, timeouts: Timeouts.new, gap: 0.002)
      @oracle = oracle
      @server = server
      @timeouts = timeouts
      @gap = gap
      @offset = 0
      @mode = server.adapter.respond_to?(:scope) ? server.adapter.scope : :rack
    end

    def run(scenarios)
      scenarios.map do |scenario|
        result = run_one(scenario)
        yield result if block_given?
        result
      end
    end

    # Run +scenarios+ across several harnesses, each with a server of its
    # own, taking the next scenario as each becomes free. Most of a scenario's
    # time is spent waiting on the server, so this divides the time a run
    # takes. Results come back in the order of +scenarios+.
    def self.side_by_side(harnesses, scenarios)
      return harnesses.first.run(scenarios) if harnesses.length == 1

      queue = Queue.new
      scenarios.each_with_index { |scenario, i| queue << [scenario, i] }
      queue.close
      results = Array.new(scenarios.length)
      harnesses.map do |harness|
        Thread.new do
          while (item = queue.pop)
            results[item[1]] = harness.run_one(item[0])
          end
        end
      end.each(&:join)
      results
    end

    def run_one(scenario)
      return run_concurrent(scenario) if scenario.concurrent?

      verdict = @oracle.judge(scenario.input, respond: scenario.respond)
      if verdict.unsupported? || (@mode == :http && !scenario.http_compatible?)
        return Result.new(scenario: scenario, verdict: verdict, status: :unsupported,
                          failures: [], recommendations: [])
      end

      gate = gate_for(scenario.respond)
      @server.respond_with(scenario.respond, gate: gate)
      advance_offset_to_eof
      plan = scenario.steps || [Step.new(parts: scenario.chunks.map { |c| [c, @gap] }, wait_for_response: false)]
      exchange = Client.exchange(@server.host, @server.port, plan, expect: expectation(verdict, scenario.input),
                                 timeout: timeout_for(verdict), quiet: @timeouts.quiet,
                                 half_close: scenario.half_close, abort_after: scenario.abort_after,
                                 on_read: gate && gate_keeper(gate, scenario.respond, verdict),
                                 input_gate: gate)
      await_body_settled(scenario.respond) if exchange.aborted
      records = drain_observations(respond: scenario.respond, settle: !exchange.aborted)
      checker = Checker.new(method(:mandatory?), input: scenario.input, respond: scenario.respond,
                            judge_response: @oracle.method(:check_response),
                            mode: @mode, category_of: method(:category_of), oracle: @oracle)
      findings, unsupported = checker.check(verdict, exchange, records)
      if unsupported
        return Result.new(scenario: scenario, verdict: verdict, status: :unsupported, failures: [], recommendations: [])
      end

      failures, recommendations = findings.partition { |f| mandatory?(f.requirement) }
      Result.new(scenario: scenario, verdict: verdict, status: failures.empty? ? :pass : :fail,
                 failures: failures, recommendations: recommendations)
    ensure
      @server.respond_with(nil)
      FileUtils.rm_f([gate, "#{gate}.hints", "#{gate}.input", "#{gate}.input.ack"]) if gate
    end

    # What a client does on every read when the application waits at the
    # gate: once a complete 103 has arrived it creates +gate+.hints, and
    # once the first part of the content has, +gate+ itself. A server that
    # holds either back until the application has produced more never gets
    # the gate opened, and the application reports that its wait ran out.
    # Only what has arrived is looked at; whether the wait had to succeed is
    # the oracle's to say. +head+ says how the response is framed (see
    # ResponseParser.parse).
    def self.gate_keeper(gate, respond, head: false)
      first = Array(respond).find(&:gated?)&.first_part
      opened = {}
      release = ->(path) { opened[path] ||= File.write(path, "") }
      lambda do |raw|
        response, = ResponseParser.parse(raw, 0, head: head, closed: false)
        next unless response

        release.call("#{gate}.hints") if response.interim.any? { |i| i.status == 103 }
        next if response.status.nil? || response.body.empty?

        release.call(gate) if first.nil? || first.empty? || response.body.start_with?(first)
      end
    end

    # The environment key of the request header field that says which
    # connection of a scenario with several a request was sent on.
    CONNECTION_KEY = "HTTP_X_RACK_PROOF_CONNECTION"

    # The connection each record belongs to: the one whose token its
    # connection field carries. A record that names no connection is given to
    # the first, which then has an invocation nothing accounts for.
    def self.attribute(records, tokens)
      shares = tokens.map { [] }
      records.each do |record|
        parsed = JSON.parse(record)
        named = parsed.dig("env", CONNECTION_KEY)
        if named.nil? && (fields = parsed.dig("http", "fields"))
          pair = fields.find { |n, _| Bytes.unhex(n).downcase == "x-rack-proof-connection".b }
          named = pair&.last
        end
        shares[tokens.index(named && Bytes.unhex(named)) || 0] << record
      end
      shares
    end

    # Where a connection saw what belongs to another: for each connection,
    # [what holds it, the other connection's index] for every other
    # connection's token found in the octets it received or in the records of
    # its own requests. A token counts written out or in hexadecimal, as the
    # probe application reports values.
    def self.cross_talk(tokens, raws, shares)
      tokens.each_index.map do |i|
        held = { "the octets it received" => raws[i].b,
                 "what the application observed for it" => shares[i].join("\n").b }
        held.flat_map do |what, octets|
          tokens.each_index.reject { |j| j == i }
                .select { |j| octets.include?(tokens[j].b) || octets.include?(Bytes.hex(tokens[j]).b) }
                .map { |j| [what, j] }
        end
      end
    end

    private

    # A scenario with several connections open at once. Each is judged as if
    # it were alone, since what a connection carries decides what is
    # permitted on it; what one connection shows of another is reported under
    # the requirement the oracle names for it.
    def run_concurrent(scenario)
      inputs = scenario.inputs
      verdicts = inputs.map { |input| @oracle.judge(input, respond: scenario.respond) }
      if verdicts.any?(&:unsupported?) || (@mode == :http && !scenario.http_compatible?)
        return Result.new(scenario: scenario, verdict: verdicts.find(&:unsupported?) || verdicts.first,
                          status: :unsupported, failures: [], recommendations: [])
      end

      @server.respond_with(scenario.respond)
      advance_offset_to_eof
      bounds = [0, *scenario.splits, scenario.input.bytesize]
      exchanges = inputs.zip(verdicts).map do |input, verdict|
        # Every connection is split where the scenario says, as far as its
        # own input reaches.
        cuts = bounds.map { |b| [b, input.bytesize].min }.uniq
        parts = cuts.each_cons(2).map { |a, b| [input.byteslice(a, b - a), @gap] }
        Thread.new do
          Client.exchange(@server.host, @server.port, [Step.new(parts: parts, wait_for_response: false)],
                          expect: expectation(verdict, input), timeout: timeout_for(verdict), quiet: @timeouts.quiet)
        end
      end.map(&:value)
      tokens = scenario.tokens
      shares = Harness.attribute(drain_observations(respond: scenario.respond), tokens)
      findings = []
      unsupported = false
      inputs.each_index do |i|
        checker = Checker.new(method(:mandatory?), input: inputs[i], respond: scenario.respond,
                              judge_response: @oracle.method(:check_response),
                              mode: @mode, category_of: method(:category_of), oracle: @oracle)
        found, unknown = checker.check(verdicts[i], exchanges[i], shares[i])
        unsupported ||= unknown
        findings.concat(found.map { |f| f.with(message: "connection #{i + 1} of #{inputs.length}: #{f.message}") })
      end
      if unsupported
        return Result.new(scenario: scenario, verdict: verdicts.first, status: :unsupported, failures: [],
                          recommendations: [])
      end

      isolation = verdicts.first.raw.fetch("isolation")
      Harness.cross_talk(tokens, exchanges.map(&:raw), shares).each_with_index do |seen, i|
        seen.each do |what, j|
          findings << Finding.new(requirement: isolation,
                                  message: "connection #{i + 1} of #{inputs.length}: #{what} " \
                                           "#{what.start_with?("what") ? "holds" : "hold"} what connection #{j + 1} sent",
                                  expected: "nothing of another connection", observed: "\"#{tokens[j]}\"")
        end
      end
      failures, recommendations = findings.partition { |f| mandatory?(f.requirement) }
      Result.new(scenario: scenario, verdict: verdicts.first, status: failures.empty? ? :pass : :fail,
                 failures: failures, recommendations: recommendations)
    ensure
      @server.respond_with(nil)
    end

    # The file a gated response waits for, when the application is told to
    # wait at all. One gate serves the scenario.
    def gate_for(respond)
      return nil unless Array(respond).any?(&:gated?)

      File.join(File.dirname(@server.observation_log), "gate-#{SecureRandom.hex(8)}")
    end

    def gate_keeper(gate, respond, verdict)
      method = verdict.leaves.find(&:accept?)&.request&.method
      self.class.gate_keeper(gate, respond, head: { "HEAD" => true, "CONNECT" => :connect }.fetch(method, false))
    end

    def mandatory?(requirement_id)
      @oracle.requirements.fetch(requirement_id).level == :must
    end

    def category_of(requirement_id)
      @oracle.requirements.fetch(requirement_id).category
    end

    # How long to wait for a response: as long as the most patient permitted
    # outcome needs.
    def timeout_for(verdict)
      leaves = verdict.each_on_connection.to_a
      if leaves.any?(&:accept?) then @timeouts.accept
      elsif leaves.any?(&:reject?) then @timeouts.reject
      else @timeouts.quiet
      end
    end

    # What the client waits for: the most responses any path through the
    # verdict produces, whether each answers a HEAD request, and whether that
    # path ends with a required close. Purely a reading of the verdict tree.
    def expectation(verdict, input)
      # The most responses, and among those a path that ends with a required
      # close, so the client waits long enough to see it.
      best = paths(verdict, 0, input).max_by { |count, _, close| [count, close ? 1 : 0] } || [0, [], false]
      Client::Expectation.new(responses: best[0], head: best[1], close: best[2])
    end

    # [responses, head flags, ends with close] for every path.
    def paths(verdict, offset, input)
      case verdict.kind
      when :choice
        verdict.alternatives.flat_map { |a| paths(Oracle::Verdict.from(a.raw.merge("continuations" => verdict.raw.fetch("continuations", []))), offset, input) }
      when :discouraged
        paths(Oracle::Verdict.from(verdict.outcome.raw.merge("continuations" => verdict.raw.fetch("continuations", []))), offset, input)
      when :accept, :reject
        head = if verdict.accept?
                 { "HEAD" => true, "CONNECT" => :connect }.fetch(verdict.request.method, false)
               else
                 input.byteslice(offset..).to_s.start_with?("HEAD ")
               end
        after = verdict.after
        rest = if after&.kind == :next && (next_verdict = verdict.continuations[after.offset])
                 paths(next_verdict, offset + after.offset, input)
               else
                 [[0, [], after&.kind == :close]]
               end
        rest.map { |count, heads, close| [count + 1, [head, *heads], close] }
      else
        [[0, [], false]]
      end
    end

    # After the client has reset the connection, the server is still finding
    # out. Wait until the application's body reports that the server closed
    # it (and, where the application asked, that rack.response_finished ran),
    # or that the body ran to its end, so that what the server did with it
    # belongs to this scenario. A body that reports nothing is not waited for.
    def await_body_settled(respond)
      responses = Array(respond)
      return unless responses.any? { |r| r.body_kind != "array" && !r.body_kind.start_with?("hijack") }

      finished = responses.any?(&:response_finished)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + ProbeApp::EndlessBody::CAP + @timeouts.accept
      closed_at = nil
      loop do
        now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        facts = late_facts
        done = facts.fetch("body.calls", "").split(",").include?("close") || facts["body.exhausted"] == "true"
        closed_at ||= now if done
        return if done && (!finished || facts["response_finished.calls"] == "2")
        return if now > deadline || (closed_at && now > closed_at + @timeouts.quiet + 0.5)

        sleep 0.01
      end
    end

    # The facts reported late since the previous scenario, the last report
    # of each winning.
    def late_facts
      data = File.binread(@server.observation_log).byteslice(@offset..).to_s
      lines = data.byteslice(0, (data.rindex("\n") || -1) + 1).lines(chomp: true)
      lines.each_with_object({}) do |line, facts|
        record = JSON.parse(line)
        facts.merge!(record.fetch("facts").transform_values { |hex| Bytes.unhex(hex) }) if record.key?("late")
      end
    end

    def advance_offset_to_eof
      path = @server.observation_log
      @offset = File.size(path) if path && File.exist?(path)
    end

    # Everything the application logged since the previous scenario. A
    # well-formed marker request is sent first and awaited, so that an
    # invocation still in flight when the scenario's connection closed is
    # attributed to this scenario rather than the next. When a multi-threaded
    # server still has non-sync invocations in flight, keep draining until
    # in_flight reaches 0 (or the sync timeout expires).
    def drain_observations(respond: nil, settle: true)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @timeouts.sync
      collected = []
      loop do
        token = SecureRandom.hex(8)
        marker = "#{ProbeApp::SYNC_PREFIX}#{token}"
        sync = Step.new(parts: [["GET #{marker} HTTP/1.1\r\nHost: rack-proof\r\nConnection: close\r\n\r\n".b, 0]],
                        wait_for_response: false)
        Client.exchange(@server.host, @server.port, [sync],
                        expect: Client::Expectation.new(responses: 1, head: [false], close: false),
                        timeout: @timeouts.sync, quiet: 0)
        marker_line = nil
        loop do
          data = File.binread(@server.observation_log).byteslice(@offset..)
          lines = data.byteslice(0, (data.rindex("\n") || -1) + 1).lines(chomp: true)
          index = lines.index { |line| line.include?(marker.unpack1("H*")) }
          if index
            @offset += lines[0..index].sum { |line| line.bytesize + 1 }
            collected.concat(lines[0...index].reject { |line| sync_record?(line) })
            marker_line = lines[index]
            break
          end
          if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
            raise "the server stopped answering well-formed requests:\n#{@server.output}"
          end

          sleep 0.005
        end
        in_flight = JSON.parse(marker_line)["in_flight"].to_i
        break if in_flight.zero? || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

        sleep 0.005
      end
      await_late_facts(collected, respond, deadline) if settle && respond
      merge_late(collected)
    end

    # Post-response hooks (body.close, rack.response_finished, upgrade and hijack echo)
    # run after ProbeApp#call has returned and often after the server has
    # flushed the final response octets to the socket. Wait briefly for those
    # late records to land before closing the observation window, without
    # hanging indefinitely on a server that omits them.
    def await_late_facts(collected, respond, sync_deadline)
      return if late_settled?(collected, respond)

      settle_deadline = [sync_deadline, Process.clock_gettime(Process::CLOCK_MONOTONIC) + @timeouts.settle].min
      loop do
        data = File.binread(@server.observation_log).byteslice(@offset..).to_s
        complete = data.byteslice(0, (data.rindex("\n") || -1) + 1)
        unless complete.empty?
          @offset += complete.bytesize
          collected.concat(complete.lines(chomp: true).reject { |line| sync_record?(line) })
          return if late_settled?(collected, respond)
        end
        return if Process.clock_gettime(Process::CLOCK_MONOTONIC) > settle_deadline

        sleep 0.005
      end
    end

    def late_settled?(lines, respond)
      parsed = lines.map { |line| JSON.parse(line) }
      records = parsed.reject { |r| r.key?("late") }
      return true if records.empty?

      facts_by_id = records.to_h do |rec|
        [rec["id"], rec.fetch("facts", {}).transform_values { |hex| Bytes.unhex(hex) }]
      end
      parsed.each do |entry|
        next unless entry.key?("late")

        target = facts_by_id[entry["late"]] or next
        entry.fetch("facts", {}).each { |k, hex| target[k] = Bytes.unhex(hex) }
      end

      directives = respond.is_a?(Array) ? respond : [respond]
      records.each_with_index.all? do |rec, index|
        directive = directives.fetch([index, directives.length - 1].min)
        record_late_settled?(directive, facts_by_id.fetch(rec["id"]))
      end
    end

    def record_late_settled?(directive, facts)
      if ProbeApp.expects_body_close?(directive, facts)
        calls = facts.fetch("body.calls", "").split(",")
        return false unless calls.include?("close") || facts["body.exhausted"] == "true"
      end
      return false if ProbeApp.expects_protocol_echo?(directive, facts) && !facts.key?("protocol.echo")
      return false if ProbeApp.expects_hijack_echo?(directive, facts) && !facts.key?("hijack.echo")
      return false if ProbeApp.expects_response_finished?(facts) && facts["response_finished.calls"].to_i < 2

      true
    end

    # Fold the facts of late records (written when the server was done with a
    # body or called back) into the invocation record they belong to.
    def merge_late(lines)
      parsed = lines.map { |line| JSON.parse(line) }
      records = parsed.reject { |r| r.key?("late") }
      parsed.select { |r| r.key?("late") }.each do |late|
        record = records.find { |r| r["id"] == late["late"] } or next
        record["facts"] = record.fetch("facts", {}).merge(late.fetch("facts"))
      end
      records.map { |r| JSON.generate(r) }
    end

    def sync_record?(line)
      parsed = JSON.parse(line)
      path = parsed.dig("env", "PATH_INFO") || parsed.dig("http", "target")
      path && Bytes.unhex(path).start_with?(ProbeApp::SYNC_PREFIX)
    end
  end
end
