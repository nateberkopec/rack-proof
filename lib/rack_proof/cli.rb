# frozen_string_literal: true

require "optparse"
require_relative "../rack_proof"

module RackProof
  # The `rack-proof` command.
  class CLI
    USAGE = <<~TEXT
      Usage: rack-proof <command> [options]

      Commands:
        run            run conformance scenarios against a server
        compare        compare several servers on the same scenarios
        fuzz           coverage-guided fuzzing against the compiled Lean oracle
        judge          print the oracle's verdict for one input
        requirements   list the requirements the oracle can cite
        servers        list the servers that can be tested

      Run `rack-proof <command> --help` for a command's options.
    TEXT

    def initialize(argv, out: $stdout, err: $stderr)
      @argv = argv.dup
      @out = out
      @err = err
    end

    # Returns the process exit status: 0 on success, 1 when a run has
    # failures outside its baseline, 2 on a usage or setup error.
    def run
      case (command = @argv.shift)
      when "run" then run_scenarios
      when "compare" then compare
      when "fuzz" then fuzz
      when "judge" then judge
      when "requirements" then requirements
      when "servers" then servers
      when nil, "-h", "--help", "help"
        @out.puts USAGE
        0
      else
        @err.puts "rack-proof: unknown command #{command.inspect}", USAGE
        2
      end
    rescue OptionParser::ParseError, Oracle::Error, Fuzzer::CoverageOracle::Error, Adapters::UnknownServer, Server::StartError, ArgumentError => e
      @err.puts "rack-proof: #{e.message}"
      2
    end

    private

    def run_scenarios
      options = { server: "puma", count: 300, scenarios: File.join(ROOT, "scenarios"), authored: true,
                  grammar: true, response_matrix: true, generated: true, format: "text", shrink: true, quiet: 0.25 }
      OptionParser.new do |o|
        o.banner = "Usage: rack-proof run [options]"
        o.on("--server NAME", "server to test (default: puma; see `rack-proof servers`)") { |v| options[:server] = v }
        o.on("--seed N", Integer, "seed for generated scenarios (default: random, printed)") { |v| options[:seed] = v }
        o.on("--count N", Integer, "number of generated scenarios (default: 300)") { |v| options[:count] = v }
        o.on("--scenarios DIR", "directory of hand-authored scenarios") { |v| options[:scenarios] = v }
        o.on("--[no-]authored", "run hand-authored scenarios (default: yes)") { |v| options[:authored] = v }
        o.on("--[no-]grammar", "run ABNF grammar-derived negative and boundary scenarios (default: yes)") { |v| options[:grammar] = v }
        o.on("--[no-]response-matrix", "run deterministic pairwise response-framing matrix (default: yes)") { |v| options[:response_matrix] = v }
        o.on("--[no-]generated", "run generated scenarios (default: yes)") { |v| options[:generated] = v }
        o.on("--input-hex HEX", "run only this input, given as hexadecimal octets") { |v| options[:input] = Bytes.unhex(v) }
        o.on("--splits A,B", Array, "with --input-hex: offsets at which to split the writes") { |v| options[:splits] = v.map(&:to_i) }
        o.on("--connections N", Integer, "with --input-hex: connections open at once, each with its token for {conn}") { |v| options[:connections] = v }
        o.on("--baseline FILE", "known failures; only failures not listed fail the run") { |v| options[:baseline] = v }
        o.on("--update-baseline", "write the failures of this run to the baseline file") { options[:update_baseline] = true }
        o.on("--format FORMAT", %w[text json], "report format: text or json (default: text)") { |v| options[:format] = v }
        o.on("--[no-]shrink", "minimize failing inputs (default: yes)") { |v| options[:shrink] = v }
        o.on("--quiet-period SECONDS", Float, "how long to watch for an invocation that must not happen (default: 0.25)") { |v| options[:quiet] = v }
        o.on("--jobs N", Integer, "servers to run side by side, each taking a share of the scenarios (default: 1)") { |v| options[:jobs] = v }
      end.parse!(@argv)
      raise ArgumentError, "--update-baseline needs --baseline FILE" if options[:update_baseline] && !options[:baseline]

      seed = options[:seed] || Random.new_seed % 1_000_000_000
      scenarios = collect_scenarios(options, seed)
      oracle = Oracle.new
      servers = []
      begin
        adapter = Adapters.fetch(options[:server])
        [options.fetch(:jobs, 1), 1].max.times { servers << Server.new(adapter).start }
        harnesses = servers.map do |server|
          Harness.new(oracle: oracle, server: server, timeouts: Harness::Timeouts.new(quiet: options[:quiet]))
        end
        harness = harnesses.first
        results = Harness.side_by_side(harnesses, scenarios)
        baseline = options[:baseline] && !options[:update_baseline] ? Baseline.load(options[:baseline]) : nil
        scope = adapter.respond_to?(:scope) ? adapter.scope : :rack
        report = Report.new(results: results, requirements: oracle.requirements, server: options[:server],
                            server_version: adapter.version,
                            seed: options[:generated] && !options[:input] ? seed : nil, baseline: baseline,
                            scope: scope)
        if options[:update_baseline]
          count = Baseline.write(options[:baseline], server: options[:server], results: results)
          @err.puts "rack-proof: recorded #{count} known failure#{"s" unless count == 1} in #{options[:baseline]}"
          report = Report.new(results: results, requirements: oracle.requirements, server: options[:server],
                              server_version: adapter.version,
                              seed: report.seed, baseline: Baseline.load(options[:baseline]),
                              scope: scope)
        end
        shrunk = {}
        if options[:shrink] && options[:format] == "text"
          shrinker = Shrinker.new(harness)
          report.failures_by_requirement.each { |_, group| shrunk[group.first] = shrinker.shrink(group.first) }
        end
        @out.puts(options[:format] == "json" ? report.to_json : report.to_text(shrunk: shrunk))
        report.pass? ? 0 : 1
      ensure
        servers.each(&:stop)
        oracle.close
      end
    end

    def compare
      options = { servers: %w[puma falcon pitchfork raptor], seed: 20_261_202, count: 600,
                  scenarios: File.join(ROOT, "scenarios"), authored: true, grammar: true,
                  response_matrix: true, generated: true,
                  format: "markdown", commit: nil }
      OptionParser.new do |o|
        o.banner = "Usage: rack-proof compare [options]"
        o.on("--servers A,B", Array, "servers to compare (default: puma,falcon,pitchfork,raptor)") { |v| options[:servers] = v }
        o.on("--seed N", Integer, "seed for generated scenarios (default: 20261202)") { |v| options[:seed] = v }
        o.on("--count N", Integer, "number of generated scenarios (default: 600)") { |v| options[:count] = v }
        o.on("--jobs N", Integer, "instances of each server to run side by side (default: 1)") { |v| options[:jobs] = v }
        o.on("--reports A,B", Array, "compare the JSON reports of earlier runs (`run --format json`) instead") { |v| options[:reports] = v }
        o.on("--format FORMAT", %w[markdown json html], "output format: markdown, json, or html (default: markdown)") { |v| options[:format] = v }
        o.on("--commit SHA", "git commit SHA to record in json and html outputs") { |v| options[:commit] = v }
      end.parse!(@argv)
      summaries, failing_maps, recommendation_maps, unsupported_maps, seed =
        if options[:reports]
          reports = options[:reports].map { |path| JSON.parse(File.read(path, encoding: "UTF-8")) }
          [reports.map { |r| r.fetch("summary") },
           reports.map { |r| Report.failing_scenarios_by_requirement(r) },
           reports.map { |r| Report.recommendation_scenarios_by_requirement(r) },
           reports.map { |r| Report.unsupported_scenarios(r) },
           reports.first["seed"]]
        else
          reports = reports_of(options)
          [reports.map(&:summary),
           reports.map(&:failing_scenarios_by_requirement),
           reports.map(&:recommendation_scenarios_by_requirement),
           reports.map(&:unsupported_scenarios),
           options[:seed]]
        end
      scopes = summaries.map { |s| s["scope"] }
      categories = summaries.each_with_object({}) do |s, map|
        (s["violated"] || {}).each { |id, info| map[id] ||= info["category"] }
      end
      unanimous = (Report.unanimous_requirements(failing_maps, scopes: scopes, unsupported_scenarios: unsupported_maps,
                                                               categories: categories) +
                   Report.unanimous_requirements(recommendation_maps, scopes: scopes,
                                                                      unsupported_scenarios: unsupported_maps,
                                                                      categories: categories)).uniq.sort
      versions = summaries.to_h { |s| [s["server"], s["server_version"] || Adapters.fetch(s["server"]).version] }
      output =
        case options[:format]
        when "json" then Report.comparison_json(summaries, versions: versions, seed: seed, commit: options[:commit])
        when "html" then Report.comparison_html(summaries, versions: versions, seed: seed, commit: options[:commit], unanimous: unanimous)
        else Report.comparison(summaries, versions: versions, seed: seed, commit: options[:commit])
        end
      @out.puts output
      0
    end

    def reports_of(options)
      scenarios = collect_scenarios(options, options[:seed])
      oracle = Oracle.new
      options[:servers].map do |spec|
        adapter = Adapters.fetch(spec)
        servers = Array.new([options.fetch(:jobs, 1), 1].max) { Server.new(adapter).start }
        begin
          results = Harness.side_by_side(servers.map { |s| Harness.new(oracle: oracle, server: s) }, scenarios)
          scope = adapter.respond_to?(:scope) ? adapter.scope : :rack
          Report.new(results: results, requirements: oracle.requirements, server: spec,
                     server_version: adapter.version, scope: scope)
        ensure
          servers.each(&:stop)
        end
      end
    ensure
      oracle&.close
    end

    def collect_scenarios(options, seed)
      return [Scenario.new(id: "command-line", input: options[:input], splits: options[:splits] || [],
                           connections: options[:connections] || 1)] if options[:input]

      scenarios = []
      scenarios.concat(Scenario.load_dir(options[:scenarios])) if options[:authored]
      scenarios.concat(Grammar.scenarios) if options[:grammar]
      scenarios.concat(Generator.adversarial_response_matrix) if options[:response_matrix]
      scenarios.concat(Generator.new(seed: seed).take(options[:count])) if options[:generated]
      scenarios
    end

    def judge
      input = nil
      OptionParser.new do |o|
        o.banner = "Usage: rack-proof judge --input-hex HEX | --input STRING\n" \
                   "With neither option, the input is read from standard input."
        o.on("--input-hex HEX", "the input as hexadecimal octets") { |v| input = Bytes.unhex(v) }
        o.on("--input STRING", "the input as text; \\r, \\n, \\t and \\xNN are understood") { |v| input = unescape(v) }
      end.parse!(@argv)
      input ||= $stdin.binmode.read
      oracle = Oracle.new
      @out.puts JSON.pretty_generate(oracle.judge(input).raw.except("protocol", "id"))
      0
    ensure
      oracle&.close
    end

    def unescape(text)
      text.b.gsub(/\\(r|n|t|\\|x\h\h)/n) do
        case (escape = Regexp.last_match(1))
        when "r" then "\r"
        when "n" then "\n"
        when "t" then "\t"
        when "\\" then "\\"
        else [escape[1..]].pack("H2")
        end
      end
    end

    def requirements
      oracle = Oracle.new
      oracle.requirements.each_value do |r|
        @out.puts "#{r.id} [#{r.category}, #{r.level}]", "  #{r.source}", "  #{r.text}", ""
      end
      0
    ensure
      oracle&.close
    end

    def servers
      @out.puts "puma       unmodified Puma (threaded, native parser)"
      @out.puts "falcon     unmodified Falcon (fiber-based, asynchronous)"
      @out.puts "pitchfork  unmodified Pitchfork (prefork)"
      @out.puts "raptor     unmodified Raptor (threaded, native parser)"
      @out.puts "node       Node.js http module (llhttp, HTTP-only)"
      @out.puts "go         Go net/http (HTTP-only)"
      @out.puts "hyper      Rust hyper (httparse, HTTP-only)"
      @out.puts "nginx      NGINX (HTTP-only)"
      @out.puts "verilith   Rust verilith-server (verilith-http, HTTP-only)"
      @out.puts "toy        a small server used to test the suite itself"
      ToyServer::MUTATIONS.each { |name, text| @out.puts format("  toy:%-24s %s", name, text) }
      0
    end

    def fuzz
      options = { iterations: 1000, scenarios: File.join(ROOT, "scenarios"), export: nil,
                  server: nil, minimize: true, mutate_respond: true, format: "text", quiet: 0.25 }
      OptionParser.new do |o|
        o.banner = "Usage: rack-proof fuzz [options]"
        o.on("--iterations N", Integer, "number of fuzzing iterations (default: 1000)") { |v| options[:iterations] = v }
        o.on("--seed N", Integer, "seed for deterministic fuzzing (default: random, printed)") { |v| options[:seed] = v }
        o.on("--scenarios DIR", "seed corpus directory (default: scenarios/)") { |v| options[:scenarios] = v }
        o.on("--export FILE", "write minimized discoveries as a scenario JSON file") { |v| options[:export] = v }
        o.on("--server NAME", "also test discovered inputs directly against this server") { |v| options[:server] = v }
        o.on("--[no-]minimize", "minimize inputs that discover new Lean branches (default: yes)") { |v| options[:minimize] = v }
        o.on("--[no-]respond-mutations", "also mutate Rack response specs (default: yes)") { |v| options[:mutate_respond] = v }
        o.on("--format FORMAT", %w[text json], "output format: text or json (default: text)") { |v| options[:format] = v }
      end.parse!(@argv)

      seed = options[:seed] || Random.new_seed % 1_000_000_000
      seeds = Scenario.load_dir(options[:scenarios])
      cov_oracle = Fuzzer::CoverageOracle.new
      summary = begin
        fuzzer = Fuzzer.new(
          oracle: cov_oracle,
          seed: seed,
          minimize: options[:minimize],
          mutate_respond: options[:mutate_respond]
        )
        fuzzer.seed!(seeds)
        fuzzer.run(iterations: options[:iterations])
      ensure
        cov_oracle.close
      end

      if options[:export]
        Fuzzer.export_scenarios(summary.discoveries, options[:export])
      end

      server_exit = 0
      server_report_text = nil
      if options[:server] && summary.discoveries.any?
        discovered_scenarios = summary.discoveries.map { |d| Fuzzer.discovery_to_scenario(d) }
        oracle = Oracle.new
        adapter = Adapters.fetch(options[:server])
        server = Server.new(adapter).start
        begin
          harness = Harness.new(oracle: oracle, server: server, timeouts: Harness::Timeouts.new(quiet: options[:quiet]))
          results = discovered_scenarios.map { |s| harness.run_one(s) }
          scope = adapter.respond_to?(:scope) ? adapter.scope : :rack
          report = Report.new(results: results, requirements: oracle.requirements, server: options[:server],
                              server_version: adapter.version, seed: seed, scope: scope)
          server_report_text = report.to_text
          server_exit = report.pass? ? 0 : 1
        ensure
          server.stop
          oracle.close
        end
      end

      if options[:format] == "json"
        payload = {
          "seed" => summary.seed,
          "iterations" => summary.iterations,
          "seed_count" => summary.seed_count,
          "baseline_covered" => summary.baseline_covered,
          "final_covered" => summary.final_covered,
          "total_edges" => summary.total_edges,
          "new_edges_total" => summary.final_covered - summary.baseline_covered,
          "corpus_size" => summary.corpus_size,
          "elapsed_seconds" => summary.elapsed_seconds.round(3),
          "exported_to" => options[:export],
          "discoveries" => summary.discoveries.map do |d|
            {
              "id" => d.id,
              "iteration" => d.iteration,
              "verdict" => d.verdict.to_s,
              "requirement" => d.requirement,
              "bytes" => d.input.bytesize,
              "original_bytes" => d.original_size,
              "new_edges" => d.new_edges,
              "new_symbols" => d.new_symbols,
              "input_hex" => Bytes.hex(d.input)
            }
          end
        }
        @out.puts JSON.pretty_generate(payload)
      else
        gained = summary.final_covered - summary.baseline_covered
        rate = summary.elapsed_seconds.positive? ? (summary.iterations / summary.elapsed_seconds).round : 0
        @out.puts "Rack Proof coverage-guided fuzzing (seed #{summary.seed})"
        @out.puts "  seeds:       #{summary.seed_count} scenarios (baseline: #{summary.baseline_covered}/#{summary.total_edges} Lean CFG edges)"
        @out.puts "  iterations:  #{summary.iterations} in #{format("%.2fs", summary.elapsed_seconds)} (#{rate} exec/s)"
        @out.puts "  coverage:    #{summary.final_covered}/#{summary.total_edges} edges (+#{gained} new across #{summary.discoveries.size} discoveries)"
        @out.puts "  exported:    #{summary.discoveries.size} scenarios -> #{options[:export]}" if options[:export]
        summary.discoveries.each do |d|
          syms = d.new_symbols.first(4).join(", ")
          @out.puts "  - #{d.id} [iter #{d.iteration}] #{d.verdict}#{d.requirement ? " (#{d.requirement})" : ""} " \
                    "+#{d.new_edges.size} edges (#{d.original_size}B -> #{d.input.bytesize}B) #{syms}"
        end
        @out.puts "\n#{server_report_text}" if server_report_text
      end

      server_exit
    end
  end
end
