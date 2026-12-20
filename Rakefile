# frozen_string_literal: true

require "fileutils"
require "rake/testtask"

ORACLE = "formal/.lake/build/bin/rackproof-oracle"

desc "Build the Lean specification, proofs and oracle"
task :oracle do
  sh "cd formal && lake build"
end

desc "Build the SanitizerCoverage-instrumented Lean oracle for coverage-guided fuzzing"
task "oracle:cov" => :oracle do
  sh "script/build-fuzz-oracle"
end

desc "Run coverage-guided fuzzing against the compiled Lean oracle"
task fuzz: "oracle:cov" do
  args = ENV["FUZZ_ARGS"].to_s.split
  sh "bundle", "exec", "exe/rack-proof", "fuzz", *args
end

desc "Check that every proof is complete and uses only the standard axioms"
task proofs: :oracle do
  sh "script/check-proofs"
end

# Every test, in one process. `rake ci` runs the same tests faster.
Rake::TestTask.new(:test) do |t|
  t.libs << "lib" << "test"
  t.test_files = FileList["test/**/*_test.rb"]
  t.warning = false
end
task test: %i[oracle oracle:cov]

# The tests that start no server: the oracle, the harness, the audits and the
# documentation's structure. The Varar documentation and the conformance
# tests, which run servers, are left to CI and `rake ci`.
FAST_TESTS = (FileList["test/*_test.rb"] - %w[test/conformance_test.rb test/varar_test.rb]).freeze

def ruby_tests(files, env = {})
  [env, "ruby", "-Ilib", "-Itest", "-e", "ARGV.each { |f| require File.expand_path(f) }", *files]
end

# Run commands side by side, each with its output in tmp/logs/, and fail
# with the output of any that fails.
def side_by_side(commands)
  FileUtils.mkdir_p("tmp/logs")
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  running = commands.to_h do |name, command|
    log = "tmp/logs/#{name}.log"
    [Process.spawn(*command, out: log, err: %i[child out]), [name, log]]
  end
  failed = []
  until running.empty?
    pid, status = Process.wait2
    name, log = running.delete(pid)
    seconds = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    summary = File.readlines(log).grep(/\d+ runs, |axiom audit/).last&.strip
    puts format("%-12s %5.1fs  %s  %s", name, seconds, status.success? ? "ok    " : "FAILED", summary)
    failed << [name, log] unless status.success?
  end
  failed.each { |name, log| puts "\n---- #{name} ----", File.read(log) }
  abort "failed: #{failed.map(&:first).join(", ")}" unless failed.empty?
end

# The fast tests in two processes of about equal length.
FAST_HALVES = [%w[test/oracle_test.rb test/harness_test.rb test/varar_speedups_test.rb],
               FAST_TESTS - %w[test/oracle_test.rb test/harness_test.rb test/varar_speedups_test.rb]].freeze

desc "The quick local checks (the default): proofs and the tests that start no server"
task check: %i[oracle oracle:cov] do
  side_by_side("proofs" => ["script/check-proofs"],
               "fast tests" => ruby_tests(FAST_HALVES[0]), "fast tests 2" => ruby_tests(FAST_HALVES[1]))
end

desc "Everything CI runs, side by side: proofs, all tests and the documentation"
task ci: %i[oracle oracle:cov] do
  side_by_side(
    "proofs" => ["script/check-proofs"],
    "fast tests" => ruby_tests(FAST_TESTS),
    "docs" => ruby_tests(%w[test/varar_test.rb]),
    "conformance0" => ruby_tests(%w[test/conformance_test.rb], "CONFORMANCE_SHARD" => "0/2"),
    "conformance1" => ruby_tests(%w[test/conformance_test.rb], "CONFORMANCE_SHARD" => "1/2")
  )
end

RACK_SERVERS = %w[puma falcon pitchfork raptor].freeze
HTTP_SERVERS = %w[node go hyper nginx].freeze
SERVERS = (RACK_SERVERS + HTTP_SERVERS).freeze

desc "Fail unless the Rack servers under test are at their latest released versions"
task :latest do
  sh "bundle outdated #{RACK_SERVERS.join(" ")}"
end

namespace :docs do
  desc "Verify checked-in verbatim specs match docs/sources.json hashes and the pinned Rack gem"
  task :drift do
    $LOAD_PATH.unshift(File.expand_path("lib", __dir__))
    require "rack_proof"

    errors = RackProof::DocSources.verify_local(RackProof::ROOT)
    if errors.empty?
      count = RackProof::DocSources.load_manifest(RackProof::ROOT).fetch("documents").size
      puts "docs:drift ok (#{count} verbatim documents verified against docs/sources.json and pinned rack gem)"
    else
      warn "Verbatim spec drift detected:"
      errors.each { |e| warn "  - #{e}" }
      abort "docs:drift failed (#{errors.size} issue#{"s" unless errors.size == 1})"
    end
  end

  desc "Verify committed Rack SPEC.md matches the latest released Rack gem's SPEC.rdoc"
  task :rack_spec_latest do
    $LOAD_PATH.unshift(File.expand_path("lib", __dir__))
    require "rack_proof"

    errors = RackProof::DocSources.verify_rack_spec_latest(RackProof::ROOT)
    if errors.empty?
      puts "docs:rack_spec_latest ok (committed Rack SPEC.md matches latest released Rack gem)"
    else
      warn "Upstream Rack SPEC update detected:"
      errors.each { |e| warn "  - #{e}" }
      abort "docs:rack_spec_latest failed (#{errors.size} issue#{"s" unless errors.size == 1})"
    end
  end

  desc "Print specification scope coverage and open gap (partial/unmodeled) inventory"
  task scope: :oracle do
    $LOAD_PATH.unshift(File.expand_path("lib", __dir__))
    require "rack_proof"

    oracle = RackProof::Oracle.new
    begin
      result = RackProof::ScopeManifest.verify_all(RackProof::ROOT, oracle: oracle)
      abort "docs:scope failed:\n#{result[:errors].join("\n")}" unless result[:errors].empty?

      puts format("%-24s %9s %8s %9s %12s %10s %10s %10s %12s",
                  "Specification", "In-scope", "Partial", "Unmodeled", "Out-of-scope",
                  "In chars", "Part chars", "Unm chars", "Out chars")
      puts "-" * 114
      result[:documents].each do |path, s|
        puts format("%-24s %9d %8d %9d %12d %10d %10d %10d %12d",
                    path, s[:in_scope_sections], s[:partial_sections], s[:unmodeled_sections], s[:out_of_scope_sections],
                    s[:in_scope_chars], s[:partial_chars], s[:unmodeled_chars], s[:out_of_scope_chars])
      end
      puts "-" * 114
      puts format("%-24s %9d %8d %9d %12d %10d %10d %10d %12d",
                  "Total", result[:in_scope_sections], result[:partial_sections], result[:unmodeled_sections], result[:out_of_scope_sections],
                  result[:in_scope_chars], result[:partial_chars], result[:unmodeled_chars], result[:out_of_scope_chars])

      unless result[:partial_items].empty?
        puts "\nPartial sections (#{result[:partial_items].size}, #{result[:partial_chars]} chars):"
        result[:partial_items].each do |item|
          puts "  - #{item[:doc_path]} [#{item[:section]}] (#{item[:chars]}c): #{item[:rationale]}"
        end
      end

      unless result[:unmodeled_items].empty?
        puts "\nUnmodeled sections (#{result[:unmodeled_items].size}, #{result[:unmodeled_chars]} chars):"
        result[:unmodeled_items].each do |item|
          puts "  - #{item[:doc_path]} [#{item[:section]}] (#{item[:chars]}c): #{item[:rationale]}"
        end
      end
    ensure
      oracle.close
    end
  end

  desc "Verify checked-in verbatim specs against docs/sources.json, pinned Rack gem, and upstream rfc-editor.org"
  task "drift:upstream" do
    $LOAD_PATH.unshift(File.expand_path("lib", __dir__))
    require "rack_proof"

    errors = RackProof::DocSources.verify_upstream(RackProof::ROOT)
    if errors.empty?
      count = RackProof::DocSources.load_manifest(RackProof::ROOT).fetch("documents").size
      puts "docs:drift:upstream ok (#{count} verbatim documents verified against upstream sources)"
    else
      warn "Upstream verbatim spec drift detected:"
      errors.each { |e| warn "  - #{e}" }
      abort "docs:drift:upstream failed (#{errors.size} issue#{"s" unless errors.size == 1})"
    end
  end
end

# CI runs report:<server> for each server side by side, and then results,
# on every push to main (.github/workflows/results.yml).
SERVERS.each do |server|
  desc "Run conformance scenarios against #{server} and write tmp/reports/#{server}.json"
  task "report:#{server}" => :oracle do
    FileUtils.mkdir_p("tmp/reports")
    path = "tmp/reports/#{server}.json"
    cmd = %W[bundle exec exe/rack-proof run --server #{server} --seed 20261202 --count 600 --jobs 4 --no-shrink --format json]
    system(*cmd, out: path)
    status = $?.exitstatus
    unless [0, 1].include?(status) && File.exist?(path) && !File.empty?(path)
      abort "report:#{server} failed (exit #{status})"
    end
  end
end

desc "Run conformance scenarios against every target server and write reports to tmp/reports/"
task report: SERVERS.map { |server| "report:#{server}" }

namespace :audit do
  desc "Report (requirement, scenario) pairs where every server in tmp/reports/ fails (oracle audit)"
  task :unanimous do
    sh "ruby script/audit-unanimous"
  end

  desc "Measure line and semantic branch coverage of the compiled Lean oracle under AUTHORED + GENERATED scenarios"
  task oracle_coverage: :oracle do
    args = ENV["ORACLE_COVERAGE_ARGS"].to_s.split
    sh "ruby", "script/audit-oracle-coverage", *args
  end
end

namespace :site do
  desc "Build tmp/site/spec.html and tmp/site/oracle.html"
  task spec: :oracle do
    $LOAD_PATH.unshift(File.expand_path("lib", __dir__))
    require "rack_proof"

    ref = ENV["GITHUB_SHA"]
    ref = "main" if ref.nil? || ref.empty?
    spec_path = File.join(RackProof::ROOT, RackProof::SpecViewer::DEFAULT_OUT_REL)
    oracle_path = File.join(RackProof::ROOT, RackProof::OracleViewer::DEFAULT_OUT_REL)
    data = RackProof::SpecViewer.new(ref: ref).write(spec_path)
    RackProof::OracleViewer.new(ref: ref).write(oracle_path, data: data)
    stats = data[:stats]
    puts "site:spec wrote #{spec_path} and #{oracle_path} (#{stats[:rule_count]} requirements, #{stats[:document_count]} documents, " \
         "#{stats[:lean_symbol_count] - stats[:missing_lean_symbols].size}/#{stats[:lean_symbol_count]} Lean symbols" \
         "#{", #{stats[:server_count]} servers" if stats[:server_count].positive?})"
  end

  desc "Build tmp/site/oracle.html (standalone Lean 4 oracle explorer)"
  task oracle: :oracle do
    $LOAD_PATH.unshift(File.expand_path("lib", __dir__))
    require "rack_proof"

    ref = ENV["GITHUB_SHA"]
    ref = "main" if ref.nil? || ref.empty?
    oracle_path = File.join(RackProof::ROOT, RackProof::OracleViewer::DEFAULT_OUT_REL)
    data = RackProof::OracleViewer.new(ref: ref).write(oracle_path)
    stats = data[:stats]
    puts "site:oracle wrote #{oracle_path} (#{stats[:rule_count]} requirements, #{data[:oracle_presets].size} presets)"
  end
end

desc "Build tmp/site/ (RESULTS.md, results.json, index.html, spec.html, oracle.html, reports/) from tmp/reports/"
task :results do
  reports = SERVERS.map { |server| "tmp/reports/#{server}.json" }
  missing = reports.reject { |report| File.exist?(report) }
  abort "rake results needs #{missing.join(", ")}: run rake report first" unless missing.empty?

  FileUtils.rm_rf("tmp/site")
  FileUtils.mkdir_p("tmp/site/reports")
  reports.each { |report| FileUtils.cp(report, "tmp/site/reports/") }

  commit = ENV["GITHUB_SHA"]
  commit = `git rev-parse HEAD 2>/dev/null`.strip if commit.nil? || commit.empty?
  commit_args = commit.empty? ? [] : ["--commit", commit]
  base_cmd = ["bundle", "exec", "exe/rack-proof", "compare", "--reports", reports.join(","), *commit_args]

  md_body = IO.popen([*base_cmd, "--format", "markdown"], &:read)
  abort "rack-proof compare --format markdown failed" unless $?.success?

  header = <<~TEXT
    # Conformance results

    Results of Rack Proof #{File.read("lib/rack_proof/version.rb")[/"(.+)"/, 1]} for the servers it currently targets.
    CI publishes these results for every push to main, as the `results` artifact
    and GitHub Pages site of the "Conformance results" workflow;
    `rake report results` writes `tmp/site/` locally.

  TEXT
  File.write("tmp/site/RESULTS.md", header + md_body)

  json_out = IO.popen([*base_cmd, "--format", "json"], &:read)
  abort "rack-proof compare --format json failed" unless $?.success?
  File.write("tmp/site/results.json", json_out)

  html_out = IO.popen([*base_cmd, "--format", "html"], &:read)
  abort "rack-proof compare --format html failed" unless $?.success?
  File.write("tmp/site/index.html", html_out)

  Rake::Task["site:spec"].invoke
end

task default: :check
