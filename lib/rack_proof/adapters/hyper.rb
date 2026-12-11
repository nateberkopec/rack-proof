# frozen_string_literal: true

require "fileutils"
require "open3"

module RackProof
  module Adapters
    # Rust `hyper` HTTP/1.x server (backed by `httparse`), run as an HTTP-only
    # probe server.
    class Hyper
      PROBE_DIR = File.expand_path("../../../probes/hyper", __dir__)
      MANIFEST = File.join(PROBE_DIR, "Cargo.toml")
      LOCKFILE = File.join(PROBE_DIR, "Cargo.lock")
      BINARY = File.join(PROBE_DIR, "target", "release", "rack-proof-hyper-probe")
      BUILD_LOCK = File.expand_path("../../../tmp/probes/hyper-probe.lock", __dir__)

      def name = "hyper"
      def scope = :http
      def env = {}
      def dynamic_port? = true

      def version
        @version ||= begin
          ensure_built unless File.exist?(LOCKFILE)
          lock = File.exist?(LOCKFILE) ? File.read(LOCKFILE, encoding: "UTF-8") : ""
          hyper_v = lock[/name = "hyper"\nversion = "([^"]+)"/, 1]
          httparse_v = lock[/name = "httparse"\nversion = "([^"]+)"/, 1]
          if hyper_v && httparse_v
            "#{hyper_v} (httparse #{httparse_v})"
          else
            hyper_v || "unknown"
          end
        end
      end

      def command(port:, rackup:)
        _ = rackup
        ensure_built
        [BINARY, "--port", port.to_s]
      end

      private

      def ensure_built
        FileUtils.mkdir_p(File.dirname(BUILD_LOCK))
        File.open(BUILD_LOCK, File::RDWR | File::CREAT, 0o600) do |lock|
          lock.flock(File::LOCK_EX)
          out, status = Open3.capture2e("cargo", "build", "--release", "--locked", "--manifest-path", MANIFEST)
          raise "failed to build Hyper probe:\n#{out}" unless status.success?
        end
      end
    end

    register("hyper") { |_option| Hyper.new }
  end
end
