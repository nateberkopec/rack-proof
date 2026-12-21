# frozen_string_literal: true

require "fileutils"
require "open3"

module RackProof
  module Adapters
    # Both Rust probes build from a checked-in lockfile. Concurrent harness
    # workers share the resulting release binary.
    class RustProbe
      def scope = :http
      def env = {}

      def command(port:, rackup:)
        build_lock = File.expand_path("../../../tmp/probes/#{name}-probe.lock", __dir__)
        FileUtils.mkdir_p(File.dirname(build_lock))
        File.open(build_lock, File::RDWR | File::CREAT, 0o600) do |lock|
          lock.flock(File::LOCK_EX)
          manifest = File.join(probe_dir, "Cargo.toml")
          out, status = Open3.capture2e("cargo", "build", "--release", "--locked", "--manifest-path", manifest)
          raise "failed to build #{name} probe:\n#{out}" unless status.success?
        end
        [File.join(probe_dir, "target", "release", "rack-proof-#{name}-probe"), "--port", port.to_s]
      end

      private

      def probe_dir = File.expand_path("../../../probes/#{name}", __dir__)

      def crate_versions(server, parser)
        lock = File.read(File.join(probe_dir, "Cargo.lock"), encoding: "UTF-8")
        version = lock[/name = "#{server}"\nversion = "([^"]+)"/, 1]
        parser_version = lock[/name = "#{parser}"\nversion = "([^"]+)"/, 1]
        return version || "unknown" unless version && parser_version

        "#{version} (#{parser} #{parser_version})"
      end
    end
  end
end
