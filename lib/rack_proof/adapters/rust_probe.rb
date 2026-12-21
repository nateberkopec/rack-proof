require "fileutils"
require "open3"

module RackProof
  module Adapters
    class RustProbe
      def scope = :http
      def env = {}

      def command(port:, rackup:)
        ensure_built
        [File.join(probe_dir, "target", "release", "rack-proof-#{name}-probe"), "--port", port.to_s]
      end

      private

      def probe_dir = File.expand_path("../../../probes/#{name}", __dir__)

      def probe_version(server, parser)
        @version ||= begin
          lock = File.read(File.join(probe_dir, "Cargo.lock"), encoding: "UTF-8")
          version = lock[/name = "#{Regexp.escape(server)}"\nversion = "([^"]+)"/, 1]
          parser_version = lock[/name = "#{Regexp.escape(parser)}"\nversion = "([^"]+)"/, 1]
          if version && parser_version
            "#{version} (#{parser} #{parser_version})"
          else
            version || "unknown"
          end
        end
      end

      def ensure_built
        build_lock = File.expand_path("../../../tmp/probes/#{name}-probe.lock", __dir__)
        FileUtils.mkdir_p(File.dirname(build_lock))
        File.open(build_lock, File::RDWR | File::CREAT, 0o600) do |lock|
          lock.flock(File::LOCK_EX)
          manifest = File.join(probe_dir, "Cargo.toml")
          out, status = Open3.capture2e("cargo", "build", "--release", "--locked", "--manifest-path", manifest)
          raise "failed to build #{name.capitalize} probe:\n#{out}" unless status.success?
        end
      end
    end
  end
end
