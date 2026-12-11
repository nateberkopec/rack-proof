# frozen_string_literal: true

require "fileutils"
require "open3"

module RackProof
  module Adapters
    # Go standard library `net/http` server, run as an HTTP-only probe server.
    class Go
      PROBE_DIR = File.expand_path("../../../probes/go", __dir__)
      BINARY = File.expand_path("../../../tmp/probes/go-probe", __dir__)
      LOCK = File.expand_path("../../../tmp/probes/go-probe.lock", __dir__)

      def name = "go"
      def scope = :http
      def env = {}
      def dynamic_port? = true

      def version
        @version ||= begin
          out, status = Open3.capture2("go", "version")
          if status.success? && (match = out.match(/go(\d+\.\d+(?:\.\d+)?)/))
            match[1]
          else
            "unknown"
          end
        end
      end

      def command(port:, rackup:)
        _ = rackup
        ensure_built
        [BINARY, "-port", port.to_s]
      end

      private

      def ensure_built
        FileUtils.mkdir_p(File.dirname(BINARY))
        File.open(LOCK, File::RDWR | File::CREAT, 0o600) do |lock|
          lock.flock(File::LOCK_EX)
          out, status = Open3.capture2e("go", "build", "-o", BINARY, ".", chdir: PROBE_DIR)
          raise "failed to build Go probe:\n#{out}" unless status.success?
        end
      end
    end

    register("go") { |_option| Go.new }
  end
end
