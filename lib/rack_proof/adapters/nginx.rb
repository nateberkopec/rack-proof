# frozen_string_literal: true

require "fileutils"
require "open3"

module RackProof
  module Adapters
    # Upstream NGINX HTTP/1.x server with a minimal custom C content handler
    # module (`ngx_http_rack_proof_module`), run as an HTTP-only probe server.
    class Nginx
      PROBE_DIR = File.expand_path("../../../probes/nginx", __dir__)
      BUILD_SCRIPT = File.join(PROBE_DIR, "build.sh")
      RUN_SCRIPT = File.join(PROBE_DIR, "run.sh")
      BINARY = File.expand_path("../../../tmp/probes/nginx-probe", __dir__)
      LOCK = File.expand_path("../../../tmp/probes/nginx-probe.lock", __dir__)

      def name = "nginx"
      def scope = :http
      def env = {}
      def dynamic_port? = false

      def version
        @version ||= begin
          ensure_built
          out, status = Open3.capture2e(BINARY, "-v")
          if status.success? && (match = out.match(%r{nginx/(\d+\.\d+\.\d+)}))
            match[1]
          else
            "unknown"
          end
        end
      end

      def command(port:, rackup:)
        _ = rackup
        ensure_built
        [RUN_SCRIPT, "--binary", BINARY, "--port", port.to_s]
      end

      private

      def ensure_built
        FileUtils.mkdir_p(File.dirname(BINARY))
        File.open(LOCK, File::RDWR | File::CREAT, 0o600) do |lock|
          lock.flock(File::LOCK_EX)
          out, status = Open3.capture2e(BUILD_SCRIPT, BINARY)
          raise "failed to build Nginx probe:\n#{out}" unless status.success?
        end
      end
    end

    register("nginx") { |_option| Nginx.new }
  end
end
