# frozen_string_literal: true

require_relative "rust_probe"

module RackProof
  module Adapters
    # Rust `hyper` HTTP/1.x server (backed by `httparse`), run as an HTTP-only
    # probe server.
    class Hyper < RustProbe
      def name = "hyper"
      def dynamic_port? = true
      def version = probe_version("hyper", "httparse")
    end

    register("hyper") { |_option| Hyper.new }
  end
end
