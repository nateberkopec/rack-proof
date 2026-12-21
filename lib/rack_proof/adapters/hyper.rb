# frozen_string_literal: true

require_relative "rust_probe"

module RackProof
  module Adapters
    class Hyper < RustProbe
      def name = "hyper"
      def dynamic_port? = true
      def version = @version ||= crate_versions("hyper", "httparse")
    end

    register("hyper") { |_option| Hyper.new }
  end
end
