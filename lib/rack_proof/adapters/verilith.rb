require_relative "rust_probe"

module RackProof
  module Adapters
    class Verilith < RustProbe
      def name = "verilith"
      def dynamic_port? = false
      def version = probe_version("verilith-server", "verilith-http")
    end

    register("verilith") { |_option| Verilith.new }
  end
end
