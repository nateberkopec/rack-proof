# frozen_string_literal: true

require "rbconfig"

module RackProof
  # Adapters know how to start a server. They never decide correctness.
  #
  # An adapter responds to +name+, +command(port:, rackup:)+ (an argv array)
  # and +env+ (extra environment variables). Adding a server means adding an
  # adapter; neither the specification nor the server changes.
  module Adapters
    class UnknownServer < StandardError; end

    REGISTRY = {}

    def self.register(name, &factory)
      REGISTRY[name] = factory
    end

    # Look up an adapter by a spec such as "puma" or "toy:drop-query".
    def self.fetch(spec)
      name, option = spec.to_s.split(":", 2)
      factory = REGISTRY[name] or
        raise UnknownServer, "unknown server #{name.inspect} (known: #{REGISTRY.keys.sort.join(", ")})"
      factory.call(option)
    end

    def self.names = REGISTRY.keys.sort
  end
end

require_relative "adapters/puma"
require_relative "adapters/falcon"
require_relative "adapters/pitchfork"
require_relative "adapters/raptor"
require_relative "adapters/node"
require_relative "adapters/go"
require_relative "adapters/hyper"
require_relative "adapters/nginx"
require_relative "adapters/verilith"
require_relative "adapters/toy"
