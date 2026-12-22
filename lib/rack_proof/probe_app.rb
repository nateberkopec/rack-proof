# frozen_string_literal: true

require "digest/sha1"
require "json"
require "securerandom"
require "tempfile"

module RackProof
  # The controlled Rack application the server under test is asked to run.
  #
  # It records what it observes for every invocation — the string-valued
  # entries of the Rack environment and the whole request body, hex-encoded so
  # that nothing is lost — in a line appended to the file named by
  # RACK_PROOF_LOG. The record is also its default response body. The file
  # lets the harness tell "the application was not invoked" from "the response
  # did not arrive", and covers responses that carry no body. The record is
  # written only after the body has been read in full, so a request whose body
  # never completes leaves no record.
  #
  # If the file named by RACK_PROOF_RESPOND exists, it holds the response to
  # return instead: {"status", "headers": [[hex name, hex value]], "body": hex
  # or null, "reads_body": bool}. Repeated header names become an Array value,
  # as the Rack specification provides for several field lines.
  #
  # This file depends only on the standard library so that any server can load
  # it. The server needs no modification.
  class ProbeApp
    SYNC_PREFIX = "/__rack_proof__/"

    # Body kinds whose returned body object responds to #close.
    CLOSABLE_BODY_KINDS = %w[
      enumerable echo_input each_and_call streaming to_path to_path_raises
      gated gated_stream each_raises call_raises close_raises endless
    ].freeze

    # Body kinds whose returned body object intentionally does not respond to #close.
    NON_CLOSABLE_BODY_KINDS = %w[
      enumerable_no_close echo_input_no_close each_and_call_no_close streaming_no_close
    ].freeze

    # Body kinds that hijack the connection of a client offering an upgrade
    # and talk both ways on it.
    HIJACK_ECHO_KINDS = %w[hijack_full_echo hijack_partial_echo].freeze

    # Whether an invocation with directive +respond+ and primary +facts+
    # returned a body that responds to close.
    def self.expects_body_close?(respond, facts)
      return false unless respond
      return false if respond.raise_error
      return false if facts["hijack"] == "full" || facts["hijack"] == "partial"
      return true if facts["protocol"] == "offered"

      CLOSABLE_BODY_KINDS.include?(respond.body_kind)
    end

    # Whether an upgrade body whose call(stream) ran is expected to record
    # protocol.echo once its echo completes.
    def self.expects_protocol_echo?(respond, facts)
      return false unless respond && facts["protocol"] == "offered"
      return false unless %w[protocol_echo websocket_echo].include?(respond.body_kind)

      facts.fetch("body.calls", "").split(",").include?("call")
    end

    # Whether a hijacking application that talks both ways took over the
    # connection, and so is expected to record hijack.echo.
    def self.expects_hijack_echo?(respond, facts)
      return false unless respond && HIJACK_ECHO_KINDS.include?(respond.body_kind)

      %w[full partial].include?(facts["hijack"])
    end

    # Whether the probe registered rack.response_finished callbacks for this
    # invocation (excluding full hijack, where the app takes over the socket).
    def self.expects_response_finished?(facts)
      facts.key?("response_finished.calls") && facts["hijack"] != "full"
    end

    # Base instrumentation for probe response bodies. Intentionally does NOT
    # define #close so non-closable bodies (e.g. Enumerator / Proc) are never
    # masked by inheriting #close from test instrumentation. Bodies that should
    # respond to #close include ClosableBody explicitly.
    class RecordingBody
      def initialize(content, late)
        @content = content
        @late = late
        @calls = []
      end

      # A server that calls close on a body without one still fails, as it
      # would with a Proc, but the call is reported. respond_to?(:close)
      # stays false.
      def method_missing(name, ...)
        record("close") if name == :close
        super
      end

      private

      # Every call is reported, so one made after close is seen too; the
      # last report wins.
      def record(call)
        @calls << call
        @late.call("body.calls" => @calls.join(","))
      end
    end

    # Mixin for RecordingBody subclasses that respond to #close.
    module ClosableBody
      def close
        record("close")
      end
    end

    # An Enumerable Body (each and close, no to_ary).
    class EnumerableBody < RecordingBody
      include ClosableBody

      def each
        record("each")
        yield @content unless @content.empty?
      end
    end

    # An Enumerable Body that responds to each, without defining close.
    class EnumerableNoCloseBody < RecordingBody
      def each
        record("each")
        yield @content unless @content.empty?
      end
    end

    # An Enumerable Body that lazily reads rack.input during each, after
    # app.call has returned, without defining close.
    class EchoInputNoCloseBody < RecordingBody
      def initialize(input, late)
        super("".b, late)
        @input = input
      end

      def each
        record("each")
        @input.each { |chunk| yield chunk } if @input
      end
    end

    # The same, responding to close.
    class EchoInputBody < EchoInputNoCloseBody
      include ClosableBody
    end

    # An Enumerable Body that keeps yielding for longer than a client that
    # goes away waits: small parts with short pauses, up to CAP seconds. It
    # reports whether each ran to that end (body.exhausted "true") or was cut
    # short, as a server does that notices the client is gone ("false").
    class EndlessBody < RecordingBody
      include ClosableBody

      CAP = 1.5
      PART = "#{"x" * 1023}\n".b.freeze
      PAUSE = 0.005

      def each
        record("each")
        @late.call("body.exhausted" => "false")
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + CAP
        while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
          yield PART
          sleep PAUSE
        end
        @late.call("body.exhausted" => "true")
      end
    end

    # A body that responds to both each and call, without defining close: the
    # server must use each.
    class EachAndCallNoCloseBody < EnumerableNoCloseBody
      def call(stream)
        record("call")
        stream.write(@content)
        stream.close
      end
    end

    # The same, responding to close.
    class EachAndCallBody < EachAndCallNoCloseBody
      include ClosableBody
    end

    STREAM_METHODS = %w[<< close close_read close_write closed? flush read write].freeze

    # A Streaming Body with call(stream) alone, as a Proc has: no each and no
    # close.
    class StreamingNoCloseBody < RecordingBody
      def call(*args)
        record("call")
        stream = args.first
        @late.call("call.args" => args.length.to_s,
                   "stream.responds" => STREAM_METHODS.select { |m| stream.respond_to?(m) }.join(","))
        # Half with <<, half with write: both must reach the client.
        half = @content.bytesize / 2
        stream << @content.byteslice(0, half) if half.positive?
        stream.write(@content.byteslice(half..)) unless @content.byteslice(half..).empty?
        stream.close
      end
    end

    # The same, responding to close.
    class StreamingBody < StreamingNoCloseBody
      include ClosableBody
    end

    # A Streaming Body for an upgraded protocol (rack.protocol): reads 4
    # octets ("ping") from the bidirectional stream, replies "pong", and
    # reports whether it received what the client sent after 101.
    class ProtocolEchoBody < RecordingBody
      include ClosableBody

      def call(*args)
        record("call")
        stream = args.first
        @late.call("call.args" => args.length.to_s,
                   "stream.responds" => STREAM_METHODS.select { |m| stream.respond_to?(m) }.join(","))
        received = String.new(encoding: Encoding::BINARY)
        if stream.respond_to?(:read)
          while received.bytesize < 4
            chunk = stream.read(4 - received.bytesize)
            break if chunk.nil? || chunk.empty?

            received << chunk.b
          end
        end
        stream.write("pong".b)
        stream.flush if stream.respond_to?(:flush)
        stream.close if stream.respond_to?(:close)
        @late.call("protocol.echo" => (received == "ping".b ? "ok" : "got:#{received.inspect}"))
      rescue StandardError => e
        @late.call("protocol.echo" => "raised #{e.class}")
      end
    end

    # A Streaming Body for an RFC 6455 WebSocket upgrade: reads one masked
    # client text frame from the bidirectional stream, writes back an unmasked
    # server text frame with the same payload, and reports whether it received
    # the expected text message.
    class WebSocketEchoBody < RecordingBody
      include ClosableBody

      GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

      def self.accept_key(key)
        [Digest::SHA1.digest("#{key}#{GUID}")].pack("m0")
      end

      def call(*args)
        record("call")
        stream = args.first
        @late.call("call.args" => args.length.to_s,
                   "stream.responds" => STREAM_METHODS.select { |m| stream.respond_to?(m) }.join(","))
        header = read_exact(stream, 2)
        unless header&.bytesize == 2
          @late.call("protocol.echo" => "short-header:#{header.inspect}")
          stream.close if stream.respond_to?(:close)
          return
        end
        b0, b1 = header.bytes
        opcode = b0 & 0x0f
        masked = (b1 & 0x80) != 0
        len = b1 & 0x7f
        mask = masked ? read_exact(stream, 4) : nil
        payload = read_exact(stream, len)
        if opcode != 1 || !masked || mask&.bytesize != 4 || payload&.bytesize != len
          @late.call("protocol.echo" => "bad-frame:op=#{opcode},masked=#{masked},len=#{len},got=#{payload&.bytesize}")
          stream.close if stream.respond_to?(:close)
          return
        end
        mask_bytes = mask.bytes
        unmasked = payload.bytes.each_with_index.map { |b, i| b ^ mask_bytes[i % 4] }.pack("C*")
        stream.write([0x81, unmasked.bytesize].pack("CC") + unmasked)
        stream.flush if stream.respond_to?(:flush)
        stream.close if stream.respond_to?(:close)
        @late.call("protocol.echo" => (unmasked == "Hello World".b ? "ok" : "got:#{unmasked.inspect}"))
      rescue StandardError => e
        @late.call("protocol.echo" => "raised #{e.class}")
      end

      private

      def read_exact(stream, count)
        return "".b if count.zero?
        return nil unless stream.respond_to?(:read)

        buf = String.new(encoding: Encoding::BINARY)
        while buf.bytesize < count
          chunk = stream.read(count - buf.bytesize)
          break if chunk.nil? || chunk.empty?

          buf << chunk.b
        end
        buf
      end
    end

    # Where a gated response waits, with output produced and more to come,
    # for the client to have received what was produced: the harness's
    # client creates the file at +path+ when it has. A server that holds
    # output back until there is more never lets the client see it, and the
    # wait runs out.
    class Gate
      TIMEOUT = 1.0

      def initialize(path, suffix = "")
        @path = path && "#{path}#{suffix}"
      end

      # "released", "timeout", or "no-gate" when the harness named no file.
      def wait
        return "no-gate" unless @path

        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + TIMEOUT
        until File.exist?(@path)
          return "timeout" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

          sleep 0.005
        end
        "released"
      end
    end

    # An Enumerable Body that yields the first half of its content, waits at
    # the gate, and yields the rest.
    class GatedBody < RecordingBody
      include ClosableBody

      def initialize(content, late, gate)
        super(content, late)
        @gate = gate
      end

      def each
        record("each")
        half = (@content.bytesize + 1) / 2
        return if half.zero?

        yield @content.byteslice(0, half)
        @late.call("body.gate" => @gate.wait)
        yield @content.byteslice(half..) unless @content.byteslice(half..).empty?
      end
    end

    # A Streaming Body that writes the first half of its content and
    # flushes, waits at the gate, and writes the rest. The stream is to
    # behave like an IO, and what is written to an IO may sit in a buffer
    # until it is flushed: flushing is the application's part.
    class GatedStreamBody < RecordingBody
      include ClosableBody

      def initialize(content, late, gate)
        super(content, late)
        @gate = gate
      end

      def call(*args)
        record("call")
        stream = args.first
        @late.call("call.args" => args.length.to_s,
                   "stream.responds" => STREAM_METHODS.select { |m| stream.respond_to?(m) }.join(","))
        half = (@content.bytesize + 1) / 2
        unless half.zero?
          stream.write(@content.byteslice(0, half))
          stream.flush
          @late.call("body.gate" => @gate.wait)
          stream << @content.byteslice(half..) unless @content.byteslice(half..).empty?
        end
        stream.close
      end
    end

    # An Enumerable Body whose each yields its content and then raises, as a
    # body does whose source fails part of the way through.
    class EachRaisesBody < RecordingBody
      include ClosableBody

      def each
        record("each")
        yield @content unless @content.empty?
        raise "rack-proof probe body error"
      end
    end

    # A Streaming Body whose call writes its content and then raises.
    class CallRaisesBody < RecordingBody
      include ClosableBody

      def call(*args)
        record("call")
        stream = args.first
        @late.call("call.args" => args.length.to_s,
                   "stream.responds" => STREAM_METHODS.select { |m| stream.respond_to?(m) }.join(","))
        stream.write(@content) unless @content.empty?
        stream.flush if stream.respond_to?(:flush)
        raise "rack-proof probe body error"
      end
    end

    # An Enumerable Body that yields its complete content and raises in close.
    class CloseRaisesBody < RecordingBody
      include ClosableBody

      def each
        record("each")
        yield @content unless @content.empty?
      end

      def close
        super
        raise "rack-proof probe body close error"
      end
    end

    # A body responding to each, close, and to_path (pointing to a real file
    # with the response content). The server may read via to_path or each,
    # and must still call close.
    class ToPathBody < EnumerableBody
      def initialize(content, late)
        super
        @file = Tempfile.new("rack-proof-body", binmode: true)
        @file.write(content)
        @file.flush
        @path = @file.path
      end

      def to_path
        record("to_path")
        @path
      end

      def close
        super
      ensure
        @file&.close!
        @file = nil
      end
    end

    # A body responding to each, close, and to_path where to_path raises.
    # A server that uses to_path must still close the body and answer 5xx (or
    # leave the response incomplete if the head was already sent); a server
    # that ignores to_path and uses each delivers the normal content.
    class ToPathRaisesBody < EnumerableBody
      def to_path
        record("to_path")
        raise "rack-proof probe to_path error"
      end
    end

    # A Streaming Body for an upgraded protocol (rack.protocol) whose call
    # writes its content (if any) and then raises after 101 Switching Protocols.
    class ProtocolRaisesBody < RecordingBody
      include ClosableBody

      def call(*args)
        record("call")
        stream = args.first
        @late.call("call.args" => args.length.to_s,
                   "stream.responds" => STREAM_METHODS.select { |m| stream.respond_to?(m) }.join(","))
        stream.write(@content) unless @content.empty?
        stream.flush if stream.respond_to?(:flush)
        raise "rack-proof probe protocol upgrade error"
      end
    end

    # Decode hex-encoded [name, value] pairs from a directive into a Rack
    # headers Hash, shared across response headers and rack.early_hints.
    # +value+ may be a hex String (producing a String, or an Array if the name
    # repeats) or an Array of hex Strings (explicitly producing a Rack Array
    # header value, including 0- and 1-element Arrays).
    def self.build_headers(fields)
      headers = {}
      fields.each do |name, value|
        name = [name].pack("H*")
        decoded = value.is_a?(Array) ? value.map { |v| [v].pack("H*") } : [value].pack("H*")
        headers[name] = headers.key?(name) ? Array(headers[name]) + Array(decoded) : decoded
      end
      headers
    end

    # The octets a hijacking application writes itself: a whole response.
    def self.hijack_octets(status, headers, content)
      lines = headers.map { |name, value| "#{name}: #{value}\r\n" }.join
      "HTTP/1.1 #{status} Hijacked\r\n#{lines}content-length: #{content.bytesize}\r\nconnection: close\r\n\r\n".b + content.b
    end

    # The head a hijacking application that talks both ways writes itself.
    def self.hijack_echo_head(headers)
      lines = headers.map { |name, value| "#{name}: #{value}\r\n" }.join
      "HTTP/1.1 101 Switching Protocols\r\n#{lines}\r\n".b
    end

    def initialize(log_path = ENV.fetch("RACK_PROOF_LOG"), respond_path = ENV["RACK_PROOF_RESPOND"])
      @log_path = log_path
      @respond_path = respond_path
      @in_flight = 0
      @in_flight_mutex = Mutex.new
    end

    def call(env)
      if env["PATH_INFO"].to_s.start_with?(SYNC_PREFIX)
        return handle_sync(env)
      end

      @in_flight_mutex.synchronize { @in_flight += 1 }
      begin
        call_scenario(env)
      ensure
        @in_flight_mutex.synchronize { @in_flight -= 1 }
      end
    end

    private

    def handle_sync(env)
      in_flight = @in_flight_mutex.synchronize { @in_flight }
      observed = env.each_with_object({}) do |(key, value), out|
        out[key] = value.b.unpack1("H*") if key.is_a?(String) && value.is_a?(String)
      end
      record = JSON.generate("id" => SecureRandom.hex(8), "env" => observed, "body" => "",
                             "facts" => {}, "in_flight" => in_flight)
      File.open(@log_path, File::WRONLY | File::APPEND | File::CREAT) { |f| f.syswrite("#{record}\n") }
      [200, { "content-type" => "application/json", "content-length" => record.bytesize.to_s }, [record]]
    end

    def call_scenario(env)
      directive = load_directive(env)
      id = SecureRandom.hex(8)
      # Facts known only later (how the server used the body, whether it
      # called back) go into a late record the harness merges by id.
      late = ->(more) { append("late" => id, "facts" => more.transform_values { |v| v.b.unpack1("H*") }) }
      facts = facts_before(env)
      kind = directive&.fetch("body_kind", "array") || "array"
      hijack = case kind
               when "hijack_full", "hijack_full_raises" then env["rack.hijack"].respond_to?(:call)
               when "hijack_partial", "hijack_partial_nil", "hijack_partial_raises" then !!env["rack.hijack?"]
               when "hijack_full_echo" then upgrade_offered?(env) && env["rack.hijack"].respond_to?(:call)
               when "hijack_partial_echo" then upgrade_offered?(env) && !!env["rack.hijack?"]
               else false
               end
      if kind.start_with?("hijack")
        hijack_label = kind.start_with?("hijack_full") ? "full" : "partial"
        facts["hijack"] = hijack ? hijack_label : "unsupported"
      end
      protocol = directive && directive["protocol"] && [directive["protocol"]].pack("H*")
      offered = protocol && Array(env["rack.protocol"]).any? { |p| p.to_s.casecmp?(protocol) }
      facts["protocol"] = offered ? "offered" : "not-offered" if protocol
      if (directive&.fetch("response_finished", false) || kind == "response_finished_raises") &&
         (finished = env["rack.response_finished"]).is_a?(Array)
        calls = []
        # Offered: the fact says no call yet until the server calls back.
        facts["response_finished.calls"] = "0"
        %w[first second].each do |label|
          finished << lambda do |*args|
            err = args.length >= 4 ? args[3] : :missing
            err_kind = case err
                       when nil then "nil"
                       when Exception then "exception"
                       else err.class.name
                       end
            calls << { label: label, arity: args.length, err: err_kind }
            update = {
              "response_finished.calls" => calls.length.to_s,
              "response_finished.args" => calls.map { |c| c[:arity] }.join(","),
              "response_finished.error" => calls.map { |c| c[:err] }.join(",")
            }
            update["response_finished.order"] = calls.map { |c| c[:label] }.join(",") if calls.length >= 2
            late.call(update)
            if kind == "response_finished_raises" && label == "second"
              raise RuntimeError, "rack-proof probe response_finished error"
            end
          end
        end
      end
      if directive&.fetch("write_errors", false) && (errors = env["rack.errors"])
        facts["rack.errors.write"] = probe_errors_write(errors)
      end
      reads = !(directive && !directive["reads_body"])
      input_mode = directive&.fetch("input_mode", "read") || "read"
      body = read_body(env["rack.input"], input_mode, reads, facts, gate: directive && directive["gate"])
      # The environment as it stands once the body has been read: a server
      # that adds trailer fields to it while the body is read is caught.
      observed = env.each_with_object({}) do |(key, value), out|
        out[key] = value.b.unpack1("H*") if key.is_a?(String) && value.is_a?(String)
      end
      record = JSON.generate("id" => id, "env" => observed, "body" => body.b.unpack1("H*"),
                             "facts" => facts.transform_values { |v| v.b.unpack1("H*") })
      File.open(@log_path, File::WRONLY | File::APPEND | File::CREAT) { |f| f.syswrite("#{record}\n") }
      return [200, { "content-type" => "application/json", "content-length" => record.bytesize.to_s }, [record]] unless directive

      raise RuntimeError, "rack-proof probe error" if directive["raise_error"]

      # Hold the invocation, so that those on other connections overlap it.
      sleep(directive["delay_ms"] / 1000.0) if directive["delay_ms"].to_i.positive?

      # Early hints go through the server, one call per field list, before
      # the response (Rack SPEC, rack.early_hints).
      if (hints = directive["early_hints"]) && env["rack.early_hints"].respond_to?(:call)
        hints.each do |fields|
          env["rack.early_hints"].call(ProbeApp.build_headers(fields))
        end
        # The hints have been handed to the server: wait for the client to
        # have them before producing the response.
        late.call("early_hints.gate" => Gate.new(directive["gate"], ".hints").wait) if directive["gate_hints"] && !hints.empty?
      end
      raise RuntimeError, "rack-proof probe error after early_hints" if kind == "early_hints_raises"
      headers = ProbeApp.build_headers(directive.fetch("headers"))
      content = directive["body"] ? [directive["body"]].pack("H*") : record
      status = directive.fetch("status")
      if hijack && (kind == "hijack_full" || kind == "hijack_full_raises")
        io = env["rack.hijack"].call
        late.call("hijack.io" => io.is_a?(IO).to_s)
        io.write(ProbeApp.hijack_octets(status, headers, content))
        io.flush if io.respond_to?(:flush)
        io.close
        raise RuntimeError, "rack-proof probe error after full hijack" if kind == "hijack_full_raises"

        return [status, {}, []]
      end
      raise RuntimeError, "rack-proof probe error after full hijack" if kind == "hijack_full_raises"
      if hijack && kind == "hijack_full_echo"
        io = env["rack.hijack"].call
        late.call("hijack.io" => io.is_a?(IO).to_s)
        io.write(ProbeApp.hijack_echo_head(headers))
        io.flush if io.respond_to?(:flush)
        echo_back(io, content, late)
        return [status, {}, []]
      end
      if hijack && kind == "hijack_partial_echo"
        headers["rack.hijack"] = lambda do |stream|
          late.call("hijack.stream.responds" => STREAM_METHODS.select { |m| stream.respond_to?(m) }.join(","))
          echo_back(stream, content, late)
        end
        return [101, headers, EnumerableBody.new("the body a server must ignore".b, late)]
      end
      if hijack && (kind == "hijack_partial" || kind == "hijack_partial_nil" || kind == "hijack_partial_raises")
        headers["rack.hijack"] = lambda do |io|
          late.call("hijack.stream.responds" => STREAM_METHODS.select { |m| io.respond_to?(m) }.join(","))
          io.write(content) unless content.empty?
          io.flush if io.respond_to?(:flush)
          raise RuntimeError, "rack-proof probe error in partial hijack" if kind == "hijack_partial_raises"

          io.close
        end
        ignored_body = kind == "hijack_partial_nil" ? nil : EnumerableBody.new("the body a server must ignore".b, late)
        return [status, headers, ignored_body]
      end
      if offered
        headers["rack.protocol"] = protocol
        if kind == "websocket_echo"
          key = env["HTTP_SEC_WEBSOCKET_KEY"]
          headers["sec-websocket-accept"] = WebSocketEchoBody.accept_key(key) if key
          upgrade_body = WebSocketEchoBody.new(content, late)
        elsif kind == "protocol_echo"
          upgrade_body = ProtocolEchoBody.new(content, late)
        elsif kind == "protocol_upgrade_raises"
          upgrade_body = ProtocolRaisesBody.new(content, late)
        else
          upgrade_body = StreamingBody.new("".b, late)
        end
        return [status, headers, upgrade_body]
      end
      body = case kind
             when "enumerable" then EnumerableBody.new(content, late)
             when "enumerable_no_close" then EnumerableNoCloseBody.new(content, late)
             when "echo_input" then EchoInputBody.new(env["rack.input"], late)
             when "echo_input_no_close" then EchoInputNoCloseBody.new(env["rack.input"], late)
             when "each_and_call" then EachAndCallBody.new(content, late)
             when "each_and_call_no_close" then EachAndCallNoCloseBody.new(content, late)
             when "streaming" then StreamingBody.new(content, late)
             when "streaming_no_close" then StreamingNoCloseBody.new(content, late)
             when "to_path" then ToPathBody.new(content, late)
             when "to_path_raises" then ToPathRaisesBody.new(content, late)
             when "gated" then GatedBody.new(content, late, Gate.new(directive["gate"]))
             when "gated_stream" then GatedStreamBody.new(content, late, Gate.new(directive["gate"]))
             when "each_raises" then EachRaisesBody.new(content, late)
             when "call_raises" then CallRaisesBody.new(content, late)
             when "close_raises" then CloseRaisesBody.new(content, late)
             when "endless" then EndlessBody.new(content, late)
             else content.empty? ? [] : [content]
             end
      [status, headers, body]
    end

    # Whether the client offers to switch protocols, without which an
    # application must not answer 101 (RFC 9110 §7.8).
    def upgrade_offered?(env)
      env["SERVER_PROTOCOL"] == "HTTP/1.1" && !env["HTTP_UPGRADE"].to_s.empty?
    end

    # Read as many octets as +expected+ holds from a hijacked connection,
    # write back what was read, and report whether it was +expected+.
    def echo_back(stream, expected, late)
      received = String.new(encoding: Encoding::BINARY)
      while received.bytesize < expected.bytesize
        chunk = stream.read(expected.bytesize - received.bytesize)
        break if chunk.nil? || chunk.empty?

        received << chunk.b
      end
      stream.write(received)
      stream.flush
      late.call("hijack.echo" => (received == expected.b ? "ok" : "got:#{received.inspect}"))
    rescue StandardError => e
      late.call("hijack.echo" => "raised #{e.class}")
    ensure
      stream.close
    end

    def append(record)
      File.open(@log_path, File::WRONLY | File::APPEND | File::CREAT) { |f| f.syswrite("#{JSON.generate(record)}\n") }
    end

    private

    # CGI meta-variables defined by RFC 3875 §4.1 and Rack SPEC.
    # Keys not defined by the Rack specification (other than HTTP_* uppercase
    # header variables) are treated as undefined behavior rather than CGI keys.
    CGI_VARIABLES = %w[
      AUTH_TYPE CONTENT_LENGTH CONTENT_TYPE GATEWAY_INTERFACE PATH_INFO PATH_TRANSLATED
      QUERY_STRING REMOTE_ADDR REMOTE_HOST REMOTE_IDENT REMOTE_USER REQUEST_METHOD
      SCRIPT_NAME SERVER_NAME SERVER_PORT SERVER_PROTOCOL SERVER_SOFTWARE
    ].freeze

    def cgi_key?(key)
      key.is_a?(String) && (CGI_VARIABLES.include?(key) || key.match?(/\AHTTP_[A-Z0-9_]+\z/))
    end

    # What the Rack specification says about the environment beyond its
    # string values, reported as strings for the oracle to judge.
    def facts_before(env)
      facts = {
        "env.hash" => env.is_a?(Hash).to_s,
        "env.frozen" => env.frozen?.to_s,
        "env.string_keys" => env.keys.all?(String).to_s,
        "cgi.binary" => env.all? { |k, v| !cgi_key?(k) || !v.is_a?(String) || v.ascii_only? || v.encoding == Encoding::BINARY }.to_s,
        "cgi.strings" => env.all? { |k, v| !cgi_key?(k) || v.is_a?(String) }.to_s,
        "cgi.unique_case" => begin
          meta_keys = env.keys.select { |k| k.is_a?(String) && (CGI_VARIABLES.include?(k.upcase) || k.upcase.match?(/\AHTTP_[A-Z0-9_]+\z/)) }
          (meta_keys.map(&:downcase).uniq.length == meta_keys.length).to_s
        end,
        "rack.keys" => env.keys.select { |k| k.is_a?(String) && k.start_with?("rack.") }.sort.join(",")
      }
      if (input = env["rack.input"])
        facts["rack.input.responds"] = %w[each gets read].select { |m| input.respond_to?(m) }.join(",")
        encoding = input.respond_to?(:external_encoding) && input.external_encoding
        facts["rack.input.encoding"] = encoding.name if encoding
        facts["rack.input.binmode"] = input.binmode?.to_s if input.respond_to?(:binmode?)
      end
      errors = env["rack.errors"]
      facts["rack.errors.responds"] = %w[flush puts write].select { |m| errors.respond_to?(m) }.join(",") if errors
      if (logger = env["rack.logger"])
        facts["rack.logger.responds"] = %w[debug error fatal info warn].select { |m| logger.respond_to?(m) }.join(",")
      end
      if (session = env["rack.session"])
        methods_ok = %i[store []= fetch [] delete clear to_hash].all? { |m| session.respond_to?(m) }
        hash_ok = methods_ok && begin
          h = session.to_hash
          h.is_a?(Hash) && !h.frozen?
        rescue StandardError
          false
        end
        facts["rack.session.valid"] = (methods_ok && hash_ok).to_s
      end
      if (buf_size = env["rack.multipart.buffer_size"])
        facts["rack.multipart.buffer_size.valid"] = (buf_size.is_a?(Integer) && buf_size > 0).to_s
      end
      if (tf_factory = env["rack.multipart.tempfile_factory"])
        callable = tf_factory.respond_to?(:call)
        facts["rack.multipart.tempfile_factory.callable"] = callable.to_s
        if callable
          writable = begin
            tf = tf_factory.call("rack-proof-probe.txt", "text/plain")
            ok = tf.respond_to?(:<<)
            if tf.respond_to?(:close!)
              tf.close!
            elsif tf.respond_to?(:close)
              tf.close
              File.unlink(tf.path) if tf.respond_to?(:path) && tf.path && File.exist?(tf.path)
            end
            ok
          rescue StandardError
            false
          end
          facts["rack.multipart.tempfile_factory.writable"] = writable.to_s
        end
      end
      facts["rack.hijack.callable"] = env["rack.hijack"].respond_to?(:call).to_s if env.key?("rack.hijack")
      facts["rack.early_hints.callable"] = env["rack.early_hints"].respond_to?(:call).to_s if env.key?("rack.early_hints")
      if env.key?("rack.response_finished")
        finished = env["rack.response_finished"]
        facts["rack.response_finished.callables"] = (finished.is_a?(Array) && finished.all? { |c| c.respond_to?(:call) }).to_s
      end
      if env.key?("rack.protocol")
        protocol = env["rack.protocol"]
        facts["rack.protocol"] = protocol.is_a?(Array) && protocol.all?(String) ? protocol.join(",") : "not an Array of String: #{protocol.inspect}"
      end
      if (expected_port = listening_port) && env.key?("SERVER_PORT")
        facts["server.port.matches"] = (env["SERVER_PORT"] == expected_port).to_s
      end
      facts
    end

    def listening_port
      return @listening_port if @listening_port

      port = ENV["RACK_PROOF_SERVER_PORT"]
      if (port.nil? || port.empty?) && (port_file = ENV["RACK_PROOF_PORT_FILE"]) && File.exist?(port_file)
        port = File.read(port_file).strip
      end
      @listening_port = port if port && !port.empty?
    end

    # How rack.input behaves once the body has been read in full.
    def facts_at_eof(input)
      {
        "rack.input.gets_at_eof" => probe { input.gets },
        "rack.input.read_length_at_eof" => probe { input.read(1) },
        "rack.input.read_at_eof" => probe { input.read },
        "rack.input.read_nil_at_eof" => probe { input.read(nil) }
      }
    end

    def probe_errors_write(errors)
      errors.puts("rack-proof error probe")
      errors.write("rack-proof error write\n")
      errors.flush
      "ok"
    rescue StandardError => e
      "raised #{e.class}"
    end

    def read_body(input, input_mode, reads, facts, gate: nil)
      return "".b unless input

      case input_mode
      when "read_length"
        body = read_input_length(input, facts)
        facts.merge!(facts_at_eof(input))
        body
      when "gets"
        read_input_gets(input, facts)
      when "each"
        body = read_input_each(input, facts)
        facts.merge!(facts_at_eof(input))
        body
      when "close"
        body = reads ? input.read.to_s : "".b
        facts["rack.input.close"] = begin
          input.close
          "ok"
        rescue StandardError => e
          "raised #{e.class}"
        end
        body
      when "gated_read"
        body = read_input_gated(input, facts, gate)
        facts.merge!(facts_at_eof(input))
        body
      else
        body = reads ? input.read.to_s : "".b
        facts.merge!(facts_at_eof(input)) if reads
        body
      end
    end

    def read_input_gated(input, facts, gate)
      out = String.new(encoding: Encoding::BINARY)
      first = input.read(5)
      out << first.b if first
      if gate
        buffered = File.exist?("#{gate}.input.ack")
        facts["input.gate"] = buffered ? "buffered" : "streamed"
        File.write("#{gate}.input", "") unless buffered
      else
        facts["input.gate"] = "no-gate"
      end
      rest = input.read
      out << rest.b if rest
      out
    end

    def read_input_length(input, facts)
      out = String.new(encoding: Encoding::BINARY)
      read_len_ok = "ok"
      read_buf_ok = "ok"
      begin
        first = input.read(3)
        if first.nil?
          read_len_ok = "nil"
        elsif !first.is_a?(String)
          read_len_ok = "not-string:#{first.class}"
        else
          out << first.b
          if first.bytesize > 3
            read_len_ok = "too-long:#{first.bytesize}"
          elsif first.encoding != Encoding::BINARY
            read_len_ok = "encoding:#{first.encoding.name}"
          end
        end
      rescue StandardError => e
        read_len_ok = "raised #{e.class}"
      end
      begin
        buf = String.new("preexisting", encoding: Encoding::BINARY)
        second = input.read(4, buf)
        if second.nil?
          read_buf_ok = "nil"
        elsif !second.is_a?(String)
          read_buf_ok = "not-string:#{second.class}"
        else
          out << second.b
          if !second.equal?(buf)
            read_buf_ok = "different-object"
          elsif second.bytesize > 4
            read_buf_ok = "too-long:#{second.bytesize}"
          elsif second.encoding != Encoding::BINARY
            read_buf_ok = "encoding:#{second.encoding.name}"
          end
          1000.times do
            chunk = input.read(4, buf)
            break if chunk.nil?

            unless chunk.is_a?(String)
              read_buf_ok = "not-string:#{chunk.class}"
              break
            end
            if chunk.empty?
              read_buf_ok = "empty-string" if read_buf_ok == "ok"
              break
            end
            out << chunk.b
            if read_buf_ok == "ok" && (!chunk.equal?(buf) || chunk.bytesize > 4 || chunk.encoding != Encoding::BINARY)
              read_buf_ok = "loop-mismatch"
            end
          end
        end
      rescue StandardError => e
        read_buf_ok = "raised #{e.class}"
      end
      facts["rack.input.read_length"] = read_len_ok
      facts["rack.input.read_buffer"] = read_buf_ok
      out
    end

    def read_input_gets(input, facts)
      out = String.new(encoding: Encoding::BINARY)
      lines = 0
      status = nil
      begin
        1000.times do
          line = input.gets
          break if line.nil?

          unless line.is_a?(String)
            status = "not-string:#{line.class}"
            break
          end
          lines += 1
          out << line.b
        end
        if status.nil?
          eof = input.gets
          status = eof.nil? ? "ok:#{lines}" : "eof-not-nil:#{eof.inspect}"
        end
      rescue StandardError => e
        status = "raised #{e.class}"
      end
      facts["rack.input.gets"] = status
      out
    end

    def read_input_each(input, facts)
      out = String.new(encoding: Encoding::BINARY)
      status = "ok"
      begin
        input.each do |chunk|
          if chunk.is_a?(String)
            out << chunk.b
          else
            status = "not-string:#{chunk.class}"
          end
        end
      rescue StandardError => e
        status = "raised #{e.class}"
      end
      facts["rack.input.each"] = status
      out
    end

    def probe
      yield.inspect
    rescue StandardError => e
      "raised #{e.class}"
    end

    def load_directive(env)
      return nil unless @respond_path && File.exist?(@respond_path)
      return nil if env["PATH_INFO"].to_s.start_with?(SYNC_PREFIX)

      directive = JSON.parse(File.read(@respond_path))
      directive.is_a?(Array) ? directive.fetch([next_index, directive.length - 1].min) : directive
    rescue JSON::ParserError, SystemCallError
      nil
    end

    # Which response of a list this invocation gives: invocations are counted
    # in a file, under a lock, so that every worker process of a server
    # shares the count.
    def next_index
      File.open("#{@respond_path}.count", File::RDWR | File::CREAT) do |f|
        f.flock(File::LOCK_EX)
        n = f.read.to_i
        f.rewind
        f.write((n + 1).to_s)
        f.flush
        f.truncate(f.pos)
        n
      end
    end
  end
end
