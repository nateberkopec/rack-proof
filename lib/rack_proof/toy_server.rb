# frozen_string_literal: true

require "socket"
require "stringio"
require "time"
require_relative "probe_app"

module RackProof
  # A small HTTP/1 server used to test the conformance suite, not a reference
  # implementation. It is an ordinary server under test: the harness reaches
  # it only through its socket, and the Lean oracle judges it like any other.
  #
  # Run without a mutation it is meant to conform. Each mutation switches on
  # one deliberate defect of a kind real servers have had. The mutation test
  # asserts that the suite passes the unmutated server and catches every
  # mutant.
  class ToyServer
    MUTATIONS = {
      "ws-before-colon" => "accepts whitespace between a field name and the colon",
      "no-host-check" => "accepts an HTTP/1.1 request without Host",
      "duplicate-host" => "accepts more than one Host field line",
      "last-field-wins" => "keeps only the last of several field lines with the same name",
      "comma-join-cookie" => "joins repeated Cookie field lines with a comma rather than '; '",
      "keep-trailing-ows" => "leaves trailing whitespace on field values",
      "drop-query" => "always reports an empty QUERY_STRING",
      "path-includes-query" => "leaves the query in PATH_INFO",
      "decode-path" => "percent-decodes PATH_INFO",
      "http-content-length" => "also sets HTTP_CONTENT_LENGTH",
      "lenient-content-length" => "accepts a Content-Length that is not a number",
      "protocol-always-1.1" => "reports HTTP/1.1 for every request",
      "eager-dispatch" => "invokes the application before the head is complete",
      "split-crlf" => "loses a CR that arrives at the end of a read",
      "control-in-target" => "accepts control octets in the request-target",
      "ignore-bad-field-line" => "silently skips field lines without a colon",
      "missing-version" => "accepts a request line without an HTTP version",
      "upcase-method" => "upcases the request method",
      "absolute-form-raw" => "puts the whole absolute-form target in PATH_INFO",
      "reject-absolute-form" => "rejects a request-target in absolute-form",
      "underscore-collision" => "treats underscores in field names like hyphens",
      "unfold-without-space" => "joins folded field lines with nothing between them",
      "keep-nul" => "leaves NUL octets in field values",
      "short-body" => "loses the last octet of a request body",
      "raw-chunked-body" => "delivers a chunked body without decoding it",
      "content-length-over-chunked" => "frames by Content-Length when Transfer-Encoding is also present",
      "ignore-transfer-coding" => "treats a request whose final transfer coding is not chunked as having no body",
      "ignore-connection-close" => "keeps the connection open after a request with Connection: close",
      "http10-keep-open" => "keeps an HTTP/1.0 connection open without keep-alive",
      "head-body" => "sends the application's body in response to HEAD",
      "chunked-to-http10" => "answers HTTP/1.0 requests with a chunked response",
      "length-in-204" => "sends Content-Length: 0 in 204 responses",
      "unread-body-desync" => "does not skip a body the application left unread",
      "lenient-chunk-line" => "accepts whitespace after a chunk size",
      "merge-trailers" => "merges trailer fields into the environment",
      "host-not-validated" => "accepts any Host value",
      "chunk-size-wrap" => "reads chunk sizes modulo 2^32",
      "truncated-body" => "hands the application a body that never fully arrived",
      "host-header-over-target" => "puts the Host field, not the absolute-form authority, in HTTP_HOST",
      "frozen-env" => "hands the application a frozen environment",
      "no-rack-errors" => "provides no rack.errors",
      "input-eof-empty" => "returns an empty string, not nil, from rack.input.read(1) at end of input",
      "text-input" => "gives rack.input a UTF-8 external encoding",
      "scheme-from-target" => "copies the scheme of an absolute-form target into rack.url_scheme as written",
      "naive-host-split" => "splits Host at its first colon into SERVER_NAME and SERVER_PORT",
      "protocol-string" => "sets rack.protocol to the Upgrade field as a String",
      "uncallable-hijack" => "sets rack.hijack to an object that does not respond to call",
      "connect-length" => "keeps Content-Length in a 2xx response to CONNECT",
      "deliver-asterisk" => "delivers a GET request for *",
      "connect-any-port" => "delivers a CONNECT request whose port is empty",
      "expect-400" => "refuses an unknown expectation with 400 rather than 417",
      "accept-empty-host" => "delivers an http URI target whose host is empty",
      "strict-list" => "rejects empty elements in Transfer-Encoding",
      "connect-keep-open" => "keeps the connection open after a CONNECT the application refuses",
      "carry-fields" => "keeps the previous request's header variables on a persistent connection",
      "content-length-zero" => "sets CONTENT_LENGTH to 0 for a request without a body",
      "upgrade-in-1.0" => "honors Upgrade in an HTTP/1.0 request",
      "symbol-cgi-value" => "sets a CGI variable to a Symbol",
      "reserved-rack-key" => "adds a non-spec rack.after_reply key to the environment",
      "bad-logger" => "sets rack.logger to an object without logging methods",
      "bad-session" => "sets rack.session to an object without session methods",
      "bad-multipart-buffer-size" => "sets rack.multipart.buffer_size to a non-positive value",
      "bad-multipart-tempfile-factory" => "sets rack.multipart.tempfile_factory to a non-callable object",
      "bad-multipart-tempfile-factory-return" => "sets rack.multipart.tempfile_factory to a callable returning an object without <<",
      "loose-ipv6" => "accepts any hexadecimal digits, colons and dots in brackets as a Host",
      "deliver-userinfo" => "delivers an absolute-form target with userinfo",
      "deliver-chunked-params" => "delivers a chunked body whose coding has parameters",
      "strict-http10-line" => "rejects an HTTP/1.0 request line with extra whitespace",
      "unknown-coding-400" => "refuses an unknown transfer coding with 400 rather than 501",
      "short-request-line" => "refuses request lines longer than 1024 octets",
      "no-date" => "sends no Date field",
      "asctime-date" => "writes Date in the asctime format",
      "no-reason-space" => "omits the space after the status code when there is no reason phrase",
      "echo-version" => "answers with the HTTP version the request named",
      "duplicate-content-type" => "writes the application's content-type twice",
      "length-and-chunked" => "sends Content-Length beside Transfer-Encoding: chunked",
      "double-chunked" => "names chunked twice in Transfer-Encoding",
      "gzip-te-keep-open" => "sends Transfer-Encoding: gzip without chunked and keeps the connection open",
      "http10-empty-no-length" => "sends an empty HTTP/1.0 response without Content-Length: 0",
      "connection-empty-element" => "writes an empty element into Connection",
      "keep-alive-unlisted" => "sends Keep-Alive without listing it in Connection",
      "connection-names-date" => "names Date in Connection",
      "own-405" => "refuses methods it does not know with a 405 that has no Allow field",
      "own-401" => "refuses requests with Authorization with a 401 that has no WWW-Authenticate field",
      "own-426" => "refuses requests with Upgrade with a 426 that has no Upgrade field",
      "adds-via" => "adds a Via field, which only intermediaries generate",
      "switch-without-upgrade" => "answers 101 to Upgrade requests without an Upgrade field",
      "switch-to-h2c" => "switches to h2c, which the request did not offer",
      "switch-skips-continue" => "switches protocols without the 100 that Expect: 100-continue asks for",
      "adds-extensions" => "adds a Sec-WebSocket-Extensions field the client did not offer",
      "rack-headers-sent" => "sends the application's rack. headers to the client",
      "trailer-content-type" => "sends Content-Type in a trailer section",
      "304-content-length" => "adds a Content-Length to a 304 that is not the length of the content",
      "304-drops-etag" => "drops the application's ETag from a 304",
      "stale-date" => "sends a Date an hour in the past",
      "close-delimited" => "delimits HTTP/1.1 responses by closing the connection",
      "always-chunked" => "chunks responses whose length it knows",
      "silent-400" => "sends 400 responses without content",
      "untyped-400" => "sends 400 responses with content but no Content-Type",
      "no-space-after-colon" => "writes no space after the colon of the fields it generates",
      "own-511" => "answers requests with Proxy-Authorization with 511",
      "431-unnamed" => "refuses a field line over 8000 octets with a 431 that does not name the field",
      "guess-content-type" => "adds a Content-Type the application did not return",
      "undeclared-trailer" => "sends a trailer field without announcing it in Trailer",
      "304-content-type" => "adds a Content-Type to a 304",
      "get-only-field" => "adds a field to GET responses that HEAD responses lack",
      "no-continue" => "waits for the content of an Expect: 100-continue request without answering",
      "ignore-half-close" => "keeps the connection open for a while after the client closes its side",
      "linger-incomplete" => "keeps the connection open after a body that stopped short",
      "keep-open-after-close" => "announces close on every response but keeps the connection open",
      "close-without-announcing" => "closes after every response without announcing it",
      "one-request-per-connection" => "closes after every response",
      "abrupt-close" => "closes without reading what the client sent, resetting the connection",
      "fold-set-cookie" => "folds several Set-Cookie values into one field line",
      "adds-subprotocol" => "adds a Sec-WebSocket-Protocol field to responses to Upgrade requests",
      "no-body-close" => "never calls close on the body",
      "each-twice" => "calls each on the body twice",
      "call-before-each" => "calls call on a body that also responds to each",
      "each-after-close" => "calls each again after closing the body",
      "call-twice" => "calls a Streaming Body twice",
      "thin-stream" => "passes a stream without close_read to a Streaming Body",
      "stream-drops-write" => "drops what a Streaming Body writes with <<",
      "hijack-preamble" => "writes a line of its own before handing the connection to a hijacking application",
      "hijack-write-only" => "hands a hijacking application an IO that reads nothing the client sends",
      "partial-write-only" => "hands the rack.hijack callable a stream that reads nothing the client sends",
      "closes-unasked" => "calls close on a Streaming Body without asking whether it responds to close",
      "partial-sends-body" => "sends the body as well as what the rack.hijack callable writes",
      "partial-iterates-body" => "calls each on the response body during partial hijack even though it discards the output",
      "finished-not-called" => "never calls the rack.response_finished callables",
      "finished-fifo" => "calls rack.response_finished callables in registration (FIFO) order instead of reverse (LIFO) order",
      "finished-not-called-on-error" => "does not call rack.response_finished callables when the application raises an exception",
      "early-hints-to-1.0" => "sends 103 (Early Hints) to an HTTP/1.0 client",
      "early-hints-length" => "puts a Content-Length field in a 103 (Early Hints) response",
      "early-hints-drops-header" => "drops the hinted header fields from 103 (Early Hints) responses",
      "input-read-ignores-length" => "ignores the length argument to rack.input.read(length)",
      "input-read-ignores-buffer" => "returns a new String instead of populating and returning buffer in rack.input.read(length, buffer)",
      "input-gets-whole-body" => "returns the entire remaining body from rack.input.gets instead of reading line by line",
      "input-each-non-string" => "yields a non-String value from rack.input.each",
      "input-no-close" => "provides a rack.input that does not implement close",
      "broken-rack-errors" => "provides a rack.errors whose write method raises an error",
      "to-path-sends-path" => "sends the path string from to_path instead of the file contents",
      "to-path-no-close" => "does not call close on a body after reading it via to_path",
      "last-response-header-wins" => "sends only the last element of a non-Set-Cookie Array response header value",
      "ignore-rack-protocol" => "does not switch protocols when the application asks to with rack.protocol",
      "drop-if-none-match" => "drops If-None-Match from the environment",
      "accept-version-major" => "delivers requests with an HTTP major version other than 1",
      "unfold-with-space" => "unfolds obs-fold header lines with a space and delivers the request",
      "keep-ctl" => "delivers requests with control octets in field values",
      "deliver-te-and-cl" => "frames by Transfer-Encoding and delivers when Content-Length is also present",
      "duplicate-request-chunked" => "answers 501 instead of 400 when chunked is listed twice in Transfer-Encoding",
      "bad-te-syntax" => "accepts Transfer-Encoding with trailing garbage after chunked",
      "connect-port-overflow" => "delivers a CONNECT request with port 0 or above 65535",
      "bad-userinfo" => "delivers an absolute-form target with two @ signs in authority",
      "early-hints-no-reason-space" => "omits the space after the status code in a 103 Early Hints response",
      "wrong-weekday-date" => "writes an IMF-fixdate Date with the wrong weekday name",
      "truncated-response-cl" => "writes an error response shorter than its Content-Length",
      "trailer-ctl" => "delivers a chunked request with a control octet in a trailer field value",
      "unsolicited-gzip-te" => "sends Transfer-Encoding: gzip, chunked when the request did not advertise gzip in TE",
      "adds-te-response" => "adds a TE header field to the response",
      "wrong-continue-status" => "answers Expect: 100-continue with 102 instead of 100",
      "206-drops-content-range" => "drops Content-Range from a 206 response",
      "206-drops-etag" => "drops the application's ETag from a 206",
      "416-drops-content-range" => "drops Content-Range from a 416 response",
      "own-301-no-location" => "answers an invalid request-target with a 301 that has no Location field",
      "own-trace-bad-type" => "handles TRACE itself with 200 and Content-Type: text/plain instead of message/http",
      "own-trace-leaks-credentials" => "handles TRACE itself with 200 and echoes Cookie or Authorization or sends Set-Cookie",
      "408-no-close" => "answers an incomplete head with a 408 that omits Connection: close",
      "buffers-body" => "collects the whole body before writing any of it",
      "holds-early-hints" => "holds 103 (Early Hints) responses until the final response is ready",
      "completes-failed-body" => "ends a chunked response normally after the body raised an exception",
      "500-after-head" => "appends a 500 response to one whose body raised an exception after the head was sent",
      "short-body-keep-open" => "keeps the connection open after a body shorter than the application's content-length",
      "long-body-overrun" => "writes every octet of a body longer than the application's content-length",
      "raw-response-fields" => "writes the application's response fields as given, line breaks and all",
      "raw-status" => "writes whatever status the application returns into the status line",
      "ignore-client-abort" => "goes on consuming the body after the client has reset the connection",
      "abort-no-body-close" => "does not close the body when the client resets the connection during the response",
      "abort-skips-finished" => "does not call rack.response_finished callables when the client resets the connection during the response",
      "shared-response" => "keeps the response it is about to write where every connection's thread finds it, and writes the latest",
      "app-204-content-length" => "keeps an application's Content-Length header on a 204 response",
      "app-connection-close-keep-open" => "writes an application's Connection: close but keeps the connection open",
      "buffers-request-body" => "buffers the entire request body before invoking the application",
      "upgrade-drops-headers" => "drops application handshake headers on 101 Switching Protocols",
      "upgrade-write-only" => "passes a write-only stream to a rack.protocol Streaming Body",
      "app-205-content" => "sends an application's body and Content-Length on a 205 response",
      "app-101-body" => "sends an application's body on a 101 response without hijacking",
      "app-malformed-content-length" => "sends an application's malformed Content-Length header as given",
      "app-te-with-cl" => "keeps an application's Transfer-Encoding header alongside Content-Length",
      "omit-server-port" => "omits SERVER_PORT from the Rack environment on a non-standard listening port",
      "wrong-server-port" => "sets SERVER_PORT to 80 instead of the server's listening port",
      "accept-multi-digit-version" => "accepts multi-digit HTTP minor versions such as HTTP/1.10",
      "206-multipart-no-boundary" => "strips the boundary parameter from Content-Type: multipart/byteranges on 206",
      "own-options-no-allow" => "answers OPTIONS * itself with 200 OK and no Allow or feature header",
      "500-after-hijack" => "writes a 500 response after an application raises following a full rack.hijack",
      "500-after-body-close" => "writes a 500 response after body#close raises once the response has been sent",
      "strip-gzip-te" => "strips chunked on Transfer-Encoding: gzip, chunked and passes raw compressed bytes to rack.input",
      "case-sensitive-expect" => "matches Expect: 100-continue case-sensitively"
    }.freeze

    # The stream a Streaming Body writes to.
    class Stream
      def initialize(thin: false, drop_append: false)
        @out = String.new(encoding: Encoding::BINARY)
        @closed = false
        @drop_append = drop_append
        singleton_class.send(:undef_method, :close_read) if thin
      end

      attr_reader :out

      def read(*) = nil
      def write(octets) = (@out << octets.b).then { octets.bytesize }
      def <<(octets) = (write(octets) unless @drop_append).then { self }
      def flush = self
      def close = (@closed = true)
      def close_read = nil
      def close_write = (@closed = true)
      def closed? = @closed
    end

    # The stream a Streaming Body writes to when the response is streamed:
    # every write goes to the client as it is made.
    class LiveStream
      def initialize(&sink)
        @sink = sink
        @closed = false
      end

      def read(*) = nil
      def write(octets) = @sink.call(octets.b).then { octets.bytesize }
      def <<(octets) = write(octets).then { self }
      def flush = self
      def close = (@closed = true)
      def close_read = nil
      def close_write = (@closed = true)
      def closed? = @closed
    end

    # A bidirectional stream over the client socket for an upgraded protocol.
    class UpgradedStream
      def initialize(client, buffer)
        @client = client
        @buffer = buffer.dup
        @closed = false
      end

      def read(length = nil, outbuf = nil)
        data = String.new(encoding: Encoding::BINARY)
        if length
          while data.bytesize < length
            if @buffer.empty?
              break unless @client.wait_readable(2)

              chunk = @client.read_nonblock(length - data.bytesize)
              data << chunk.b
            else
              take = [length - data.bytesize, @buffer.bytesize].min
              data << @buffer.byteslice(0, take)
              @buffer = @buffer.byteslice(take..)
            end
          end
          return nil if data.empty? && length.positive?
        else
          data << @buffer
          @buffer = String.new(encoding: Encoding::BINARY)
          loop do
            break unless @client.wait_readable(0.5)

            data << @client.read_nonblock(65_536).b
          end
        end
        outbuf ? outbuf.replace(data) : data
      rescue EOFError, SystemCallError, IOError
        return nil if length && data.empty?

        outbuf ? outbuf.replace(data) : data
      end

      def write(octets) = @client.write(octets.b)
      def <<(octets) = write(octets).then { self }
      def flush = (@client.flush; self)
      def close = (@closed = true)
      def close_read = nil
      def close_write = (@closed = true)
      def closed? = @closed
    end

    # A streaming rack.input that reads Content-Length or chunked body octets
    # on demand from the connection without buffering the entire body upfront.
    class StreamingInput
      def initialize(server, client, env, framing)
        @server = server
        @client = client
        @env = env
        @chunked = framing[:chunked]
        @remaining = @chunked ? nil : framing[:length].to_i
        @chunk_remaining = 0
        @ext_bytes = 0
        @eof = !@chunked && @remaining.zero?
        @closed = false
        @pending = String.new(encoding: Encoding::BINARY)
      end

      def external_encoding = Encoding::BINARY

      def done? = @eof

      def close
        @closed = true
        nil
      end

      def read(length = nil, outbuf = nil)
        if length.nil?
          data = String.new(@pending, encoding: Encoding::BINARY)
          @pending.clear
          while (chunk = next_octets(65_536))
            data << chunk
          end
          return outbuf ? outbuf.replace(data) : data
        end

        return (outbuf ? outbuf.replace("".b) : "".b) if length.zero?

        while @pending.bytesize < length && !@eof
          chunk = next_octets(length - @pending.bytesize)
          break if chunk.nil?

          @pending << chunk
        end
        return nil if @pending.empty?

        take = [@pending.bytesize, length].min
        data = @pending.byteslice(0, take)
        @pending = @pending.byteslice(take..)
        outbuf ? outbuf.replace(data) : data
      end

      def gets
        loop do
          if (idx = @pending.index("\n"))
            line = @pending.byteslice(0, idx + 1)
            @pending = @pending.byteslice(idx + 1..)
            return line
          end
          break if @eof

          chunk = next_octets(4096)
          break if chunk.nil?

          @pending << chunk
        end
        return nil if @pending.empty?

        line = @pending
        @pending = String.new(encoding: Encoding::BINARY)
        line
      end

      def each
        while (line = gets)
          yield line
        end
      end

      # Whether all remaining body bytes are already in the buffer (without
      # consuming them, so a lazy response body can still read rack.input).
      def buffered?
        return true if @eof

        if @chunked
          @server.buffer_has_complete_chunked?(@chunk_remaining, @ext_bytes)
        else
          @server.buffer_bytesize >= @remaining
        end
      end

      # Drain remaining body bytes if they are already buffered so a pipelined
      # request can proceed; return false if more bytes have not arrived yet.
      def drain_if_buffered
        return true if @eof

        if @chunked
          return false unless @server.buffer_has_complete_chunked?(@chunk_remaining, @ext_bytes)

          read until @eof
          true
        else
          return false if @server.buffer_bytesize < @remaining

          @server.consume_buffer(@remaining)
          @remaining = 0
          @eof = true
          true
        end
      end

      private

      def next_octets(max)
        return nil if @eof

        if @chunked
          if @chunk_remaining.zero?
            size, @ext_bytes = @server.read_chunk_header(@client, @ext_bytes)
            if size.zero?
              @server.trailers(@client, @env)
              @eof = true
              return nil
            end
            @chunk_remaining = size
          end
          take = [@chunk_remaining, max].min
          data = @server.read_exact_available(@client, take)
          @chunk_remaining -= data.bytesize
          @server.consume_chunk_crlf(@client) if @chunk_remaining.zero?
          data
        else
          take = [@remaining, max].min
          data = @server.read_exact_available(@client, take)
          @remaining -= data.bytesize
          @eof = true if @remaining.zero?
          data
        end
      end
    end

    # A rack.input whose read(length) at end of input wrongly returns "".
    class EmptyAtEofInput < StringIO
      def read(length = nil, buffer = nil)
        result = super
        length && result.nil? ? +"" : result
      end
    end

    # A rack.input whose read(length) ignores length and returns the whole body.
    class IgnoresLengthInput < StringIO
      def read(length = nil, buffer = nil)
        return nil if length && eof?
        return super(nil, buffer) if length && !buffer.nil?
        return super(nil) if length

        super
      end
    end

    # A rack.input whose read(length, buffer) returns a new String instead of buffer.
    class IgnoresBufferInput < StringIO
      def read(length = nil, buffer = nil)
        return super(length) if buffer

        super
      end
    end

    # A rack.input whose gets returns the whole remaining body instead of one line.
    class WholeBodyGetsInput < StringIO
      def gets
        eof? ? nil : read
      end
    end

    # A rack.input whose each yields a non-String value.
    class NonStringEachInput < StringIO
      def each
        data = read
        yield data.bytesize unless data.empty?
      end
    end

    # A rack.input that does not implement close.
    class NoCloseInput < StringIO
      undef_method :close
    end

    # A rack.errors that responds to puts/write/flush but raises on write.
    class BrokenErrorStream
      def puts(_msg) = nil
      def write(_str) = raise(IOError, "broken error stream")
      def flush = nil
    end

    TCHAR = "!#$%&'*+\\-.^_`|~0-9A-Za-z"
    TOKEN = /\A[#{TCHAR}]+\z/n
    REG_NAME = /\A(?:[A-Za-z0-9\-._~!$&'()*+,;=]|%\h\h)*\z/n
    BadRequest = Class.new(StandardError)
    NotImplemented = Class.new(StandardError)
    Misdirected = Class.new(StandardError)
    UriTooLong = Class.new(StandardError)
    MovedPermanently = Class.new(StandardError)
    RequestTimeout = Class.new(StandardError)
    Closed = Class.new(StandardError)

    def initialize(port:, mutation: nil, app: ProbeApp.new)
      @port = port
      @mutation = mutation
      @app = app
      # What a defective server shares between its connections.
      @latest = {}
    end

    def mutant?(name) = @mutation == name

    def run
      server = TCPServer.new("127.0.0.1", @port)
      @port = server.addr[1]
      publish_port(@port)
      loop do
        client = server.accept
        # Each connection has a server of its own, so that what one reads,
        # parses and answers is out of reach of the others.
        Thread.new(client, dup) do |c, connection|
          connection.serve(c)
        rescue StandardError
          nil
        ensure
          connection.close_gracefully(c)
        end
      end
    end

    def publish_port(port)
      path = ENV["RACK_PROOF_PORT_FILE"]
      return if path.nil? || path.empty?

      tmp = "#{path}.tmp.#{Process.pid}"
      File.write(tmp, port.to_s)
      File.rename(tmp, path)
    end

    # Close in stages, so that octets the client sent and the server did not
    # read do not turn into a reset that loses the response (RFC 9112 §9.6).
    def close_gracefully(client)
      return if client.closed?

      unless mutant?("abrupt-close")
        client.close_write
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 0.3
        while (remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)).positive?
          break unless client.wait_readable(remaining)
          break if read_more(client).nil?
        end
      end
      client.close
    rescue SystemCallError, IOError
      client.close unless client.closed?
    end

    # Serve requests on one connection until it must close.
    def serve(client)
      @buffer = String.new(encoding: Encoding::BINARY)
      @head_request = false
      @previous_http = {}
      loop do
        @buffer = @buffer.sub(/\A(?:\r\n)+/n, "") # RFC 9112 §2.2: ignore empty lines before a request
        unless (head = read_head(client))
          sleep 2 if mutant?("ignore-half-close")
          return
        end
        @head_request = head.start_with?("HEAD ")
        keep = handle(client, head)
        return unless keep
      end
    rescue BadRequest
      client.write(error_response(400, "Bad Request"))
    rescue NotImplemented
      client.write(error_response(501, "Not Implemented"))
    rescue Misdirected
      client.write(error_response(421, "Misdirected Request"))
    rescue UriTooLong
      client.write(error_response(414, "URI Too Long"))
    rescue MovedPermanently
      client.write(error_response(301, "Moved Permanently"))
    rescue RequestTimeout
      content = "Request Timeout\n"
      client.write("HTTP/1.1 408 Request Timeout\r\n#{date_line}content-type: text/plain\r\n" \
                   "content-length: #{content.bytesize}\r\n\r\n#{content}")
    rescue Closed
      sleep 2 if mutant?("linger-incomplete")
      nil
    end

    # A response the server writes itself, explaining the error.
    def error_response(status, reason, extra = "")
      # No response to HEAD carries content, an error included.
      content = mutant?("silent-400") || @head_request ? "" : "#{reason}\n"
      type = mutant?("untyped-400") ? "" : "content-type: text/plain\r\n"
      declared = mutant?("truncated-response-cl") && !@head_request ? content.bytesize + 5 : content.bytesize
      "HTTP/1.1 #{status} #{reason}\r\n#{date_line}#{type}#{extra}" \
        "content-length: #{declared}\r\nconnection: close\r\n\r\n#{content}"
    end

    NEXT_WEEKDAY = { "Mon" => "Tue", "Tue" => "Wed", "Wed" => "Thu", "Thu" => "Fri",
                     "Fri" => "Sat", "Sat" => "Sun", "Sun" => "Mon" }.freeze

    def date_line
      return "" if mutant?("no-date")

      time = mutant?("stale-date") ? Time.now - 3600 : Time.now
      value = mutant?("asctime-date") ? time.utc.asctime : time.httpdate
      value = value.sub(/\A(Mon|Tue|Wed|Thu|Fri|Sat|Sun)/) { NEXT_WEEKDAY.fetch(Regexp.last_match(1)) } if mutant?("wrong-weekday-date")
      "date:#{mutant?("no-space-after-colon") ? "" : " "}#{value}\r\n"
    end

    KNOWN_METHODS = %w[GET HEAD POST PUT DELETE OPTIONS PATCH CONNECT TRACE].freeze

    # A refusal some mutants make before invoking the application.
    def refusal(env)
      if mutant?("own-405") && !KNOWN_METHODS.include?(env["REQUEST_METHOD"])
        error_response(405, "Method Not Allowed")
      elsif mutant?("own-401") && env.key?("HTTP_AUTHORIZATION")
        error_response(401, "Unauthorized")
      elsif mutant?("own-426") && env.key?("HTTP_UPGRADE")
        error_response(426, "Upgrade Required")
      elsif mutant?("own-511") && env.key?("HTTP_PROXY_AUTHORIZATION")
        error_response(511, "Network Authentication Required")
      elsif mutant?("431-unnamed") && @long_field
        error_response(431, "Request Header Fields Too Large")
      elsif mutant?("own-options-no-allow") && env["REQUEST_METHOD"] == "OPTIONS" && env["PATH_INFO"] == "*"
        "HTTP/1.1 200 OK\r\n#{date_line}content-length: 0\r\nconnection: close\r\n\r\n"
      elsif mutant?("own-trace-bad-type") && env["REQUEST_METHOD"] == "TRACE"
        body = "TRACE #{env["PATH_INFO"]} HTTP/1.1\r\nHost: #{env["HTTP_HOST"]}\r\n\r\n"
        "HTTP/1.1 200 OK\r\n#{date_line}content-type: text/plain\r\ncontent-length: #{body.bytesize}\r\nconnection: close\r\n\r\n#{body}"
      elsif mutant?("own-trace-leaks-credentials") && env["REQUEST_METHOD"] == "TRACE" &&
            (env.key?("HTTP_COOKIE") || env.key?("HTTP_AUTHORIZATION"))
        body = "TRACE #{env["PATH_INFO"]} HTTP/1.1\r\nHost: #{env["HTTP_HOST"]}\r\n" \
               "Cookie: #{env["HTTP_COOKIE"]}\r\nAuthorization: #{env["HTTP_AUTHORIZATION"]}\r\n\r\n"
        "HTTP/1.1 200 OK\r\n#{date_line}content-type: message/http\r\nset-cookie: leaked=1\r\n" \
          "content-length: #{body.bytesize}\r\nconnection: close\r\n\r\n#{body}"
      elsif env.key?("HTTP_UPGRADE") && env["SERVER_PROTOCOL"] == "HTTP/1.1" &&
            %w[switch-without-upgrade switch-to-h2c switch-skips-continue].any? { |m| mutant?(m) }
        upgrade = { "switch-without-upgrade" => "", "switch-to-h2c" => "upgrade: h2c\r\n" }
                  .fetch(@mutation, "upgrade: websocket\r\n")
        "HTTP/1.1 101 Switching Protocols\r\n#{upgrade}connection: upgrade\r\n\r\n"
      end
    end

    # Handle one request. Returns whether the connection may stay open.
    def handle(client, head)
      @authority = nil
      @scheme = nil
      env, framing = parse(head)
      continue_if_asked(client, env, framing)
      streaming_in = @mutation.nil?
      if streaming_in
        input = StreamingInput.new(self, client, env, framing)
        env["rack.input"] = input
      else
        body = read_body(client, env, framing)
        body = body.byteslice(0, [body.bytesize - 1, 0].max) if mutant?("short-body")
        env["rack.input"] = input_for(body)
        env["CONTENT_LENGTH"] = body.bytesize.to_s if framing[:chunked] && !mutant?("raw-chunked-body")
      end
      env = @previous_http.merge(env) if mutant?("carry-fields")
      @previous_http = env.select { |k, _| k.start_with?("HTTP_") }
      env["rack.hijack?"] = true unless mutant?("uncallable-hijack")
      env["rack.hijack"] ||= lambda do
        @hijacked = true
        client.write("X-Toy: hijacked\r\n") if mutant?("hijack-preamble")
        client.define_singleton_method(:read) { |*| nil } if mutant?("hijack-write-only")
        mutant?("500-after-hijack") ? client.dup : client
      end
      finished = env["rack.response_finished"] = []
      held_hints = String.new(encoding: Encoding::BINARY)
      # A 103 for each call, never to an HTTP/1.0 client (RFC 9110 §15.2).
      env["rack.early_hints"] = lambda do |hints|
        next if env["SERVER_PROTOCOL"] != "HTTP/1.1" && !mutant?("early-hints-to-1.0")

        lines = mutant?("early-hints-drops-header") ? "" : hints.flat_map { |name, value| Array(value).map { |v| "#{name}: #{v}\r\n" } }.join
        lines += "content-length: 0\r\n" if mutant?("early-hints-length")
        status_line = mutant?("early-hints-no-reason-space") ? "HTTP/1.1 103" : "HTTP/1.1 103 Early Hints"
        if mutant?("holds-early-hints")
          held_hints << "#{status_line}\r\n#{lines}\r\n"
        else
          client.write("#{status_line}\r\n#{lines}\r\n")
        end
      end
      @hijacked = false
      @response_started = false
      env.freeze if mutant?("frozen-env")
      if (refused = refusal(env))
        client.write(refused)
        return false
      end
      status = headers = response_body = app_error = nil
      begin
        status, headers, response_body = @app.call(env)
        if mutant?("shared-response")
          @latest[:response] = [status, headers, response_body]
          sleep 0.03
          status, headers, response_body = @latest[:response]
        end
        if @hijacked
          # The application owns the connection now (full hijack).
          return false
        end
        # A defective server that leaves an unread body in the stream.
        if mutant?("unread-body-desync") && !framing[:chunked] &&
           env["rack.input"].respond_to?(:pos) && !env["rack.input"].closed? && env["rack.input"].pos.zero?
          @buffer = body + @buffer
        end
        # A status that is no status code cannot be written: a 500 instead.
        raise ArgumentError, "invalid status #{status.inspect}" unless status.between?(100, 999) || mutant?("raw-status")
        if status < 200 && status != 101
          response_body.close if response_body.respond_to?(:close)
          raise ArgumentError, "invalid interim status #{status.inspect}"
        end

        persist = persistent?(env, framing)
        # If the application did not read the whole request body and more bytes
        # have not arrived yet, announce Connection: close; wait until after the
        # response body finishes before draining, in case body.each reads rack.input.
        persist = false if streaming_in && !input.buffered?
        # A refused CONNECT may be followed by tunnel octets (RFC 9931 §8).
        persist = false if env["REQUEST_METHOD"] == "CONNECT" && !status.between?(200, 299) && !mutant?("connect-keep-open")
        return false if hijack_partially(client, env, status, headers, response_body)
        return false if switch_protocols(client, env, headers, response_body)

        client.write(held_hints) unless held_hints.empty?
        # A response it had to leave incomplete ends the connection.
        result = write_response(client, env, status, headers, response_body, persist)
        persist = false if streaming_in && !input.drain_if_buffered
        result != :cut_short && persist
      rescue BadRequest, NotImplemented, Misdirected, UriTooLong, MovedPermanently, RequestTimeout, Closed
        raise
      rescue StandardError => e
        app_error = e
        # Once the head is on the wire the response cannot become a 500: it
        # is left incomplete, and the connection closed (RFC 9112 §8).
        skip_500 = (@hijacked && !mutant?("500-after-hijack")) ||
                   (@response_started && !mutant?("500-after-head") && !mutant?("500-after-body-close"))
        client.write(error_response(500, "Internal Server Error")) unless skip_500
        false
      ensure
        unless @hijacked || mutant?("finished-not-called") || (app_error && mutant?("finished-not-called-on-error")) ||
               (app_error && @response_started && mutant?("abort-skips-finished"))
          iter = mutant?("finished-fifo") ? :each : :reverse_each
          finished.public_send(iter) do |callable|
            callable.call(env, status, headers, app_error)
          rescue StandardError
            nil
          end
        end
      end
    end

    # Answer Expect: 100-continue before waiting for content the client
    # holds back (RFC 9110 §10.1.1).
    def continue_if_asked(client, env, framing)
      return if mutant?("no-continue") || env["SERVER_PROTOCOL"] != "HTTP/1.1"
      return unless env["HTTP_EXPECT"].to_s.split(",").map(&:strip).any? do |m|
        mutant?("case-sensitive-expect") ? m == "100-continue" : m.casecmp?("100-continue")
      end
      return unless framing[:chunked] || framing[:length].to_i.positive?
      return unless @buffer.empty?

      status_line = mutant?("wrong-continue-status") ? "HTTP/1.1 102 Processing\r\n\r\n" : "HTTP/1.1 100 Continue\r\n\r\n"
      client.write(status_line)
    end

    # Partial hijack: send the head, then hand the connection to the callable
    # and ignore the body.
    def hijack_partially(client, env, status, headers, body)
      callable = headers["rack.hijack"] or return false
      http10 = env["SERVER_PROTOCOL"] == "HTTP/1.0"
      offered = env["HTTP_UPGRADE"].to_s.split(",").map(&:strip).reject(&:empty?)
      if status == 101 && (http10 || offered.empty?)
        body.close if body.respond_to?(:close)
        raise ArgumentError, "101 without HTTP/1.1 Upgrade offer"
      end

      clean = headers.reject { |n, _| n.downcase.start_with?("rack.") }
                     .reject { |n, v| unwritable_field?(n, v) }
      clean, = normalize_app_hop_headers(clean, false)
      clean = clean.reject do |n, v|
        next false unless n.casecmp?("content-length")

        val = v.is_a?(Array) && v.size == 1 ? v.first : v
        status == 101 || status == 204 || status == 205 || !(val.is_a?(String) && val.match?(/\A\d+\z/))
      end
      clean = clean.reject { |n, _| n.casecmp?("upgrade") } if status == 101
      lines = clean.flat_map { |n, v| Array(v).map { |val| "#{n}: #{val}\r\n" } }.join
      date_hdr = clean.keys.any? { |k| k.casecmp?("date") } ? "" : date_line
      @response_started = true
      if status == 101
        client.write("HTTP/1.1 101 Switching Protocols\r\n#{date_hdr}#{lines}connection: upgrade\r\nupgrade: #{offered.first}\r\n\r\n")
      else
        extra_cl = status == 205 ? "content-length: 0\r\n" : ""
        client.write("HTTP/1.1 #{status} OK\r\n#{date_hdr}#{lines}#{extra_cl}connection: close\r\n\r\n")
      end
      if mutant?("partial-sends-body")
        body.each { |part| client.write(part) }
      elsif mutant?("partial-iterates-body") && body.respond_to?(:each)
        body.each { |_part| nil }
      end
      body.close if body.respond_to?(:close)
      client.define_singleton_method(:read) { |*| nil } if mutant?("partial-write-only")
      callable.call(client)
      true
    end

    # A rack.protocol response header asks to switch protocols.
    def switch_protocols(client, env, headers, body)
      protocol = headers["rack.protocol"] or return false
      return false if mutant?("ignore-rack-protocol") || env["SERVER_PROTOCOL"] != "HTTP/1.1"

      lines = if mutant?("upgrade-drops-headers")
                ""
              else
                headers.reject do |n, v|
                  lo = n.downcase
                  lo.start_with?("rack.") ||
                    %w[connection upgrade content-length transfer-encoding].include?(lo) ||
                    unwritable_field?(n, v)
                end.flat_map { |n, v| Array(v).map { |val| "#{n}: #{val}\r\n" } }.join
              end
      @response_started = true
      client.write("HTTP/1.1 101 Switching Protocols\r\n#{lines}connection: upgrade\r\nupgrade: #{protocol}\r\n\r\n")
      begin
        if mutant?("upgrade-write-only")
          stream = Stream.new
          body.call(stream) if body.respond_to?(:call)
          client.write(stream.out)
        else
          stream = UpgradedStream.new(client, @buffer)
          body.call(stream) if body.respond_to?(:call)
        end
      ensure
        body.close if body.respond_to?(:close)
      end
      true
    end

    def input_for(body)
      return EmptyAtEofInput.new(body) if mutant?("input-eof-empty")
      return IgnoresLengthInput.new(body) if mutant?("input-read-ignores-length")
      return IgnoresBufferInput.new(body) if mutant?("input-read-ignores-buffer")
      return WholeBodyGetsInput.new(body) if mutant?("input-gets-whole-body")
      return NonStringEachInput.new(body) if mutant?("input-each-non-string")
      return NoCloseInput.new(body) if mutant?("input-no-close")
      return StringIO.new(body.dup.force_encoding(Encoding::UTF_8)) if mutant?("text-input")

      StringIO.new(body)
    end

    def persistent?(env, framing)
      options = env["HTTP_CONNECTION"].to_s.downcase.split(",").map(&:strip)
      return true if mutant?("ignore-connection-close") && options.include?("close")
      return false if mutant?("close-without-announcing") || mutant?("one-request-per-connection")
      return false if options.include?("close") || framing[:close]
      return true if mutant?("http10-keep-open")

      env["SERVER_PROTOCOL"] != "HTTP/1.0" || options.include?("keep-alive")
    end

    # Mutations that keep the streamed way of writing a response.
    STREAMING_MUTANTS = %w[holds-early-hints completes-failed-body 500-after-head ignore-client-abort
                           abort-no-body-close abort-skips-finished].freeze

    # Whether the response is written as the body produces it: a response
    # with content, whose body is not an Array or a file and whose length the
    # application did not give. To an HTTP/1.0 client it is delimited by
    # closing the connection, so one that is to stay open is collected whole.
    # Most mutants write a response they have collected whole.
    def streamed?(env, status, headers, response_body, persist)
      return false unless @mutation.nil? || STREAMING_MUTANTS.include?(@mutation)
      return false if response_body.respond_to?(:to_ary) || response_body.respond_to?(:to_path)
      return false unless response_body.respond_to?(:each) || response_body.respond_to?(:call)
      return false if %w[HEAD CONNECT].include?(env["REQUEST_METHOD"])
      return false if env["SERVER_PROTOCOL"] == "HTTP/1.0" && persist
      return false if status == 204 || status == 205 || status == 304 || status < 200

      headers.keys.none? { |name| name.casecmp?("content-length") }
    end

    # Write the head, then each part of the body as a chunk as soon as the
    # body produces it. The body is closed whether or not that succeeds.
    def stream_response(client, env, status, headers, response_body, persist)
      chunked = env["SERVER_PROTOCOL"] != "HTTP/1.0"
      headers, persist = normalize_app_hop_headers(headers, persist)
      lines = headers.reject { |name, _| name.downcase.start_with?("rack.") }
                     .flat_map { |name, value| Array(value).map { |v| "#{name}: #{v}\r\n" } }.join
      lines = "#{date_line}#{lines}" unless headers.keys.any? { |k| k.casecmp?("date") }
      connection = persist ? "" : "connection: close\r\n"
      @response_started = true
      framing = chunked ? "transfer-encoding: chunked\r\n" : ""
      client.write("HTTP/1.1 #{status} OK\r\n#{lines}#{framing}#{connection}\r\n")
      chunk = lambda do |part|
        client.write(chunked ? "#{part.bytesize.to_s(16)}\r\n#{part}\r\n" : part) unless part.empty?
      rescue SystemCallError, IOError
        # The client is gone: a write that fails ends the response.
        raise unless mutant?("ignore-client-abort")
      end
      begin
        if response_body.respond_to?(:each)
          response_body.each { |part| chunk.call(part.b) }
        else
          response_body.call(LiveStream.new(&chunk))
        end
      rescue RuntimeError
        raise unless mutant?("completes-failed-body")
      end
      client.write("0\r\n\r\n") if chunked
      :cut_short unless persist
    ensure
      # $! is the failed write, when the client went away.
      response_body.close if response_body.respond_to?(:close) && !(mutant?("abort-no-body-close") && $!)
    end

    def write_response(client, env, status, headers, response_body, persist)
      if streamed?(env, status, headers, response_body, persist)
        return stream_response(client, env, status, headers, response_body, persist)
      end

      content = String.new(encoding: Encoding::BINARY)
      used_to_path = false
      begin
        if response_body.respond_to?(:to_path) && (path = response_body.to_path)
          used_to_path = true
          content << (mutant?("to-path-sends-path") ? path.b : File.binread(path))
        elsif response_body.respond_to?(:each) && !(mutant?("call-before-each") && response_body.respond_to?(:call))
          response_body.each { |part| content << part.b }
          response_body.each { |part| part } if mutant?("each-twice")
        elsif response_body.respond_to?(:call)
          stream = Stream.new(thin: mutant?("thin-stream"), drop_append: mutant?("stream-drops-write"))
          response_body.call(stream)
          response_body.call(Stream.new) if mutant?("call-twice")
          content << stream.out
        end
      rescue StandardError
        # A body that raises is closed all the same.
        response_body.close if response_body.respond_to?(:close) && !mutant?("no-body-close")
        raise
      end
      close_body = !mutant?("no-body-close") && !(used_to_path && mutant?("to-path-no-close"))
      closable = response_body.respond_to?(:close) || (mutant?("closes-unasked") && !response_body.respond_to?(:each))
      response_body.close if closable && close_body && !mutant?("500-after-body-close")
      response_body.each { |part| part } if mutant?("each-after-close") && response_body.respond_to?(:each)
      head_request = env["REQUEST_METHOD"] == "HEAD"
      no_content = head_request || status == 204 || status == 304 || status < 200
      http10 = env["SERVER_PROTOCOL"] == "HTTP/1.0"
      if status == 101
        offered = env["HTTP_UPGRADE"].to_s.split(",").map(&:strip).reject(&:empty?)
        if http10 || offered.empty?
          raise ArgumentError, "101 without HTTP/1.1 Upgrade offer" unless mutant?("app-101-body")
        end
        headers = headers.reject { |name, _| %w[content-length transfer-encoding connection upgrade].include?(name.downcase) }
        headers = headers.reject { |name, _| name.downcase.start_with?("rack.") }
        headers = headers.reject { |name, value| unwritable_field?(name, value) }
        lines = headers.flat_map { |name, value| Array(value).map { |v| "#{name}: #{v}\r\n" } }.join
        upgrade_lines = offered.empty? ? "" : "connection: upgrade\r\nupgrade: #{offered.first}\r\n"
        payload = mutant?("app-101-body") ? content : ""
        client.write("HTTP/1.1 101 Switching Protocols\r\n#{lines}#{upgrade_lines}\r\n#{payload}")
        return :cut_short
      end
      if status == 205 && !mutant?("app-205-content")
        content = "".b
        headers = headers.reject { |name, _| name.casecmp?("content-length") }
      end
      connect_ok = env["REQUEST_METHOD"] == "CONNECT" && status.between?(200, 299) && !mutant?("connect-length")
      headers = headers.reject { |name, _| %w[content-length transfer-encoding].include?(name.downcase) } if connect_ok
      if (status == 204 || status < 200) && !mutant?("app-204-content-length")
        headers = headers.reject { |name, _| %w[content-length transfer-encoding].include?(name.downcase) }
      end
      unless mutant?("app-malformed-content-length")
        headers = headers.reject do |name, value|
          next false unless name.casecmp?("content-length")

          val = value.is_a?(Array) && value.size == 1 ? value.first : value
          !(val.is_a?(String) && val.match?(/\A\d+\z/))
        end
      end
      headers, persist = normalize_app_hop_headers(headers, persist)
      # Headers starting rack. are for the server, not the client.
      headers = headers.reject { |name, _| name.downcase.start_with?("rack.") } unless mutant?("rack-headers-sent")
      # A field that cannot be written as a field line is left out.
      headers = headers.reject { |name, value| unwritable_field?(name, value) } unless mutant?("raw-response-fields")
      headers = headers.reject { |name, _| name.casecmp?("etag") } if status == 304 && mutant?("304-drops-etag")
      headers = headers.reject { |name, _| name.casecmp?("content-range") } if status == 206 && mutant?("206-drops-content-range")
      if status == 206 && mutant?("206-multipart-no-boundary")
        headers = headers.each_with_object({}) do |(name, value), out|
          out[name] = name.casecmp?("content-type") && value.to_s.downcase.start_with?("multipart/byteranges") ? "multipart/byteranges" : value
        end
      end
      headers = headers.reject { |name, _| name.casecmp?("etag") } if status == 206 && mutant?("206-drops-etag")
      headers = headers.reject { |name, _| name.casecmp?("content-range") } if status == 416 && mutant?("416-drops-content-range")
      no_content ||= connect_ok
      # An application whose content-length is not the length of its body:
      # a longer body is cut to the declared length, and after a shorter one
      # the connection is closed, so that the client sees the response is
      # incomplete and misframes nothing that follows.
      declared = headers.find { |name, _| name.casecmp?("content-length") }&.last
      declared = declared.first if declared.is_a?(Array) && declared.size == 1
      cut_short = false
      if !no_content && declared.is_a?(String) && declared.match?(/\A\d+\z/)
        if content.bytesize > declared.to_i
          content = content.byteslice(0, declared.to_i) unless mutant?("long-body-overrun")
        elsif content.bytesize < declared.to_i && !mutant?("short-body-keep-open")
          cut_short = true
          persist = false
        end
      end
      lines = headers.flat_map do |name, value|
        if mutant?("fold-set-cookie") && name.casecmp?("set-cookie") && value.is_a?(Array)
          ["#{name}: #{value.join(", ")}\r\n"]
        elsif mutant?("last-response-header-wins") && !name.casecmp?("set-cookie") && value.is_a?(Array)
          ["#{name}: #{value.last}\r\n"]
        else
          Array(value).map { |v| "#{name}: #{v}\r\n" }
        end
      end.join
      lines += "sec-websocket-protocol: chat\r\n" if mutant?("adds-subprotocol") && env.key?("HTTP_UPGRADE")
      lines += headers.select { |name, _| name.casecmp?("content-type") }.map { |n, v| "#{n}: #{v}\r\n" }.join if mutant?("duplicate-content-type")
      lines = "#{date_line}#{lines}" unless headers.keys.any? { |k| k.casecmp?("date") }
      lines += "via: 1.1 toy\r\n" if mutant?("adds-via")
      lines += "te: trailers\r\n" if mutant?("adds-te-response")
      lines += "x-get-only: 1\r\n" if mutant?("get-only-field") && env["REQUEST_METHOD"] == "GET"
      lines += "sec-websocket-extensions: permessage-deflate\r\n" if mutant?("adds-extensions") && env.key?("HTTP_UPGRADE")
      if mutant?("guess-content-type") && !headers.keys.any? { |k| k.casecmp?("content-type") } && !content.empty?
        lines += "content-type: text/html\r\n"
      end
      lines += "content-length: 7\r\n" if status == 304 && mutant?("304-content-length")
      lines += "content-type: text/html\r\n" if status == 304 && mutant?("304-content-type")
      framing = ""
      trailers = ""
      trailers = "content-type: text/plain\r\n" if mutant?("trailer-content-type")
      trailers = "x-checksum: 1\r\n" if mutant?("undeclared-trailer")
      chunked = mutant?("always-chunked") || mutant?("chunked-to-http10") || mutant?("length-and-chunked") ||
                mutant?("double-chunked") || !trailers.empty? || (!http10 && !response_body.respond_to?(:to_ary))
      if status == 204 && mutant?("length-in-204")
        framing = "content-length: 0\r\n"
      elsif mutant?("http10-empty-no-length") && http10 && content.empty?
        persist = false
      elsif !no_content && !headers.keys.any? { |k| k.casecmp?("content-length") }
        if mutant?("gzip-te-keep-open") && !http10
          framing = "transfer-encoding: gzip\r\n"
        elsif mutant?("unsolicited-gzip-te") && !http10
          framing = "transfer-encoding: gzip, chunked\r\n"
          content = "#{content.bytesize.to_s(16)}\r\n#{content}\r\n".b unless content.empty?
          content = "#{content}0\r\n#{trailers}\r\n".b
        elsif mutant?("close-delimited") && !http10
          persist = false
        elsif chunked
          framing = mutant?("double-chunked") ? "transfer-encoding: chunked, chunked\r\n" : "transfer-encoding: chunked\r\n"
          framing += "content-length: #{content.bytesize}\r\n" if mutant?("length-and-chunked")
          content = "#{content.bytesize.to_s(16)}\r\n#{content}\r\n".b unless content.empty?
          content = "#{content}0\r\n#{trailers}\r\n".b
        else
          # The size of an Array body is known before the head is sent.
          framing = "content-length: #{content.bytesize}\r\n"
        end
      end
      connection = persist ? (http10 ? "connection: keep-alive\r\n" : "") : "connection: close\r\n"
      connection = "" if mutant?("close-without-announcing")
      connection = "connection: close\r\n" if mutant?("keep-open-after-close")
      connection = "connection: , close\r\n" if !persist && mutant?("connection-empty-element")
      connection = "connection: close, date\r\n" if !persist && mutant?("connection-names-date")
      connection += "keep-alive: timeout=5\r\n" if persist && mutant?("keep-alive-unlisted")
      payload = no_content && !(head_request && mutant?("head-body")) ? "" : content
      version = mutant?("echo-version") ? @sent_version : "HTTP/1.1"
      reason = mutant?("no-reason-space") ? "" : " OK"
      @response_started = true
      client.write("#{version} #{status}#{reason}\r\n#{lines}#{framing}#{connection}\r\n#{payload}")
      response_body.close if response_body.respond_to?(:close) && close_body && mutant?("500-after-body-close")
      :cut_short if cut_short || !persist
    end

    # Strip hop-by-hop framing headers supplied by the application (Transfer-Encoding,
    # Connection and fields named by Connection), honoring Connection: close.
    def normalize_app_hop_headers(headers, persist)
      app_conn = headers.select { |n, _| n.casecmp?("connection") }
                        .flat_map { |_, v| Array(v) }
                        .flat_map { |v| v.split(",") }
                        .map { |o| o.strip.downcase }
                        .reject(&:empty?)
      if app_conn.include?("close") && !mutant?("app-connection-close-keep-open")
        persist = false
      end
      keep_te = mutant?("app-te-with-cl") && headers.keys.any? { |k| k.casecmp?("content-length") }
      drop = keep_te ? [] : ["transfer-encoding"]
      unless mutant?("app-connection-close-keep-open")
        drop << "connection"
        drop.concat(app_conn)
      end
      filtered = headers.reject { |n, _| drop.include?(n.downcase) }
      [filtered, persist]
    end

    # Whether a field of the application's has a name that is not a token or
    # a value with CR, LF or NUL in it.
    def unwritable_field?(name, value)
      !name.to_s.b.match?(TOKEN) || Array(value).any? { |v| v.to_s.b.match?(/[\r\n\0]/n) }
    end

    # Read up to the end of the next head. Returns the head, or nil if the
    # client goes away or stalls first.
    def read_head(client)
      until (index = @buffer.index("\r\n\r\n"))
        unless client.wait_readable(mutant?("eager-dispatch") || mutant?("408-no-close") ? 0.05 : 10)
          raise RequestTimeout if mutant?("408-no-close") && !@buffer.empty?

          return eager_head
        end

        chunk = read_more(client) or return nil
        @buffer.chomp!("\r") if mutant?("split-crlf")
        @buffer << chunk
        # RFC 9112 §2.2: ignore empty lines before a request, however they arrive.
        @buffer = @buffer.sub(/\A(?:\r\n)+/n, "")
        if @buffer.bytesize > 65_536
          raise UriTooLong if @buffer[/\A[^\r\n]*/n].bytesize > 8000

          raise BadRequest
        end
      end
      head = @buffer.byteslice(0, index)
      @buffer = @buffer.byteslice(index + 4..)
      head
    end

    def eager_head
      return nil unless mutant?("eager-dispatch")

      index = @buffer.rindex("\r\n")
      return nil unless index

      head = @buffer.byteslice(0, index)
      @buffer = "".b
      head
    end

    def read_more(client)
      client.read_nonblock(65_536)
    rescue IO::WaitReadable
      ""
    rescue EOFError, SystemCallError
      nil
    end

    # Make sure at least +n+ octets are buffered; raise Closed if the client
    # goes away first.
    def fill(client, n)
      while @buffer.bytesize < n
        raise Closed unless client.wait_readable(10)

        chunk = read_more(client)
        raise Closed if chunk.nil?

        @buffer << chunk
      end
    end

    # Read the request body. The octets of the body are removed from the
    # buffer, so the next request starts after it.
    def read_body(client, env, framing)
      if framing[:chunked]
        mutant?("raw-chunked-body") ? raw_chunked(client) : dechunk(client, env)
      else
        length = framing[:length]
        if mutant?("truncated-body")
          client.wait_readable(0.3)
          @buffer << (read_more(client) || "")
          length = [length, @buffer.bytesize].min
        end
        fill(client, length)
        body = @buffer.byteslice(0, length)
        @buffer = @buffer.byteslice(length..)
        body
      end
    end

    def buffer_bytesize = @buffer.bytesize

    def consume_buffer(n)
      @buffer = @buffer.byteslice(n..)
    end

    def read_exact_available(client, max)
      if @buffer.empty?
        raise Closed unless client.wait_readable(10)

        chunk = read_more(client)
        raise Closed if chunk.nil?

        @buffer << chunk
      end
      take = [@buffer.bytesize, max].min
      data = @buffer.byteslice(0, take)
      @buffer = @buffer.byteslice(take..)
      data
    end

    def read_chunk_header(client, ext_bytes)
      line = chunk_line(client)
      line = line.rstrip if mutant?("lenient-chunk-line")
      size_text = line[/\A\h+/n]
      raise BadRequest unless size_text && line.byteslice(size_text.bytesize..).match?(CHUNK_EXT)

      ext_bytes += line.bytesize - size_text.bytesize
      raise BadRequest if ext_bytes > 4096

      size = size_text.to_i(16)
      size %= 2**32 if mutant?("chunk-size-wrap")
      [size, ext_bytes]
    end

    def consume_chunk_crlf(client)
      fill(client, 2)
      raise BadRequest unless @buffer.byteslice(0, 2) == "\r\n"

      @buffer = @buffer.byteslice(2..)
    end

    def buffer_has_complete_chunked?(chunk_remaining, ext_bytes)
      pos = 0
      rem = chunk_remaining
      buf = @buffer
      loop do
        if rem.positive?
          return false if buf.bytesize < pos + rem + 2
          return false unless buf.byteslice(pos + rem, 2) == "\r\n"

          pos += rem + 2
          rem = 0
        end
        idx = buf.index("\r\n", pos)
        return false unless idx

        line = buf.byteslice(pos, idx - pos)
        size_text = line[/\A\h+/n]
        return false unless size_text

        size = size_text.to_i(16)
        pos = idx + 2
        if size.zero?
          return !buf.index("\r\n", pos).nil?
        end
        rem = size
      end
    end

    def chunk_line(client)
      until (index = @buffer.index("\r\n"))
        raise BadRequest if @buffer.include?("\n")

        fill(client, @buffer.bytesize + 1)
      end
      line = @buffer.byteslice(0, index)
      @buffer = @buffer.byteslice(index + 2..)
      raise BadRequest if line.match?(/[\r\n]/n)

      line
    end

    CHUNK_EXT = /\A(?:[ \t]*;[ \t]*[#{TCHAR}]+(?:[ \t]*=[ \t]*(?:[#{TCHAR}]+|"(?:[^"\\\x00-\x08\x0a-\x1f\x7f]|\\[\t \x21-\x7e\x80-\xff])*"))?)*\z/n

    def dechunk(client, env)
      out = String.new(encoding: Encoding::BINARY)
      ext_bytes = 0
      loop do
        line = chunk_line(client)
        line = line.rstrip if mutant?("lenient-chunk-line")
        size_text = line[/\A\h+/n]
        raise BadRequest unless size_text && line.byteslice(size_text.bytesize..).match?(CHUNK_EXT)

        ext_bytes += line.bytesize - size_text.bytesize
        raise BadRequest if ext_bytes > 4096

        size = size_text.to_i(16)
        size %= 2**32 if mutant?("chunk-size-wrap")
        if size.zero?
          trailers(client, env)
          return out
        end
        fill(client, size + 2)
        raise BadRequest unless @buffer.byteslice(size, 2) == "\r\n"

        out << @buffer.byteslice(0, size)
        @buffer = @buffer.byteslice(size + 2..)
      end
    end

    def trailers(client, env)
      loop do
        line = chunk_line(client)
        return if line.empty?

        name, value = line.split(":", 2)
        raise BadRequest unless value && name.match?(TOKEN)
        raise BadRequest if value.match?(/[\x00-\x08\x0a-\x1f\x7f]/n) && !mutant?("trailer-ctl")

        env["HTTP_#{name.upcase.tr("-", "_")}"] = value.strip if mutant?("merge-trailers")
      end
    end

    def raw_chunked(client)
      start = String.new(encoding: Encoding::BINARY)
      loop do
        index = @buffer.index("0\r\n\r\n")
        if index && (index.zero? || @buffer.byteslice(index - 2, 2) == "\r\n")
          start << @buffer.byteslice(0, index + 5)
          @buffer = @buffer.byteslice(index + 5..)
          return start
        end
        fill(client, @buffer.bytesize + 1)
      end
    end

    def parse(head)
      raise BadRequest if head.match?(/\r(?!\n)|(?<!\r)\n/n)

      request_line, *field_lines = head.split("\r\n", -1)
      raise BadRequest if mutant?("short-request-line") && request_line.to_s.bytesize > 1024
      method, target, minor = parse_request_line(request_line.to_s)
      fields = parse_fields(unfold(field_lines))
      raise BadRequest if mutant?("expect-400") && fields.any? { |n, v| n == "expect" && !v.casecmp?("100-continue") }
      framing = check_fields(fields, minor)
      [build_env(method, target, minor, fields), framing]
    end

    def unfold(lines)
      return lines unless mutant?("unfold-without-space") || mutant?("unfold-with-space")

      sep = mutant?("unfold-with-space") ? " " : ""
      lines.each_with_object([]) do |line, out|
        line.match?(/\A[ \t]/n) && !out.empty? ? out.last << sep << line.sub(/\A[ \t]+/n, "") : out << line.dup
      end
    end

    def parse_request_line(line)
      if mutant?("missing-version") && (m = line.match(/\A([#{TCHAR}]+) ([^ ]+)\z/n))
        return [m[1], m[2], "1"]
      end

      m = line.match(
        if mutant?("accept-version-major")
          %r{\A([#{TCHAR}]+) ([^ ]+) HTTP/\d\.(\d)\z}n
        elsif mutant?("accept-multi-digit-version")
          %r{\A([#{TCHAR}]+) ([^ ]+) HTTP/1\.(\d+)\z}n
        else
          %r{\A([#{TCHAR}]+) ([^ ]+) HTTP/1\.(\d)\z}n
        end
      )
      # RFC 1945 Appendix B: be tolerant of whitespace in an HTTP/1.0 request line.
      m ||= line.match(%r{\A[ \t\v\f]*([#{TCHAR}]+)[ \t\v\f]+([^ \t\v\f]+)[ \t\v\f]+HTTP/1\.(0)[ \t\v\f]*\z}n) unless mutant?("strict-http10-line")
      raise BadRequest unless m
      method, target, minor = m.captures
      raise UriTooLong if line.bytesize > 8000 && target.bytesize >= method.bytesize
      raise BadRequest if line.bytesize > 8000 || method.bytesize > 64
      @sent_version = "HTTP/1.#{minor}"
      minor = "1" if minor.to_i > 1
      raise BadRequest if target.match?(/[\x00-\x20\x7f]/n) && !mutant?("control-in-target")
      raise(mutant?("own-301-no-location") ? MovedPermanently : BadRequest) if target.include?("#")

      if method == "CONNECT"
        if mutant?("connect-any-port")
          raise BadRequest unless target.match?(/\A(?:\[[^\]]+\]|[A-Za-z0-9.\-]+):\d*\z/n)
        elsif mutant?("connect-port-overflow")
          raise BadRequest unless target.match?(/\A(?:\[[^\]]+\]|[A-Za-z0-9.\-]+):\d+\z/n)
        else
          raise BadRequest unless valid_connect_target?(target)
        end
      elsif (absolute = target.match(%r{\A(https?)://(.*)\z}in))
        raise BadRequest if mutant?("reject-absolute-form")

        scheme = absolute[1]
        rest = absolute[2]
        authority = rest[/\A[^\/?#]*/n]
        path = rest.byteslice(authority.bytesize..)
        if authority.include?("@")
          if mutant?("bad-userinfo")
            hostport = authority.rpartition("@").last
          else
            userinfo, hostport = authority.split("@", 2)
            raise BadRequest if hostport.include?("@")
            raise BadRequest unless userinfo.match?(/\A(?:[A-Za-z0-9\-._~!$&'()*+,;=:]|%\h\h)*\z/n)
            raise BadRequest unless mutant?("deliver-userinfo")
          end
        else
          hostport = authority
        end
        raise BadRequest if (hostport.empty? || hostport.start_with?(":")) && !mutant?("accept-empty-host")
        raise BadRequest unless valid_host?(hostport) || mutant?("accept-empty-host")

        @scheme = scheme if mutant?("scheme-from-target")
        @authority = hostport
        unless mutant?("absolute-form-raw")
          target = path.start_with?("/") ? path : "/#{path}"
          checked = mutant?("control-in-target") ? target.gsub(/[\x00-\x1f\x7f]/n, "") : target
          raise BadRequest unless checked.match?(%r{\A/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*(?:\?[A-Za-z0-9\-._~!$&'()*+,;=:@/?%]*)?\z}n)
        end
      elsif target.match?(/\A[A-Za-z][A-Za-z0-9+.\-]*:/n) &&
            !valid_connect_target?(target)
        # An absolute-form target for an origin the toy does not serve.
        raise Misdirected
      elsif target == "*"
        raise BadRequest unless method == "OPTIONS" || mutant?("deliver-asterisk")
      else
        # Origin-form: path and query of pchar, "/" and "?" (RFC 9112 §3.2.1).
        # The mutant lets control octets through this check too.
        checked = mutant?("control-in-target") ? target.gsub(/[\x00-\x1f\x7f]/n, "") : target
        raise BadRequest unless checked.match?(%r{\A/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*(?:\?[A-Za-z0-9\-._~!$&'()*+,;=:@/?%]*)?\z}n)
      end
      raise BadRequest if target.match?(/%(?!\h\h)/n)

      method = method.upcase if mutant?("upcase-method")
      [method, target, minor]
    end

    def parse_fields(lines)
      @long_field = lines.any? { |line| line.bytesize > 8000 }
      unless mutant?("431-unnamed")
        total = lines.sum { |l| l.bytesize + 2 }
        raise BadRequest if @long_field || lines.length > 100 || total > 16000
      end
      lines.filter_map do |line|
        name, value = line.split(":", 2)
        if value.nil?
          next if mutant?("ignore-bad-field-line")

          raise BadRequest
        end
        name = name.sub(/[ \t]+\z/, "") if mutant?("ws-before-colon")
        raise BadRequest unless name.match?(TOKEN)
        raise BadRequest if name.bytesize > 256 && !mutant?("431-unnamed")
        raise BadRequest if name.include?("_") && !mutant?("underscore-collision")
        ctl_re = if mutant?("keep-nul")
                   /[\x01-\x08\x0a-\x1f\x7f]/n
                 elsif mutant?("keep-ctl")
                   /\x00/n
                 else
                   /[\x00-\x08\x0a-\x1f\x7f]/n
                 end
        raise BadRequest if value.match?(ctl_re)

        value = value.sub(/\A[ \t]+/n, "")
        value = value.sub(/[ \t]+\z/n, "") unless mutant?("keep-trailing-ows")
        [name.downcase, value]
      end
    end

    # Validate Host and the framing fields. Returns the body framing.
    def check_fields(fields, minor)
      hosts = fields.select { |name, _| name == "host" }.map(&:last)
      raise BadRequest if hosts.length > 1 && !mutant?("duplicate-host")
      raise BadRequest if hosts.empty? && minor == "1" && !mutant?("no-host-check")
      raise BadRequest if hosts.length == 1 && !valid_host?(hosts.first) && !mutant?("host-not-validated")

      lengths = fields.select { |name, _| name == "content-length" }.map(&:last)
      codings = fields.select { |name, _| name == "transfer-encoding" }.map(&:last)
      unless mutant?("lenient-content-length")
        # A list of equal values, empty elements ignored (RFC 9112 §6.3).
        values = lengths.flat_map { |v| v.split(",", -1) }.map(&:strip).reject(&:empty?)
        raise BadRequest if lengths.length > 1 || values.empty? && !lengths.empty? ||
                            !values.all? { |v| v.match?(/\A[0-9]+\z/) } || values.uniq.length > 1
        lengths = values.uniq
      end
      if codings.empty? || (mutant?("content-length-over-chunked") && !lengths.empty?)
        return { chunked: false, length: lengths.first.to_i, close: false }
      end
      return { chunked: false, length: 0, close: false } if mutant?("ignore-transfer-coding") && codings.map(&:downcase) != ["chunked"] && minor == "1"
      members = codings.flat_map { |c| split_list(c) }
      raise BadRequest if mutant?("strict-list") && members.any?(&:empty?)

      members = members.reject(&:empty?)
      unless mutant?("bad-te-syntax")
        raise BadRequest unless members.all? { |m| m.match?(TRANSFER_CODING) }
      end
      names = members.map { |m| m[/\A[#{TCHAR}]*/n].downcase }
      raise BadRequest unless names.last == "chunked" && minor == "1" && (lengths.empty? || mutant?("deliver-te-and-cl"))
      raise BadRequest if names.count("chunked") > 1 && !mutant?("duplicate-request-chunked")
      raise BadRequest if !members.last.match?(TOKEN) && !mutant?("deliver-chunked-params") && !mutant?("bad-te-syntax")
      if names.length > 1 && !(mutant?("strip-gzip-te") && names == %w[gzip chunked])
        raise(mutant?("unknown-coding-400") ? BadRequest : NotImplemented)
      end

      { chunked: true, length: nil, close: !lengths.empty? }
    end

    TRANSFER_CODING = /\A[#{TCHAR}]+(?:[ \t]*;[ \t]*[#{TCHAR}]+[ \t]*=[ \t]*(?:[#{TCHAR}]+|"(?:[^"\\\x00-\x08\x0a-\x1f\x7f]|\\[\t \x21-\x7e\x80-\xff])*"))*\z/n

    # Split on commas outside RFC 9110 §5.6.4 quoted-strings and trim OWS.
    def split_list(value)
      out = []
      cur = String.new(encoding: Encoding::BINARY)
      in_quote = false
      escaped = false
      value.each_byte do |b|
        if in_quote
          cur << b
          if escaped
            escaped = false
          elsif b == 92
            escaped = true
          elsif b == 34
            in_quote = false
          end
        elsif b == 44
          out << cur.sub(/\A[ \t]+/n, "").sub(/[ \t]+\z/n, "")
          cur = String.new(encoding: Encoding::BINARY)
        else
          in_quote = true if b == 34
          cur << b
        end
      end
      out << cur.sub(/\A[ \t]+/n, "").sub(/[ \t]+\z/n, "")
      out
    end

    def valid_connect_target?(target)
      if target.start_with?("[")
        m = target.match(/\A\[([^\]]+)\]:(\d+)\z/n)
        return false unless m && ip_literal?(m[1])

        m[2].to_i.between?(1, 65_535)
      else
        m = target.match(/\A([^:]+):(\d+)\z/n)
        return false unless m && !m[1].empty? && m[1].match?(REG_NAME)

        m[2].to_i.between?(1, 65_535)
      end
    end

    H16 = /\A\h{1,4}\z/n
    DEC_OCTET = /\A(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\z/n

    # IPv6address or IPvFuture (RFC 3986 §3.2.2).
    def ip_literal?(inner)
      return inner.match?(/\A[vV]\h+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+\z/n) if inner.match?(/\A[vV]/n)

      left, right, extra = inner.split("::", -1)
      return false if extra

      pieces = lambda do |part, last|
        return 0 if part.nil? || part.empty?

        groups = part.split(":", -1)
        tail = groups.last
        ipv4 = last && tail.include?(".") && tail.split(".", -1).then { |o| o.length == 4 && o.all? { |x| x.match?(DEC_OCTET) } }
        return nil unless groups[0...-1].all? { |g| g.match?(H16) } && (ipv4 || tail.match?(H16))

        groups.length + (ipv4 ? 1 : 0)
      end
      if right.nil?
        pieces.call(left, true) == 8
      else
        a = pieces.call(left, false)
        b = pieces.call(right, true)
        !a.nil? && !b.nil? && a + b <= 7
      end
    end

    def valid_host?(value)
      if value.start_with?("[")
        return value.match?(/\A\[[0-9A-Fa-f:.]+\](?::\d*)?\z/n) if mutant?("loose-ipv6")

        m = value.match(/\A\[([^\]]*)\](?::\d*)?\z/n)
        !m.nil? && ip_literal?(m[1])
      else
        host, port = value.split(":", 2)
        host.to_s.match?(REG_NAME) && (port.nil? || port.match?(/\A\d*\z/))
      end
    end

    def build_env(method, target, minor, fields)
      path, query = target.split("?", 2)
      path = target if mutant?("path-includes-query")
      path = path.gsub(/%([0-9a-fA-F]{2})/n) { [Regexp.last_match(1)].pack("H2") } if mutant?("decode-path")
      env = {
        "REQUEST_METHOD" => method,
        "SCRIPT_NAME" => "",
        "PATH_INFO" => path,
        "QUERY_STRING" => mutant?("drop-query") ? "" : query.to_s,
        "SERVER_NAME" => "127.0.0.1",
        "SERVER_PORT" => mutant?("wrong-server-port") ? "80" : @port.to_s,
        "SERVER_PROTOCOL" => mutant?("protocol-always-1.1") ? "HTTP/1.1" : "HTTP/1.#{minor}",
        "rack.url_scheme" => @scheme || "http"
      }
      env.delete("SERVER_PORT") if mutant?("omit-server-port")
      env["CONTENT_LENGTH"] = "0" if mutant?("content-length-zero") && fields.none? { |n, _| %w[content-length transfer-encoding].include?(n) }
      env["GATEWAY_INTERFACE"] = :"CGI/1.1" if mutant?("symbol-cgi-value")
      env["rack.after_reply"] = [] if mutant?("reserved-rack-key")
      env["rack.logger"] = Object.new if mutant?("bad-logger")
      env["rack.session"] = Object.new if mutant?("bad-session")
      env["rack.multipart.buffer_size"] = 0 if mutant?("bad-multipart-buffer-size")
      env["rack.multipart.tempfile_factory"] = Object.new if mutant?("bad-multipart-tempfile-factory")
      env["rack.multipart.tempfile_factory"] = ->(_filename, _content_type) { Object.new } if mutant?("bad-multipart-tempfile-factory-return")
      fields.each do |name, value|
        key = name.upcase.tr("-", "_")
        next if key == "CONTENT_LENGTH" && env.key?("CONTENT_LENGTH") && !mutant?("lenient-content-length")

        env["HTTP_CONTENT_LENGTH"] = value if key == "CONTENT_LENGTH" && mutant?("http-content-length")
        key = "HTTP_#{key}" unless %w[CONTENT_TYPE CONTENT_LENGTH].include?(key)
        # Cookie lines combine as one cookie-string (RFC 6265 §5.4).
        separator = key == "HTTP_COOKIE" && !mutant?("comma-join-cookie") ? "; " : ","
        env[key] = env.key?(key) && !mutant?("last-field-wins") ? "#{env[key]}#{separator}#{value}" : value
      end
      # A Content-Length list of equal values is delivered as the one value.
      if env["CONTENT_LENGTH"]&.include?(",") && !mutant?("lenient-content-length")
        env["CONTENT_LENGTH"] = env["CONTENT_LENGTH"].split(",").map(&:strip).reject(&:empty?).first
      end
      env["HTTP_HOST"] = @authority if @authority && !mutant?("host-header-over-target")
      env.delete("HTTP_IF_NONE_MATCH") if mutant?("drop-if-none-match")
      unless mutant?("no-rack-errors")
        env["rack.errors"] = mutant?("broken-rack-errors") ? BrokenErrorStream.new : $stderr
      end
      connection_options = fields.select { |n, _| n == "connection" }
                                 .flat_map { |_, v| v.split(",") }
                                 .map { |t| t.strip.downcase }
      if (upgrade = env["HTTP_UPGRADE"]) && (minor == "1" || mutant?("upgrade-in-1.0")) &&
         (connection_options.include?("upgrade") || mutant?("upgrade-in-1.0"))
        tokens = upgrade.split(",").map(&:strip).reject(&:empty?)
        env["rack.protocol"] = mutant?("protocol-string") ? upgrade : tokens
      end
      env["rack.hijack"] = Object.new if mutant?("uncallable-hijack")
      if mutant?("naive-host-split") && (host = env["HTTP_HOST"])
        env["SERVER_NAME"], env["SERVER_PORT"] = host.split(":", 2)
        env.delete("SERVER_PORT") if env["SERVER_PORT"].nil?
      end
      env
    end
  end
end

if $PROGRAM_NAME == __FILE__
  port = ARGV[ARGV.index("--port") + 1].to_i
  mutation = (i = ARGV.index("--mutation")) && ARGV[i + 1]
  RackProof::ToyServer.new(port: port, mutation: mutation).run
end
