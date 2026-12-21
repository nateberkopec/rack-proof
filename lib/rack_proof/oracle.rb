# frozen_string_literal: true

require "json"
require "open3"
require_relative "bytes"

module RackProof
  # Client for the Lean oracle executable.
  #
  # The oracle is the only source of conformance expectations. This class
  # speaks its JSON protocol and wraps the answers; it adds no judgment.
  class Oracle
    PROTOCOL = 1
    DEFAULT_PATH = File.expand_path("../../formal/.lake/build/bin/rackproof-oracle", __dir__)

    class Error < StandardError; end

    # A verbatim passage of a pinned source.
    Quote = Data.define(:document, :section, :text)

    # +quotes+ are the passages the requirement rests on, +text+ says in plain
    # words what the oracle enforces, and +policy+ is the section of the Rack
    # Proof Security Policy for project policy.
    Requirement = Data.define(:id, :category, :level, :source, :text, :quotes, :policy)
    Request = Data.define(:method, :target, :version, :fields)
    HttpExpectation = Data.define(:method, :protocol, :host_override, :fields, :absent_fields)

    # What the environment must hold for one key. +permitted+ is a list of
    # patterns; a pattern is a list of segments that must appear in order,
    # separated by one or more spaces. An ordinary value is one segment.
    # +regex+, when set, is a further permitted form decided by the oracle.
    EnvExpectation = Data.define(:key, :permitted, :requirement, :presence, :presence_requirement, :regex) do
      def permits?(value)
        permitted.any? { |pattern| EnvExpectation.match?(pattern, value) } ||
          (!regex.nil? && Regexp.new(regex.b).match?(value.b))
      end

      # The permitted values with single spaces, for display.
      def values = permitted.map { |pattern| pattern.join(" ") } + (regex ? ["a value matching /#{regex}/"] : [])

      def self.match?(pattern, value)
        rest = value.b
        pattern.each_with_index do |segment, i|
          if i.positive?
            spaces = rest[/\A +/n] or return false
            rest = rest.byteslice(spaces.bytesize..)
          end
          return false unless rest.start_with?(segment)

          rest = rest.byteslice(segment.bytesize..)
        end
        rest.empty?
      end
    end

    # What may happen on the connection after a request: :next (the next
    # request starts +offset+ octets after the start of this one), :close (the
    # server must close the connection) or :stop (the server must deliver
    # nothing further). +requirement+ is cited for :close and :stop.
    # +close_option+ is cited when a response with the close option is not
    # the last; for :next, +may_close+ and +close_announced+ when the server
    # closes before answering a further request.
    After = Data.define(:kind, :offset, :requirement, :close_option, :may_close, :close_announced, :non_persistent_close) do
      def self.from(raw)
        new(kind: raw.fetch("kind").to_sym, offset: raw["offset"], requirement: raw["requirement"],
            close_option: raw["close_option"], may_close: raw["may_close"], close_announced: raw["close_announced"],
            non_persistent_close: raw["non_persistent_close"])
      end
    end

    # What the response to a delivered request must look like. +content+ is
    # :none, :application, :tunnel, :verbatim, :server_error, :cut_short
    # (the application's body, shorter than the Content-Length it declared:
    # the response stays incomplete) or :abandoned (the client goes away
    # before the response ends). +content_prefix+, when set, is how many
    # leading octets of the application's body the content is.
    ResponseExpectation = Data.define(:status, :content, :content_requirement, :headers, :headers_requirement,
                                      :joinable_headers, :multi_header_requirement,
                                      :early_hints, :early_hints_requirement,
                                      :forbidden, :length_of_application_body, :no_interim,
                                      :announce_close, :version_requirement, :same_fields_as,
                                      :expect_continue, :expect_continue_close_announced,
                                      :content_length_must_be, :same_validators_as, :content_prefix,
                                      :early_response) do
      def self.from(raw)
        new(status: raw.fetch("status"), content: raw.fetch("content").to_sym,
            content_requirement: raw.fetch("content_requirement"),
            headers: raw.fetch("headers").map { |n, v| [Bytes.unhex(n), Bytes.unhex(v)] },
            headers_requirement: raw.fetch("headers_requirement"),
            joinable_headers: raw.fetch("joinable_headers", []).map { |n| Bytes.unhex(n) },
            multi_header_requirement: raw["multi_header_requirement"],
            early_hints: raw.fetch("early_hints", []).map { |hs| hs.map { |n, v| [Bytes.unhex(n), Bytes.unhex(v)] } },
            early_hints_requirement: raw["early_hints_requirement"],
            forbidden: raw.fetch("forbidden").map { |f| [Bytes.unhex(f.fetch("name")), f.fetch("requirement")] },
            length_of_application_body: raw["length_of_application_body"], no_interim: raw["no_interim"],
            announce_close: raw["announce_close"], version_requirement: raw.fetch("version_requirement"),
            same_fields_as: raw["same_fields_as"], expect_continue: raw["expect_continue"],
            expect_continue_close_announced: raw["expect_continue_close_announced"],
            content_length_must_be: raw["content_length_must_be"], same_validators_as: raw["same_validators_as"],
            content_prefix: raw["content_prefix"], early_response: raw["early_response"])
      end
    end

    # The oracle's outcome for the first request of a connection, and, in
    # +continuations+, for what may follow it. +kind+ is :accept, :reject,
    # :incomplete, :unsupported, :choice (a server conforms if it satisfies
    # any one of the +alternatives+) or :discouraged (permitted, but a server
    # that takes this path does not follow the cited recommendation).
    Verdict = Data.define(:kind, :raw) do
      def self.from(raw) = new(kind: raw.fetch("verdict").to_sym, raw: raw)

      def accept? = kind == :accept
      def reject? = kind == :reject
      def incomplete? = kind == :incomplete
      def unsupported? = kind == :unsupported
      def choice? = kind == :choice
      def discouraged? = kind == :discouraged

      def consumed = raw.fetch("consumed")
      def reason = raw["reason"]
      def detail = raw["detail"]
      def requirement = raw["requirement"]
      def response = raw["response"]
      def statuses = raw.fetch("statuses", [])
      def http_keys = raw.fetch("http_keys")
      def http_keys_requirement = raw.fetch("http_keys_requirement")
      def invoke_requirement = raw.fetch("invoke_requirement")
      def response_requirement = raw.fetch("response_requirement")
      def body = Bytes.unhex(raw.fetch("body"))
      def body_requirement = raw.fetch("body_requirement")
      def after = raw["after"] && After.from(raw["after"])
      def expected_response = ResponseExpectation.from(raw.fetch("response"))

      def alternatives = raw.fetch("alternatives").map { |a| Verdict.from(a) }

      # The outcome a :discouraged verdict permits.
      def outcome = Verdict.from(raw.fetch("outcome"))

      # offset => verdict for the request starting there.
      def continuations
        raw.fetch("continuations", []).to_h { |c| [c.fetch("offset"), Verdict.from(c.fetch("next"))] }
      end

      # This verdict and every verdict nested in it, continuations excluded.
      def flatten
        case kind
        when :choice then [self, *alternatives.flat_map(&:flatten)]
        when :discouraged then [self, *outcome.flatten]
        else [self]
        end
      end

      # Every leaf outcome of this request.
      def leaves = flatten.reject { |v| v.choice? || v.discouraged? }

      # Every verdict reachable on the connection, continuations included.
      def each_on_connection(&block)
        return enum_for(:each_on_connection) unless block

        flatten.each(&block)
        continuations.each_value { |v| v.each_on_connection(&block) }
      end

      def env = expectations("env")
      def facts = expectations("facts")

      def expectations(name)
        raw.fetch(name, []).map do |e|
          EnvExpectation.new(key: e.fetch("key"),
                             permitted: e.fetch("permitted").map { |p| p.map { |h| Bytes.unhex(h) } },
                             requirement: e.fetch("requirement"),
                             presence: e.fetch("presence").to_sym,
                             presence_requirement: e["presence_requirement"], regex: e["regex"])
        end
      end

      def absent
        raw.fetch("absent").map { |a| [a.fetch("key"), a.fetch("requirement")] }
      end

      def request
        r = raw.fetch("request")
        Request.new(method: Bytes.unhex(r.fetch("method")), target: Bytes.unhex(r.fetch("target")),
                    version: r.fetch("version"),
                    fields: r.fetch("fields").map { |n, v| [Bytes.unhex(n), Bytes.unhex(v)] })
      end

      def http
        h = raw["http"]
        return nil unless h

        parse_single = lambda do |key, obj|
          EnvExpectation.new(
            key: key,
            permitted: obj.fetch("permitted").map { |p| p.map { |x| Bytes.unhex(x) } },
            requirement: obj.fetch("requirement"),
            presence: :required, presence_requirement: nil, regex: nil
          )
        end
        host_obj = h.fetch("host_override")
        host_override = if host_obj.fetch("permitted").empty?
                          nil
                        else
                          EnvExpectation.new(
                            key: "host",
                            permitted: host_obj.fetch("permitted").map { |p| p.map { |x| Bytes.unhex(x) } },
                            requirement: host_obj.fetch("requirement"),
                            presence: :optional, presence_requirement: nil, regex: nil
                          )
                        end
        fields = h.fetch("fields").map do |f|
          EnvExpectation.new(
            key: Bytes.unhex(f.fetch("name")),
            permitted: f.fetch("permitted").map { |p| p.map { |x| Bytes.unhex(x) } },
            requirement: f.fetch("requirement"),
            presence: f.fetch("presence").to_sym,
            presence_requirement: f["presence_requirement"], regex: nil
          )
        end
        absent_fields = h.fetch("absent_fields").map { |a| [Bytes.unhex(a.fetch("name")), a.fetch("requirement")] }
        HttpExpectation.new(
          method: parse_single.call("method", h.fetch("method")),
          protocol: parse_single.call("protocol", h.fetch("protocol")),
          host_override: host_override,
          fields: fields,
          absent_fields: absent_fields
        )
      end
    end

    def self.path
      ENV.fetch("RACK_PROOF_ORACLE", DEFAULT_PATH)
    end

    def initialize(path: self.class.path)
      unless File.executable?(path)
        raise Error, "Lean oracle not found at #{path}. Build it with `rake oracle` " \
                     "(or `cd formal && lake build`), or set RACK_PROOF_ORACLE."
      end
      @stdin, @stdout, @wait = Open3.popen2(path)
      @stdin.sync = true
      @stdin.set_encoding(Encoding::UTF_8)
      @stdout.set_encoding(Encoding::UTF_8)
      @next_id = 0
      @lock = Mutex.new
      @verdicts = {}
    end

    # The oracle's verdict on a client byte stream.
    # +respond+ is what the application returns to every request (see
    # Scenario#respond); nil means the probe application's own response.
    def judge(input, respond: nil)
      verdict(remembered({ "op" => "judge", "input" => Bytes.hex(input) }.merge(respond_args(respond))))
    end

    # The oracle's verdict on a byte stream delivered in the given fragments.
    def judge_chunks(chunks, respond: nil)
      verdict(remembered({ "op" => "judge", "chunks" => chunks.map { |c| Bytes.hex(c) } }.merge(respond_args(respond))))
    end

    # Every requirement the oracle can cite, keyed by identifier.
    def requirements
      @requirements ||= call("op" => "requirements").fetch("requirements").to_h do |r|
        [r.fetch("id"), Requirement.new(id: r.fetch("id"), category: r.fetch("category").to_sym,
                                        level: r.fetch("level").to_sym, source: r.fetch("source"),
                                        text: r.fetch("text"), policy: r["policy"],
                                        quotes: r.fetch("quotes").map do |q|
                                          Quote.new(document: q.fetch("document"), section: q.fetch("section"),
                                                    text: q.fetch("text"))
                                        end)]
      end
    end

    # Evaluate a recorded connection transcript against the oracle's verdict
    # tree in Lean (`RackProof.Rack.checkConnection`). Returns
    # [findings, unsupported?]. Set non_persistent only for a server known
    # to have no support for persistent connections.
    def check(input:, exchange:, records:, respond: nil, mode: :rack, judge_written: true, non_persistent: false)
      payload = {
        "op" => "check",
        "input" => Bytes.hex(input),
        "mode" => mode.to_s,
        "judge_written" => judge_written,
        "non_persistent" => non_persistent,
        "raw" => Bytes.hex(exchange.raw),
        "closed" => !!exchange.closed,
        "reset" => !!exchange.reset,
        "half_closed" => !!exchange.half_closed,
        "from" => exchange.from.to_i,
        "until" => exchange.to.to_i,
        "waits" => (exchange.waits || []).map { |sent, val| [sent.to_i, val.is_a?(String) ? Bytes.hex(val) : !!val] },
        "records" => records.map { |raw_line| encode_record(raw_line) }
      }.merge(respond_args(respond))
      reply = call(payload)
      findings = reply.fetch("findings").map do |f|
        Finding.new(requirement: f.fetch("requirement"), message: f.fetch("message"),
                    expected: f.fetch("expected"), observed: f.fetch("observed"))
      end
      [findings, !!reply.fetch("unsupported")]
    end

    def close
      @stdin.close unless @stdin.closed?
      @wait.value
    end

    private

    def verdict(reply)
      Verdict.from(reply)
    end

    def encode_record(raw_line)
      parsed = JSON.parse(raw_line)
      rec = { "raw" => Bytes.hex(raw_line) }
      rec["env"] = parsed["env"] if parsed.key?("env")
      rec["facts"] = parsed["facts"] if parsed.key?("facts")
      rec["body"] = parsed["body"] if parsed.key?("body")
      rec["http"] = parsed["http"] if parsed.key?("http")
      rec
    end

    def respond_args(respond)
      return {} unless respond
      return { "respond" => respond.map { |one| respond_args(one).fetch("respond") } } if respond.is_a?(Array)

      { "respond" => { "status" => respond.status, "reads_body" => respond.reads_body, "body_kind" => respond.body_kind,
                       "response_finished" => respond.response_finished, "raise_error" => respond.raise_error,
                       "write_errors" => respond.write_errors, "input_mode" => respond.input_mode,
                       "gate_hints" => respond.gate_hints, "early_response" => respond.early_response,
                       "headers" => Response.wire_headers(respond.headers).map { |n, v| [Bytes.hex(n), Bytes.hex(v)] } }
                     .merge(respond.protocol ? { "protocol" => Bytes.hex(respond.protocol) } : {})
                     .merge(respond.body ? { "body" => Bytes.hex(respond.body) } : {})
                     .merge(respond.early_hints ? { "early_hints" => respond.early_hints.map { |hs| Response.wire_headers(hs).map { |n, v| [Bytes.hex(n), Bytes.hex(v)] } } } : {}) }
    end

    # How the octets a server wrote for one request break the rules for a
    # response as written: +request+ is the request's octets (or what stands
    # in its place), +message+ any 1xx responses and the final response with
    # its content, +own+ whether the server wrote it without invoking the
    # application, +closed+ whether the connection closed after it, and
    # +from+..+to+ the seconds since 1970 the exchange took.
    def check_response(request:, message:, own:, closed:, from:, to:, respond: nil)
      reply = call({ "op" => "response", "request" => Bytes.hex(request), "message" => Bytes.hex(message),
                     "own" => own, "closed" => closed, "from" => from, "until" => to }.merge(respond_args(respond)))
      reply.fetch("violations").map do |v|
        Finding.new(requirement: v.fetch("requirement"), message: v.fetch("message"),
                    expected: v.fetch("expected"), observed: v.fetch("observed"))
      end
    end

    # A verdict depends on nothing but the request, so a scenario judged again
    # (by another test, or for another server) is answered from memory. The
    # reply is kept as text and parsed afresh, so callers share nothing.
    def remembered(request)
      key = JSON.generate(request)
      line = @lock.synchronize { @verdicts[key] }
      return JSON.parse(line) if line

      reply = call(request)
      @lock.synchronize { @verdicts[key] = JSON.generate(reply.except("id")) }
      reply
    end

    def call(request)
      id = nil
      line = @lock.synchronize do
        id = (@next_id += 1)
        @stdin.puts(JSON.generate(request.merge("protocol" => PROTOCOL, "id" => id)))
        @stdout.gets
      end
      raise Error, "the oracle exited unexpectedly" unless line

      reply = JSON.parse(line)
      raise Error, "oracle error: #{reply["error"]}" if reply.key?("error")
      raise Error, "oracle protocol #{reply["protocol"].inspect}, expected #{PROTOCOL}" unless reply["protocol"] == PROTOCOL
      raise Error, "oracle answered request #{reply["id"].inspect}, expected #{id}" unless reply["id"] == id

      reply
    end
  end
end
