# frozen_string_literal: true

require_relative "scenario"

module RackProof
  # Generates request scenarios from a seed.
  #
  # The generator builds a syntactically ordinary request and then, some of
  # the time, damages it in one of the ways real clients and attackers do. It
  # has no notion of what the right answer is: every generated input is
  # judged by the oracle. Inputs the oracle does not cover are reported as
  # unsupported, so widening the generator can never widen what counts as
  # passing.
  class Generator
    METHODS = %w[GET GET GET HEAD POST PUT DELETE OPTIONS PATCH].freeze
    PATH_CHARS = [*"a".."z", *"A".."Z", *"0".."9", "-", ".", "_", "~", "!", "$", "&", "'", "(", ")",
                  "*", "+", ",", ";", "=", ":", "@", "%41", "%2F", "%20", "%c3%a9"].freeze
    QUERY_CHARS = (PATH_CHARS + ["/", "?", "=", "&"]).freeze
    NAMES = %w[Accept User-Agent Accept-Encoding Accept-Language Cookie Referer Cache-Control
               If-None-Match X-Request-Id X-Forwarded-For Authorization Content-Type Connection
               X-A x-lower X-UPPER X.Dot X!Bang X-1].freeze
    VALUE_CHARS = [*"a".."z", *"A".."Z", *"0".."9", " ", " ", "\t", ",", ";", "=", "/", "\"", "(",
                   ")", ":", "*", "-", "\xE9".b, "\xFF".b].freeze
    OWS = ["", "", " ", " ", "  ", "\t", " \t "].freeze

    # Ways to damage or vary a single request. Each returns the octets to send.
    MUTATIONS = {
      drop_host: ->(g, r) { g.render(r, fields: r[:fields].reject { |n, _| n.casecmp?("host") }) },
      duplicate_host: lambda { |g, r|
        g.render(r, fields: r[:fields] + [[%w[Host host HOST].sample(random: g.random), "other.example"]])
      },
      ipv6_host: lambda { |g, r|
        host = %w[[::1]:8080 [::ffff:192.0.2.1] [::ffff:192.0.2.1]:8080].sample(random: g.random)
        g.render(g.replace_host(r, host))
      },
      ipvfuture_host: ->(g, r) { g.render(g.replace_host(r, "[v1.fe80::a+en1]")) },
      invalid_ipv6_host: lambda { |g, r|
        host = %w[[1::2::3] [1:2:3:4:5:6:7:8:9] [::1]:abc].sample(random: g.random)
        g.render(g.replace_host(r, host))
      },
      space_before_colon: ->(g, r) { g.damage_field(r) { |n, v| "#{n}#{[" ", "\t", "  "].sample(random: g.random)}:#{v}" } },
      no_colon: ->(g, r) { g.damage_field(r) { |n, _| n } },
      empty_name: ->(g, r) { g.damage_field(r) { |_, v| ":#{v}" } },
      bad_name: ->(g, r) { g.damage_field(r) { |n, v| "#{n}#{["(", ")", "@", "[", "/", "\"", "{"].sample(random: g.random)}x:#{v}" } },
      bad_content_length: lambda { |g, r|
        base = g.without_body(r)
        g.render(base, fields: base[:fields] + [["Content-Length", ["abc", "-1", "1 2", "+0", "0x0", "0.0", ""].sample(random: g.random)]])
      },
      conflicting_content_length: lambda { |g, r|
        base = g.without_body(r)
        g.render(base, fields: base[:fields] + [%w[Content-Length 0], %w[content-length 5]])
      },
      repeated_content_length: lambda { |g, r|
        base = g.without_body(r)
        extra = [[%w[Content-Length 0], %w[content-length 0]], [["Content-Length", "0, 0"]], [["Content-Length", "0,0,0"]]].sample(random: g.random)
        g.render(base, fields: base[:fields] + extra)
      },
      content_length_leading_zero: lambda { |g, r|
        base = g.without_body(r)
        cl, body = [%w[05 hello], ["00", ""]].sample(random: g.random)
        g.render(base, method: %w[POST PUT PATCH].sample(random: g.random),
                       fields: base[:fields] + [["Content-Length", cl]], body: body.b)
      },
      content_length_overflow: lambda { |g, r|
        base = g.without_body(r)
        g.render(base, method: "POST", version: "HTTP/1.1",
                       fields: base[:fields] + [["Content-Length", "18446744073709551621"]], body: "hello".b)
      },
      control_in_target: lambda { |g, r|
        g.render(r, target: r[:target].dup.insert(g.random.rand(1..r[:target].length), ["\x00", "\x01", "\x7f", "\x1b", "\t"].sample(random: g.random)))
      },
      missing_version: ->(g, r) { g.render(r, version: nil) },
      bad_version: ->(g, r) { g.render(r, version: %w[HTTP/1.1x http/1.1 HTTP/1 HTTP/11 HTTPS/1.1 HTTP/1.1.1].sample(random: g.random)) },
      other_version: ->(g, r) { g.render(r, version: %w[HTTP/2.0 HTTP/1.2 HTTP/0.9 HTTP/3.0 HTTP/1.9].sample(random: g.random)) },
      extra_word: ->(g, r) { g.render(r, target: "#{r[:target]} extra") },
      double_space: ->(g, r) { g.render(r).sub(" ", "  ") },
      tab_separator: ->(g, r) { g.render(r).sub(" ", "\t") },
      lowercase_method: ->(g, r) { g.render(r, method: r[:method].downcase) },
      odd_method: ->(g, r) { g.render(r, method: %w[TRACE PROPFIND MKCOL G(T GE:T].sample(random: g.random)) },
      connect: ->(g, r) { g.render(g.without_body(r), method: "CONNECT", target: "example.com:443") },
      connect_bad_port: lambda { |g, r|
        target = %w[example.com: example.com:abc example.com].sample(random: g.random)
        g.render(g.without_body(r), method: "CONNECT", target: target, version: "HTTP/1.1")
      },
      truncate: lambda { |g, r|
        bytes = g.render(r)
        bytes.byteslice(0, g.random.rand(0...bytes.bytesize))
      },
      bare_lf: ->(g, r) { g.render(r).gsub("\r\n", "\n") },
      one_bare_lf: ->(g, r) { g.render(g.without_body(r)).sub("\r\n", "\n") },
      bare_cr: ->(g, r) { g.damage_field(r) { |n, v| "#{n}:#{v}\rx" } },
      obs_fold: ->(g, r) { g.damage_field(r) { |n, v| "#{n}:#{v}\r\n#{[" ", "\t", "  "].sample(random: g.random)}folded" } },
      whitespace_before_fields: ->(g, r) { g.render(r).sub("\r\n", "\r\n ignored\r\n") },
      leading_crlf: ->(g, r) { "\r\n#{g.render(r)}" },
      nul_in_value: ->(g, r) { g.damage_field(r) { |n, v| "#{n}:#{v}\x00y" } },
      control_in_value: ->(g, r) { g.damage_field(r) { |n, v| "#{n}:#{v}\x01y" } },
      underscore_name: ->(g, r) { g.render(r, fields: r[:fields] + [%w[X_Under score]]) },
      underscore_collision: ->(g, r) { g.render(r, fields: r[:fields] + [%w[X-Dup real], %w[X_Dup spoofed]].shuffle(random: g.random)) },
      repeated_singleton: ->(g, r) { g.render(r, fields: r[:fields] + [%w[User-Agent one], %w[user-agent two]]) },
      repeated_cookie: ->(g, r) { g.render(r, fields: r[:fields] + [%w[Cookie a=1], %w[cookie b=2]]) },
      expect_continue: ->(g, r) { g.render(r, fields: r[:fields] + [%w[Expect 100-continue]]) },
      expect_other: ->(g, r) { g.render(r, fields: r[:fields] + [%w[Expect something]]) },
      chunked_and_content_length: lambda { |g, r|
        c = g.with_chunked(g.without_body(r))
        g.render(c, version: "HTTP/1.1", fields: c[:fields] + [%w[Content-Length 3]])
      },
      transfer_encoding_not_chunked: lambda { |g, r|
        base = g.without_body(r)
        g.render(base, fields: base[:fields] + [["Transfer-Encoding", ["gzip", "chunked, gzip", "identity"].sample(random: g.random)]])
      },
      transfer_coding_unknown: lambda { |g, r|
        c = g.with_chunked(g.without_body(r))
        g.render(c, version: "HTTP/1.1", fields: c[:fields].map { |n, v| n == "Transfer-Encoding" ? [n, "gzip, chunked"] : [n, v] })
      },
      chunked_in_http10: ->(g, r) { g.render(g.with_chunked(g.without_body(r)), version: "HTTP/1.0") },
      chunk_size_trailing_space: ->(g, r) { g.render_chunked(r, "5 \r\nhello\r\n0\r\n\r\n") },
      chunk_ext_bare_semicolon: ->(g, r) { g.render_chunked(r, "5;\r\nhello\r\n0\r\n\r\n") },
      chunk_ext_quoted: ->(g, r) { g.render_chunked(r, "5;a=\"x;y\\\"z\"\r\nhello\r\n0\r\n\r\n") },
      chunk_size_bare_lf: ->(g, r) { g.render_chunked(r, "5\nhello\r\n0\r\n\r\n") },
      chunk_data_missing_crlf: ->(g, r) { g.render_chunked(r, "5\r\nhelloX\r\n0\r\n\r\n") },
      chunk_trailer_smuggling: lambda { |g, r|
        trailer = ["Host: evil.example", "Content-Length: 99"].sample(random: g.random)
        g.render_chunked(r, "5\r\nhello\r\n0\r\n#{trailer}\r\n\r\n")
      },
      chunk_size_overflow: ->(g, r) { g.render_chunked(r, "100000005\r\nhello\r\n0\r\n\r\n") },
      absolute_target: ->(g, r) { g.render(r, target: "#{%w[http https HTTP].sample(random: g.random)}://example.com#{r[:target]}") },
      absolute_target_mismatched_host: ->(g, r) { g.render(r, target: "#{%w[http https].sample(random: g.random)}://other.example#{r[:target]}") },
      absolute_target_empty_path: ->(g, r) { g.render(r, target: "http://other.example") },
      absolute_target_userinfo: ->(g, r) { g.render(r, target: "http://user:pass@example.com#{r[:target]}") },
      absolute_target_empty_host: ->(g, r) { g.render(r, target: "http://:80#{r[:target]}") },
      asterisk_target: ->(g, r) { g.render(r, method: "OPTIONS", target: "*") },
      fragment_target: ->(g, r) { g.render(r, target: "#{r[:target]}#frag") },
      bad_percent: ->(g, r) { g.render(r, target: "#{r[:target]}%zz") },
      oversized_method: ->(g, r) { g.render(g.without_body(r), method: "A" * 65, version: "HTTP/1.1") },
      oversized_header_name: lambda { |g, r|
        base = g.without_body(r)
        g.render(base, version: "HTTP/1.1", fields: base[:fields] + [["X-#{"n" * 256}", "v"]])
      },
      oversized_header_line: lambda { |g, r|
        base = g.without_body(r)
        g.render(base, version: "HTTP/1.1", fields: base[:fields] + [["X-Long", "v" * 8000]])
      },
      oversized_field_count: lambda { |g, r|
        base = g.without_body(r)
        many = Array.new(105) { |i| ["X-F#{i}", i.to_s] }
        g.render(base, version: "HTTP/1.1", fields: base[:fields] + many)
      }
    }.freeze

    MULTI_REQUEST_SHAPES = %i[
      pipelined_get_get
      pipelined_head_get
      pipelined_cl_post_get
      pipelined_chunked_post_get
      pipelined_non_carryover
      sequential_steps
      connection_close_then_next
      http10_default_close_then_next
      http10_keep_alive_then_next
      unread_body_then_get
      smuggle_te_cl_then_next
      smuggle_cl_cl_then_next
      smuggle_malformed_chunked_then_next
    ].freeze

    RESPONSE_VARIATIONS = %i[
      status_204
      status_304
      status_404
      head_with_body
      repeated_set_cookie
      rack_hidden_header
      body_array
      body_enumerable
      body_each_and_call
      body_streaming
      response_finished
      early_hints
    ].freeze

    # Axes for the deterministic pairwise application-response framing matrix
    # (issues #58 and #137). Keep-alive cells pair the response with a
    # follow-up request on the same connection so framing desyncs and missing
    # connection closes are observed.
    ADVERSARIAL_RESPONSE_PROTOCOLS = %i[
      http10_close
      http10_keepalive
      http11_keepalive
      http11_close
    ].freeze
    ADVERSARIAL_RESPONSE_STATUSES = [100, 101, 200, 204, 205, 304, 500].freeze
    ADVERSARIAL_RESPONSE_METHODS = %w[GET HEAD].freeze
    ADVERSARIAL_RESPONSE_BODY_KINDS = %i[
      array_empty
      array_nonempty
      enumerable
      enumerable_no_close
      to_path
      streaming
      hijack_partial
      protocol_upgrade
      each_raises
      call_raises
      close_raises
    ].freeze
    ADVERSARIAL_RESPONSE_FRAMING = %i[
      none
      cl_valid
      cl_mismatch_short
      cl_mismatch_long
      cl_malformed
      cl_array_single
      te_chunked
      te_gzip
      te_empty
      te_then_cl
      cl_then_te
      conn_close
      conn_keep_alive
      date_valid
      early_hints
      early_hints_array
    ].freeze

    ADVERSARIAL_RESPONSE_AXES = [
      ADVERSARIAL_RESPONSE_PROTOCOLS,
      ADVERSARIAL_RESPONSE_STATUSES,
      ADVERSARIAL_RESPONSE_METHODS,
      ADVERSARIAL_RESPONSE_BODY_KINDS,
      ADVERSARIAL_RESPONSE_FRAMING
    ].freeze

    # High-value multi-way anchor rows seeded into the pairwise covering array.
    # Each has a distinct (body_kind, framing) pair so seeding preserves the
    # 176-row size while guaranteeing critical 3+-way framing interactions
    # (HTTP/1.0 keep-alive with unknown length, empty 304, HTTP/1.0 early hints,
    # mid-stream raises on keep-alive, TE+CL ordering, and 101/100 edge cases).
    ADVERSARIAL_RESPONSE_SEEDS = [
      [:http10_keepalive, 200, "GET", :streaming, :none],
      [:http10_keepalive, 200, "GET", :streaming, :conn_keep_alive],
      [:http10_keepalive, 200, "GET", :enumerable, :none],
      [:http11_keepalive, 304, "GET", :array_empty, :none],
      [:http10_close, 200, "GET", :array_nonempty, :early_hints_array],
      [:http11_keepalive, 200, "GET", :each_raises, :none],
      [:http11_keepalive, 200, "GET", :call_raises, :none],
      [:http11_keepalive, 200, "GET", :array_nonempty, :te_then_cl],
      [:http11_keepalive, 200, "GET", :array_nonempty, :cl_then_te],
      [:http11_keepalive, 101, "GET", :hijack_partial, :none],
      [:http11_keepalive, 101, "GET", :protocol_upgrade, :none],
      [:http11_keepalive, 100, "GET", :array_empty, :cl_valid]
    ].freeze

    # Deterministic 2-way (pairwise) covering array over +domains+ using IPOG
    # (In-Parameter-Order-General). Every pair of values across every pair of
    # domains appears in at least one returned tuple. Optional +seeds+ are
    # locked in first so targeted higher-way interactions stay guaranteed.
    def self.pairwise_cover(domains, seeds: [])
      return [[]] if domains.empty?
      return domains[0].map { |v| [v] } if domains.size == 1

      order = domains.each_index.sort_by { |i| [-domains[i].size, i] }
      ordered = order.map { |i| domains[i] }
      ordered_seeds = seeds.map { |s| order.map { |i| s[i] } }.uniq
      seeded_pairs = {}
      rows = []
      ordered_seeds.each do |seed|
        pair = [seed[0], seed[1]]
        seeded_pairs[pair] = true
        rows << pair
      end
      ordered[0].product(ordered[1]).each do |pair|
        rows << pair unless seeded_pairs[pair]
      end

      (2...ordered.size).each do |k|
        dom = ordered[k]
        uncovered = {}
        (0...k).each do |j|
          ordered[j].each { |vj| dom.each { |vk| uncovered[[j, vj, vk]] = true } }
        end

        # Horizontal growth: lock seed columns first, then extend remaining
        # rows greedily, rotating ties for balanced column distribution.
        rows.each_with_index do |row, r_idx|
          if r_idx < ordered_seeds.size
            vk = ordered_seeds[r_idx][k]
            row << vk
            (0...k).each { |j| uncovered.delete([j, row[j], vk]) }
            next
          end
          best_v = nil
          best_gain = -1
          dom.size.times do |offset|
            vk = dom[(r_idx + offset) % dom.size]
            gain = 0
            (0...k).each { |j| gain += 1 if uncovered[[j, row[j], vk]] }
            if gain > best_gain
              best_gain = gain
              best_v = vk
            end
          end
          row << best_v
          (0...k).each { |j| uncovered.delete([j, row[j], best_v]) }
        end

        # Vertical growth: add rows for any pairs still uncovered.
        next if uncovered.empty?

        extra = []
        until uncovered.empty?
          (j, vj, vk), = uncovered.first
          placed = false
          extra.each do |erow|
            next unless erow[k] == vk && (erow[j].nil? || erow[j] == vj)

            erow[j] = vj
            placed = true
            (0...k).each { |c| uncovered.delete([c, erow[c], vk]) unless erow[c].nil? }
            break
          end
          next if placed

          erow = Array.new(k + 1)
          erow[j] = vj
          erow[k] = vk
          extra << erow
          uncovered.delete([j, vj, vk])
        end
        extra.each do |erow|
          (0...k).each { |c| erow[c] = ordered[c][0] if erow[c].nil? }
          rows << erow
        end
      end

      rows.map do |row|
        out = Array.new(domains.size)
        order.each_with_index { |orig_i, pos| out[orig_i] = row[pos] }
        out
      end
    end

    # Deterministic pairwise covering matrix across protocol & connection,
    # status codes, HTTP methods, Rack body kinds, and app-supplied headers
    # & early hints. Keep-alive cells pair with a follow-up request.
    def self.adversarial_response_matrix
      generator = new(seed: 0)
      pairwise_cover(ADVERSARIAL_RESPONSE_AXES, seeds: ADVERSARIAL_RESPONSE_SEEDS).map do |protocol, status, method, body_kind, framing|
        id = "generated/adversarial-response/#{protocol}/#{status}/#{method}/#{body_kind}/#{framing}"
        generator.build_adversarial_response_scenario(
          id,
          protocol: protocol,
          status: status,
          method: method,
          body_kind: body_kind,
          framing: framing,
          offer_upgrade: status == 101 || body_kind == :protocol_upgrade,
          splits: [],
          clean_wire: true
        )
      end
    end

    attr_reader :random

    def initialize(seed:, mutation_rate: 0.45)
      @seed = seed
      @random = Random.new(seed)
      @mutation_rate = mutation_rate
    end

    # The first +count+ scenarios for this seed. The same seed always yields
    # the same scenarios.
    def take(count)
      Array.new(count) { |i| scenario(i) }
    end

    def scenario(index)
      id = "generated/#{@seed}/#{index}"
      roll = @random.rand
      if roll < 0.22
        multi_request_scenario(id)
      elsif roll < 0.37
        response_variation_scenario(id)
      elsif roll < 0.47
        adversarial_response_framing_scenario(id)
      elsif roll < 0.53
        half_close_scenario(id)
      else
        single_request_scenario(id)
      end
    end

    def build(with_body: true, clean_fields: false, version: nil, method: nil)
      chars = clean_fields ? PATH_CHARS - ["%2F"] : PATH_CHARS
      target = "/#{Array.new(@random.rand(0..3)) { segment(chars, 1..8) }.join("/")}"
      target += "/" if @random.rand < 0.2
      target += "?#{segment(QUERY_CHARS, 0..16)}" if @random.rand < 0.5
      fields = if clean_fields
                 pool = NAMES - ["Connection"]
                 pool.sample(@random.rand(0..4), random: @random).map { |n| [n, value] }
               else
                 Array.new(@random.rand(0..5)) { [NAMES.sample(random: @random), value] }
               end
      fields.insert(@random.rand(0..fields.length), [%w[Host Host host HOST hOsT].sample(random: @random), "example.com"])
      req_version = version || (@random.rand < 0.75 ? "HTTP/1.1" : "HTTP/1.0")
      req_method = method || METHODS.sample(random: @random)
      request = { method: req_method, target: target, version: req_version, fields: fields, body: "".b }
      return request unless with_body

      case @random.rand
      when 0...0.15 then with_content_length(request)
      when 0.15...0.27 then request[:version] == "HTTP/1.1" ? with_chunked(request) : request
      else request
      end
    end

    # The request with a body framed by Content-Length.
    def with_content_length(request, body: nil)
      body ||= payload
      request.merge(method: %w[POST PUT PATCH].sample(random: @random), body: body.b,
                    fields: request[:fields] + [["Content-Length", body.bytesize.to_s]])
    end

    # The request with a chunked body.
    def with_chunked(request, body: nil)
      body = (body || payload).dup.b
      wire = "".b
      until body.empty?
        piece = body.slice!(0, @random.rand(1..[body.bytesize, 9].min))
        size = piece.bytesize.to_s(16)
        size = size.upcase if @random.rand < 0.3
        wire << "#{size}#{";ext=1" if @random.rand < 0.15}\r\n".b << piece << "\r\n".b
      end
      wire << "0\r\n#{"X-Trailer: t\r\n" if @random.rand < 0.2}\r\n".b
      request.merge(method: %w[POST PUT PATCH].sample(random: @random), body: wire,
                    fields: request[:fields] + [["Transfer-Encoding", "chunked"]])
    end

    def without_body(request)
      framing = %w[content-length transfer-encoding]
      request.merge(body: "".b, fields: request[:fields].reject { |n, _| framing.include?(n.downcase) })
    end

    def replace_host(request, host)
      fields = request[:fields].map { |n, v| n.casecmp?("host") ? [n, host] : [n, v] }
      request.merge(fields: fields)
    end

    def render_chunked(request, wire)
      base = without_body(request)
      render(base, method: "POST", version: "HTTP/1.1",
                   fields: base[:fields] + [["Transfer-Encoding", "chunked"]], body: wire.b)
    end

    def render(request, **overrides)
      r = request.merge(overrides)
      line = [r[:method], r[:target], r[:version]].compact.join(" ")
      fields = r[:fields].map { |name, v| "#{name}:#{pad}#{v}#{pad}\r\n" }.join
      "#{line}\r\n#{fields}\r\n".b + r[:body]
    end

    # Render with one field line replaced by whatever the block returns.
    def damage_field(request)
      victim = @random.rand(request[:fields].length)
      lines = request[:fields].each_with_index.map do |(name, v), i|
        i == victim ? yield(name, " #{v}") : "#{name}: #{v}"
      end
      "#{[request[:method], request[:target], request[:version]].join(" ")}\r\n#{lines.map { |l| "#{l}\r\n" }.join}\r\n".b + request[:body]
    end

    # Build one adversarial app-response framing scenario across protocol &
    # connection, status, method, Rack body kind, and app-supplied headers /
    # early hints. Keep-alive protocols pair with a follow-up GET on the same
    # connection so framing desyncs and missing closes are observed.
    def build_adversarial_response_scenario(id, status:, framing:, protocol: :http11_keepalive, method: "GET",
                                            body_kind: :array_nonempty, offer_upgrade: nil, splits: nil,
                                            clean_wire: false)
      version = protocol.to_s.start_with?("http10") ? "HTTP/1.0" : "HTTP/1.1"
      keepalive = protocol.to_s.end_with?("keepalive")
      offer_upgrade = (status == 101 || body_kind == :protocol_upgrade) if offer_upgrade.nil?

      first_fields = [["Host", "example.com"]]
      first_fields << ["If-None-Match", "\"v1\""] if status == 304
      conn_tokens = []
      conn_tokens << "keep-alive" if protocol == :http10_keepalive
      conn_tokens << "close" if protocol == :http11_close
      conn_tokens << "upgrade" if offer_upgrade
      first_fields << ["Connection", conn_tokens.join(", ")] unless conn_tokens.empty?
      first_fields << ["Upgrade", "custom"] if offer_upgrade

      renderer = clean_wire ? method(:render_clean) : method(:render)
      first_req = renderer.call({ method: method, target: "/first", version: version, fields: first_fields, body: "".b })

      raw_body =
        case body_kind
        when :array_empty, :protocol_upgrade then ""
        when :hijack_partial
          # Partial hijack hands the raw socket to the application; avoid
          # writing app-side bytes on responses where HTTP forbids content.
          (method == "HEAD" || [204, 205, 304].include?(status)) ? "" : "hello"
        else "hello"
        end
      actual_body_kind =
        case body_kind
        when :array_empty, :array_nonempty, :protocol_upgrade then "array"
        else body_kind.to_s
        end
      protocol_opt = body_kind == :protocol_upgrade ? "custom" : nil

      base_headers = case status
                     when 200, 500 then [["content-type", "text/plain"]]
                     when 304 then [["etag", "\"v1\""]]
                     when 101 then offer_upgrade ? [%w[connection upgrade], %w[upgrade custom]] : []
                     else []
                     end
      framing_headers, early_hints = adversarial_framing_headers(framing, body_bytesize: raw_body.bytesize)
      first_resp = Response.new(
        status: status,
        headers: base_headers + framing_headers,
        body: raw_body,
        body_kind: actual_body_kind,
        protocol: protocol_opt,
        early_hints: early_hints
      )
      description = "generated adversarial app-response framing: protocol=#{protocol} status=#{status} " \
                    "method=#{method} body_kind=#{body_kind} framing=#{framing}"
      if keepalive
        followup_req = renderer.call({ method: "GET", target: "/after", version: version,
                                       fields: [["Host", "example.com"]], body: "".b })
        followup_resp = Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "after")
        if splits
          input = (first_req + followup_req).b
          Scenario.new(id: id, input: input, splits: splits, respond: [first_resp, followup_resp],
                       description: description)
        else
          pipelined_scenario(id, [first_req, followup_req], respond: [first_resp, followup_resp],
                             description: description)
        end
      else
        Scenario.new(id: id, input: first_req.b, splits: splits || splits(first_req.b), respond: first_resp,
                     description: description)
      end
    end

    private

    def render_clean(request)
      line = [request[:method], request[:target], request[:version]].compact.join(" ")
      fields = request[:fields].map { |name, v| "#{name}: #{v}\r\n" }.join
      "#{line}\r\n#{fields}\r\n".b + request[:body]
    end

    def adversarial_response_framing_scenario(id)
      protocol = ADVERSARIAL_RESPONSE_PROTOCOLS.sample(random: @random)
      status = ADVERSARIAL_RESPONSE_STATUSES.sample(random: @random)
      method = ADVERSARIAL_RESPONSE_METHODS.sample(random: @random)
      body_kind = ADVERSARIAL_RESPONSE_BODY_KINDS.sample(random: @random)
      framing = ADVERSARIAL_RESPONSE_FRAMING.sample(random: @random)
      offer_upgrade = if body_kind == :protocol_upgrade
                        true
                      elsif status == 101
                        @random.rand < 0.7
                      else
                        false
                      end
      build_adversarial_response_scenario(id, protocol: protocol, status: status, method: method,
                                          body_kind: body_kind, framing: framing, offer_upgrade: offer_upgrade)
    end

    def adversarial_framing_headers(framing, body_bytesize: 5)
      len = body_bytesize.to_s
      case framing
      when :none then [[], nil]
      when :cl_valid then [[["content-length", len]], nil]
      when :cl_mismatch_short then [[%w[content-length 2]], nil]
      when :cl_mismatch_long then [[%w[content-length 10]], nil]
      when :cl_malformed then [[%w[content-length 2abc]], nil]
      when :cl_array_single then [[["content-length", [len]]], nil]
      when :te_chunked then [[%w[transfer-encoding chunked]], nil]
      when :te_gzip then [[%w[transfer-encoding gzip]], nil]
      when :te_empty then [[["transfer-encoding", ""]], nil]
      when :te_then_cl then [[%w[transfer-encoding chunked], ["content-length", len]], nil]
      when :cl_then_te then [[["content-length", len], %w[transfer-encoding chunked]], nil]
      when :conn_close then [[%w[connection close]], nil]
      when :conn_keep_alive then [[%w[connection keep-alive]], nil]
      when :date_valid then [[["date", "Wed, 21 Oct 2015 07:28:00 GMT"]], nil]
      when :early_hints then [[], [[["link", "</style.css>; rel=preload; as=style"]]]]
      when :early_hints_array
        [[], [[["link", ["</a.css>; rel=preload; as=style", "</b.js>; rel=preload; as=script"]]]]]
      else raise ArgumentError, "unknown framing variant: #{framing.inspect}"
      end
    end

    def single_request_scenario(id)
      request = build
      mutation = @random.rand < @mutation_rate ? MUTATIONS.keys.sample(random: @random) : nil
      input = (mutation ? MUTATIONS.fetch(mutation).call(self, request) : render(request)).b
      Scenario.new(id: id, input: input, splits: splits(input),
                   description: mutation ? "generated request, damaged: #{mutation}" : "generated request")
    end

    def half_close_scenario(id)
      if @random.rand < 0.65
        request = build(with_body: @random.rand < 0.3, clean_fields: true)
        input = render(request).b
        Scenario.new(id: id, input: input, splits: splits(input), half_close: true,
                     description: "generated request with half-close")
      else
        base = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "POST")
        input = if @random.rand < 0.5
                  render(base, fields: base[:fields] + [["Content-Length", "10"]], body: "hello".b)
                else
                  render_chunked(base, "5\r\nhel")
                end
        Scenario.new(id: id, input: input, splits: splits(input), half_close: true,
                     description: "generated truncated body with half-close")
      end
    end

    def response_variation_scenario(id)
      kind = RESPONSE_VARIATIONS.sample(random: @random)
      request, respond = build_response_variation(kind)
      input = render(request).b
      Scenario.new(id: id, input: input, splits: splits(input), respond: respond,
                   description: "generated request with response variation: #{kind}")
    end

    def build_response_variation(kind)
      case kind
      when :status_204
        [build(with_body: false, clean_fields: true, method: %w[DELETE GET].sample(random: @random)),
         Response.new(status: 204, headers: [], body: "")]
      when :status_304
        req = build(with_body: false, clean_fields: true, method: "GET")
        req = req.merge(fields: req[:fields].reject { |n, _| n.casecmp?("if-none-match") } + [["If-None-Match", "\"v1\""]])
        [req, Response.new(status: 304, headers: [["etag", "\"v1\""]], body: "")]
      when :status_404
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 404, headers: [["content-type", "text/plain"], ["content-length", "9"]], body: "not found")]
      when :head_with_body
        headers = [["content-type", "text/plain"]]
        headers << ["content-length", "5"] if @random.rand < 0.5
        body_kind = @random.rand < 0.3 ? "enumerable" : "array"
        [build(with_body: false, clean_fields: true, method: "HEAD"),
         Response.new(status: 200, headers: headers, body: "hello", body_kind: body_kind)]
      when :repeated_set_cookie
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 200, headers: [["content-type", "text/plain"], ["set-cookie", "a=1"], ["set-cookie", "b=2"]], body: "ok")]
      when :rack_hidden_header
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 200, headers: [["content-type", "text/plain"], ["rack.note", "internal"]], body: "ok")]
      when :body_array
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "hello", body_kind: "array")]
      when :body_enumerable
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "hello", body_kind: "enumerable")]
      when :body_each_and_call
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "hello", body_kind: "each_and_call")]
      when :body_streaming
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "streamed", body_kind: "streaming")]
      when :response_finished
        [build(with_body: false, clean_fields: true, method: "GET"),
         Response.new(status: 200, headers: [["content-type", "text/plain"]], body: "ok", response_finished: true)]
      when :early_hints
        hints = [[["link", "</style.css>; rel=preload; as=style"]]]
        hints << [["link", "</script.js>; rel=preload; as=script"]] if @random.rand < 0.3
        [build(with_body: false, clean_fields: true, method: %w[GET GET HEAD].sample(random: @random)),
         Response.new(status: 200, headers: [["content-type", "text/html"], ["link", "</style.css>; rel=preload; as=style"]],
                      body: "ok", early_hints: hints)]
      end
    end

    def multi_request_scenario(id)
      shape = MULTI_REQUEST_SHAPES.sample(random: @random)
      case shape
      when :pipelined_get_get
        count = @random.rand < 0.25 ? 3 : 2
        reqs = Array.new(count) { render(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")) }
        pipelined_scenario(id, reqs, description: "generated #{count}-request pipelined GETs")
      when :pipelined_head_get
        methods = @random.rand < 0.25 ? %w[HEAD GET HEAD] : %w[HEAD GET]
        reqs = methods.map { |m| render(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: m)) }
        respond = Response.new(status: 200, headers: [["content-type", "text/plain"], ["content-length", "5"]], body: "hello")
        pipelined_scenario(id, reqs, respond: respond, description: "generated pipelined #{methods.join("+")}")
      when :pipelined_cl_post_get
        post = with_content_length(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "POST"))
        get = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")
        reqs = if @random.rand < 0.25
                 [render(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")), render(post), render(get)]
               else
                 [render(post), render(get)]
               end
        pipelined_scenario(id, reqs, description: "generated pipelined POST-with-CL+GET")
      when :pipelined_chunked_post_get
        post = with_chunked(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "POST"))
        get = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")
        pipelined_scenario(id, [render(post), render(get)], description: "generated pipelined chunked-POST+GET")
      when :pipelined_non_carryover
        first = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")
        first = first.merge(fields: first[:fields] + [["X-First", "one"]])
        second = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")
        second = second.merge(fields: second[:fields].reject { |n, _| n.casecmp?("x-first") })
        pipelined_scenario(id, [render(first), render(second)], description: "generated pipelined header non-carryover")
      when :sequential_steps
        count = @random.rand < 0.25 ? 3 : 2
        reqs = Array.new(count) { render(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: %w[GET GET HEAD].sample(random: @random))) }
        steps = reqs.each_with_index.map { |r, i| Step.new(parts: [[r, 0]], wait_for_response: i < reqs.length - 1) }
        Scenario.new(id: id, steps: steps, description: "generated #{count}-request sequential steps")
      when :connection_close_then_next
        first = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")
        first = first.merge(fields: first[:fields] + [["Connection", "close"]])
        second = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")
        if @random.rand < 0.5
          steps = [Step.new(parts: [[render(first), 0]], wait_for_response: true),
                   Step.new(parts: [[render(second), 0]], wait_for_response: false)]
          Scenario.new(id: id, steps: steps, description: "generated Connection: close then sequential request")
        else
          pipelined_scenario(id, [render(first), render(second)], description: "generated Connection: close then pipelined request")
        end
      when :http10_default_close_then_next
        first = build(with_body: false, clean_fields: true, version: "HTTP/1.0", method: "GET")
        first = first.merge(fields: first[:fields].reject { |n, _| n.casecmp?("host") }) if @random.rand < 0.4
        second = build(with_body: false, clean_fields: true, version: "HTTP/1.0", method: "GET")
        pipelined_scenario(id, [render(first), render(second)], description: "generated HTTP/1.0 default-close then second request")
      when :http10_keep_alive_then_next
        first = build(with_body: false, clean_fields: true, version: "HTTP/1.0", method: "GET")
        first = first.merge(fields: first[:fields] + [["Connection", "keep-alive"]])
        second = build(with_body: false, clean_fields: true, version: "HTTP/1.0", method: "GET")
        second = second.merge(fields: second[:fields] + [["Connection", "keep-alive"]])
        pipelined_scenario(id, [render(first), render(second)], description: "generated HTTP/1.0 keep-alive then second request")
      when :unread_body_then_get
        base = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "POST")
        first = if @random.rand < 0.5
                  with_content_length(base, body: "GET /smuggled HTTP/1.1\r\nHost: evil\r\n\r\n")
                else
                  with_chunked(base, body: "unread chunked payload")
                end
        second = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET")
        respond = Response.new(status: 200, headers: [["content-type", "text/plain"], ["content-length", "2"]], body: "ok", reads_body: false)
        pipelined_scenario(id, [render(first), render(second)], respond: respond, description: "generated unread body then GET")
      when :smuggle_te_cl_then_next
        base = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "POST")
        cl, body = [%w[0 0\r\n\r\n], ["6", "0\r\n\r\nX"]].sample(random: @random)
        first = render(base, fields: base[:fields] + [["Content-Length", cl], ["Transfer-Encoding", "chunked"]], body: body.b)
        second = render(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET"))
        pipelined_scenario(id, [first, second], description: "generated 2-request smuggling: TE+CL then GET")
      when :smuggle_cl_cl_then_next
        base = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "POST")
        first = render(base, fields: base[:fields] + [%w[Content-Length 0], %w[Content-Length 5]], body: "hello".b)
        second = render(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET"))
        pipelined_scenario(id, [first, second], description: "generated 2-request smuggling: CL+CL conflict then GET")
      when :smuggle_malformed_chunked_then_next
        base = build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "POST")
        bad_wire = ["zz\r\nhello\r\n0\r\n\r\n", "5 \r\nhello\r\n0\r\n\r\n", "5\r\nhelloX\r\n0\r\n\r\n"].sample(random: @random)
        first = render_chunked(base, bad_wire)
        second = render(build(with_body: false, clean_fields: true, version: "HTTP/1.1", method: "GET"))
        pipelined_scenario(id, [first, second], description: "generated 2-request smuggling: malformed chunked then GET")
      end
    end

    def pipelined_scenario(id, parts, respond: nil, description:)
      input = parts.join.b
      boundaries = []
      offset = 0
      parts[0...-1].each do |part|
        offset += part.bytesize
        boundaries << offset
      end
      Scenario.new(id: id, input: input, splits: splits(input, boundaries: boundaries),
                   respond: respond, description: description)
    end

    def segment(alphabet, length)
      Array.new(@random.rand(length)) { alphabet.sample(random: @random) }.join
    end

    def value
      segment(VALUE_CHARS, 0..12).b.sub(/\A[ \t]+/n, "").sub(/[ \t]+\z/n, "")
    end

    def pad
      OWS.sample(random: @random)
    end

    # A request body: any octets, including ones that look like framing.
    def payload
      Array.new(@random.rand(1..24)) { [@random.rand(256), 13, 10, 48, 97].sample(random: @random) }.pack("C*")
    end

    # Where to split the input across writes. Positions between a CR and its
    # LF, and around request boundaries, are favored: that is where
    # reassembly bugs live.
    def splits(input, boundaries: [])
      return [] if input.bytesize < 2 || @random.rand < 0.35

      interesting = boundaries.dup
      input.each_byte.with_index { |b, i| interesting << i + 1 if b == 13 }
      Array.new(@random.rand(1..4)) do
        if !interesting.empty? && @random.rand < 0.5
          interesting.sample(random: @random)
        else
          @random.rand(1...input.bytesize)
        end
      end
    end
  end
end
