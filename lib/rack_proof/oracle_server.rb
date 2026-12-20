# frozen_string_literal: true

require "json"
require "socket"
require "uri"
require_relative "bytes"
require_relative "oracle"
require_relative "scenario"

module RackProof
  # Lightweight local HTTP server that serves the static spec viewer
  # (tmp/site/) alongside a live JSON endpoint backed by the compiled Lean 4
  # rackproof-oracle binary.
  #
  # Endpoints:
  #   GET  /                    -> spec.html
  #   GET  /<asset>             -> static file under site_dir
  #   GET  /api/oracle/health   -> {"status":"ok","engine":"rackproof-oracle","protocol":1}
  #   POST /api/oracle/judge    -> runs RackProof::Oracle#judge on {"input_hex","respond"}
  class OracleServer
    MAX_BODY_BYTES = 262_144
    CONTENT_TYPES = {
      ".html" => "text/html; charset=utf-8",
      ".json" => "application/json; charset=utf-8",
      ".js" => "application/javascript; charset=utf-8",
      ".mjs" => "application/javascript; charset=utf-8",
      ".css" => "text/css; charset=utf-8",
      ".svg" => "image/svg+xml",
      ".png" => "image/png",
      ".ico" => "image/x-icon",
      ".woff2" => "font/woff2",
      ".map" => "application/json; charset=utf-8",
      ".md" => "text/markdown; charset=utf-8",
      ".txt" => "text/plain; charset=utf-8"
    }.freeze

    attr_reader :host, :port, :site_dir

    def initialize(site_dir: File.join(RackProof::ROOT, "tmp/site"), host: "127.0.0.1", port: 4567, oracle: nil)
      @site_dir = File.expand_path(site_dir)
      @host = host
      @requested_port = port
      @port = nil
      @external_oracle = oracle
      @oracle = nil
      @server = nil
      @running = false
    end

    def url
      "http://#{@host}:#{@port}/"
    end

    def spec_url
      "http://#{@host}:#{@port}/spec"
    end

    def oracle_url
      "http://#{@host}:#{@port}/oracle"
    end

    def start
      @oracle = @external_oracle || RackProof::Oracle.new
      @server = TCPServer.new(@host, @requested_port)
      @port = @server.addr[1]
      @running = true
      self
    end

    def serve_forever
      start unless @running
      while @running
        begin
          client = @server.accept
        rescue IOError, Errno::EBADF
          break
        end
        Thread.new(client) { |sock| handle_client(sock) }
      end
    end

    def start_background
      start unless @running
      @thread = Thread.new { serve_forever }
      self
    end

    def stop
      @running = false
      @server&.close unless @server&.closed?
      @thread&.join(2)
      @oracle&.close unless @external_oracle
    ensure
      @server = nil
      @thread = nil
      @oracle = nil
    end

    # Judge a JSON request body (also callable directly in tests).
    def judge_payload(payload)
      unless payload.is_a?(Hash)
        return [400, { "error" => "Request body must be a JSON object" }]
      end

      input_hex = payload["input_hex"]
      unless input_hex.is_a?(String) && input_hex.match?(/\A(?:[0-9a-fA-F]{2})*\z/)
        return [400, { "error" => "input_hex must be an even-length hexadecimal string" }]
      end

      bytes = Bytes.unhex(input_hex)
      respond = parse_respond(payload["respond"])
      verdict = @oracle.judge(bytes, respond: respond)
      [200, verdict.raw]
    rescue ArgumentError, Oracle::Error => e
      [400, { "error" => e.message }]
    end

    private

    def parse_respond(raw)
      return nil if raw.nil?
      return raw.map { |one| parse_respond_one(one) } if raw.is_a?(Array)

      parse_respond_one(raw)
    end

    def parse_respond_one(raw)
      raise ArgumentError, "respond must be an object" unless raw.is_a?(Hash)

      status = raw.key?("status") ? Integer(raw["status"]) : 200
      headers = Array(raw["headers"]).map do |pair|
        unless pair.is_a?(Array) && pair.length == 2
          raise ArgumentError, "respond.headers entries must be [name, value]"
        end

        [pair[0].to_s, pair[1].to_s]
      end
      body = if raw["body_hex"].is_a?(String)
               Bytes.unhex(raw["body_hex"])
             elsif !raw["body"].nil?
               raw["body"].to_s.b
             end
      Response.new(
        status: status,
        headers: headers,
        body: body,
        reads_body: raw.key?("reads_body") ? !!raw["reads_body"] : true,
        body_kind: (raw["body_kind"] || "array").to_s,
        response_finished: !!raw["response_finished"],
        protocol: raw["protocol"]&.to_s,
        input_mode: (raw["input_mode"] || "read").to_s,
        raise_error: !!raw["raise_error"],
        write_errors: !!raw["write_errors"],
        early_response: !!raw["early_response"]
      )
    end

    def handle_client(sock)
      request_line = sock.gets("\r\n", 8192)
      return unless request_line

      method, raw_target, _version = request_line.strip.split(" ", 3)
      return write_response(sock, 400, "text/plain", "Bad Request") unless method && raw_target

      headers = {}
      while (line = sock.gets("\r\n", 8192))
        break if line == "\r\n" || line == "\n"

        name, val = line.split(":", 2)
        headers[name.downcase.strip] = val.strip if name && val
      end

      content_length = headers["content-length"].to_i
      if content_length > MAX_BODY_BYTES
        return write_json(sock, 413, { "error" => "Request body too large" })
      end

      body = content_length.positive? ? sock.read(content_length).to_s : ""
      path = URI.decode_www_form_component(raw_target.split("?", 2).first.to_s)

      route(sock, method, path, body)
    rescue StandardError => e
      begin
        write_json(sock, 500, { "error" => e.message })
      rescue StandardError
        nil
      end
    ensure
      sock.close unless sock.closed?
    end

    def route(sock, method, path, body)
      case [method, path]
      when ["GET", "/api/oracle/health"]
        write_json(sock, 200, { "status" => "ok", "engine" => "rackproof-oracle", "protocol" => Oracle::PROTOCOL })
      when ["POST", "/api/oracle/judge"]
        payload = JSON.parse(body.empty? ? "{}" : body)
        status, data = judge_payload(payload)
        write_json(sock, status, data)
      when ["OPTIONS", "/api/oracle/judge"], ["OPTIONS", "/api/oracle/health"]
        write_response(sock, 204, "text/plain", "")
      else
        if %w[GET HEAD].include?(method)
          serve_static(sock, path, head_only: method == "HEAD")
        else
          write_json(sock, 405, { "error" => "Method not allowed" })
        end
      end
    rescue JSON::ParserError => e
      write_json(sock, 400, { "error" => "Invalid JSON: #{e.message}" })
    end

    def serve_static(sock, path, head_only: false)
      rel = path == "/" ? "index.html" : path.delete_prefix("/")
      full = File.expand_path(rel, @site_dir)
      unless full == @site_dir || full.start_with?("#{@site_dir}/")
        return write_response(sock, 403, "text/plain", "Forbidden")
      end

      unless File.file?(full)
        # SPA history fallback for clean client-side routes (/results, /spec/:docId, /oracle)
        is_asset = rel.start_with?("assets/", "data/", "reports/") || !File.extname(rel).empty?
        fallback = File.join(@site_dir, "index.html")
        if !is_asset && File.file?(fallback)
          full = fallback
        else
          return write_response(sock, 404, "text/plain", "Not Found")
        end
      end

      ext = File.extname(full).downcase
      ctype = CONTENT_TYPES.fetch(ext, "application/octet-stream")
      data = File.binread(full)
      write_response(sock, 200, ctype, head_only ? "" : data, content_length: data.bytesize)
    end

    def write_json(sock, status, obj)
      write_response(sock, status, "application/json; charset=utf-8", JSON.generate(obj))
    end

    def write_response(sock, status, content_type, body, content_length: nil)
      reason = {
        200 => "OK", 204 => "No Content", 400 => "Bad Request", 403 => "Forbidden",
        404 => "Not Found", 405 => "Method Not Allowed", 413 => "Payload Too Large",
        500 => "Internal Server Error"
      }.fetch(status, "OK")
      len = content_length || body.bytesize
      sock.write(
        "HTTP/1.1 #{status} #{reason}\r\n" \
        "Content-Type: #{content_type}\r\n" \
        "Content-Length: #{len}\r\n" \
        "Cache-Control: no-store\r\n" \
        "Connection: close\r\n\r\n"
      )
      sock.write(body) unless body.empty?
    end
  end
end
