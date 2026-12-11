# frozen_string_literal: true

require "socket"
require "tmpdir"
require "fileutils"
require "json"

module RackProof
  # Launches and stops one server under test. The harness always starts the
  # server itself, on a port it chose, running the probe application.
  class Server
    class StartError < StandardError; end

    HOST = "127.0.0.1"
    RACKUP = File.expand_path("probe.ru", __dir__)
    ADDRESS_IN_USE = /Address already in use|EADDRINUSE/i
    MAX_START_ATTEMPTS = 5
    MAX_PORT_RESERVE_ATTEMPTS = 64

    attr_reader :port, :adapter, :observation_log, :output_log

    def initialize(adapter, startup_timeout: 30)
      @adapter = adapter
      @startup_timeout = startup_timeout
    end

    def host = HOST

    def start
      return start_dynamic if dynamic_port?

      attempts = 0
      loop do
        attempts += 1
        begin
          return start_reserved
        rescue StartError => e
          raise unless attempts < MAX_START_ATTEMPTS && e.message.match?(ADDRESS_IN_USE)
        end
      end
    end

    def stop
      if @pid
        signal("TERM")
        deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5
        until Process.wait(@pid, Process::WNOHANG)
          if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
            signal("KILL")
            Process.wait(@pid)
            break
          end
          sleep 0.02
        end
      end
    rescue Errno::ECHILD
      nil
    ensure
      @pid = nil
      release_port_lock
      FileUtils.remove_entry(@dir) if @dir && File.directory?(@dir)
      @dir = nil
    end

    # Make the probe application answer every request with +response+ (a
    # Response), or with its default response when nil. +gate+ is the path
    # of the file a gated response waits for.
    def respond_with(response, gate: nil)
      return unless @respond_file

      # The application counts the requests it answers under a list.
      FileUtils.rm_f("#{@respond_file}.count")
      if response
        one = ->(r) { gate ? r.to_h_for_app.merge("gate" => gate) : r.to_h_for_app }
        directive = response.is_a?(Array) ? response.map(&one) : one.call(response)
        File.write("#{@respond_file}.tmp", JSON.generate(directive))
        File.rename("#{@respond_file}.tmp", @respond_file)
      else
        FileUtils.rm_f(@respond_file)
      end
    end

    def output
      File.exist?(@output_log.to_s) ? File.read(@output_log) : ""
    end

    private

    def dynamic_port?
      @adapter.respond_to?(:dynamic_port?) && @adapter.dynamic_port?
    end

    def setup_workspace
      @dir = Dir.mktmpdir("rack-proof")
      @observation_log = File.join(@dir, "observations.jsonl")
      @output_log = File.join(@dir, "server.log")
      File.write(@observation_log, "")
      @respond_file = File.join(@dir, "respond.json")
    end

    def base_env
      { "RACK_PROOF_LOG" => @observation_log, "RACK_PROOF_RESPOND" => @respond_file }.merge(@adapter.env)
    end

    def start_dynamic
      setup_workspace
      @port_file = File.join(@dir, "port")
      env = base_env.merge("RACK_PROOF_PORT_FILE" => @port_file)
      @pid = Process.spawn(env, *@adapter.command(port: 0, rackup: RACKUP),
                           out: @output_log, err: @output_log, pgroup: true)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @startup_timeout
      @port = wait_for_port_file(deadline)
      wait_until_listening(deadline)
      self
    rescue StandardError
      stop
      raise
    end

    def start_reserved
      setup_workspace
      @port, @port_lock = reserve_port
      env = base_env.merge("RACK_PROOF_SERVER_PORT" => @port.to_s)
      @pid = Process.spawn(env, *@adapter.command(port: @port, rackup: RACKUP),
                           out: @output_log, err: @output_log, pgroup: true)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @startup_timeout
      wait_until_listening(deadline)
      self
    rescue StandardError
      stop
      raise
    end

    def signal(name)
      Process.kill(name, -Process.getpgid(@pid))
    rescue Errno::ESRCH, Errno::EPERM
      nil
    end

    def free_port
      server = TCPServer.new(HOST, 0)
      server.addr[1]
    ensure
      server&.close
    end

    def port_lock_path(port)
      File.join(Dir.tmpdir, "rack-proof-port-#{port}.lock")
    end

    def try_lock_port(port)
      path = port_lock_path(port)
      file = File.open(path, File::RDWR | File::CREAT, 0o600)
      unless file.flock(File::LOCK_EX | File::LOCK_NB)
        file.close
        return nil
      end
      # Guard against racing with an unlink of the lockfile we just opened.
      stat = File.stat(path)
      if stat.ino != file.stat.ino || stat.dev != file.stat.dev
        file.close
        return nil
      end
      file
    rescue Errno::ENOENT
      file&.close
      nil
    end

    def reserve_port
      MAX_PORT_RESERVE_ATTEMPTS.times do
        port = free_port
        lock = try_lock_port(port)
        return [port, lock] if lock
      end
      raise StartError, "could not reserve a free port after #{MAX_PORT_RESERVE_ATTEMPTS} attempts"
    end

    def release_port_lock
      return unless @port_lock

      path = @port_lock.path
      begin
        File.unlink(path) if File.exist?(path) && File.stat(path).ino == @port_lock.stat.ino
      rescue SystemCallError
        nil
      end
      begin
        @port_lock.flock(File::LOCK_UN)
      rescue SystemCallError, IOError
        nil
      end
      @port_lock.close unless @port_lock.closed?
    ensure
      @port_lock = nil
    end

    def wait_for_port_file(deadline)
      loop do
        if Process.wait(@pid, Process::WNOHANG)
          @pid = nil
          raise StartError, "#{@adapter.name} exited during startup:\n#{output}"
        end
        if File.exist?(@port_file)
          content = File.read(@port_file).strip
          return Integer(content, 10) unless content.empty?
        end
        if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
          raise StartError, "#{@adapter.name} did not report a port within #{@startup_timeout}s:\n#{output}"
        end
        sleep 0.01
      end
    end

    def wait_until_listening(deadline)
      loop do
        if Process.wait(@pid, Process::WNOHANG)
          @pid = nil
          raise StartError, "#{@adapter.name} exited during startup:\n#{output}"
        end
        begin
          Socket.tcp(HOST, @port, connect_timeout: 0.5).close
          return
        rescue SystemCallError
          if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
            raise StartError, "#{@adapter.name} did not listen on port #{@port} within #{@startup_timeout}s:\n#{output}"
          end
          sleep 0.05
        end
      end
    end
  end
end
