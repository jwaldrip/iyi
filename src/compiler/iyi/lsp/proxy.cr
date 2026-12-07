# iyi: the language server the editor talks to, which does not compile.
#
# `iyi` carries no collector (SPEC.md III.9): a compiler front end
# allocates for one program, answers, and lets the process exit hand the
# memory back. That is the right trade for a verb and the wrong one for a
# server, and the difference was measured, not guessed: forty edits and
# hovers on a ten-line file took one server from 87 MB to 1.6 GB, and a
# hundred and fifty `references` over `std/big` reached 19 GB, at which
# point the kernel killed it mid-session.
#
# So `iyi lsp` is two processes, and neither of them is asked to do
# something it is bad at:
#
#   the proxy (this file)  speaks the protocol, keeps the open buffers,
#                          and never builds a program — its memory is the
#                          text the person has open and nothing else
#   the worker (`Server`)  compiles, answers, and is replaced; every byte
#                          it allocated goes back to the kernel when it
#                          exits, which is the same bargain `iyi build`
#                          makes
#
# A worker is replaced when the wire goes quiet (`RETIRE_IDLE`) or it
# exceeds its memory or request budget. A busy predecessor drains its
# existing requests and verdicts while a successor accepts new frames.
# The successor adopts the open buffers and warms the focused file when
# the wire next goes quiet.
#
# This is the shape `iyi daemon` already uses for builds — analyse once,
# fork per build, let the child's exit do the freeing (IV.1d) — and the
# same reason: a process that must forget is easier to trust than a
# process that must remember to forget.
#
# Two properties fall out of the split, and both are worth as much as
# the memory:
#
#   * a front-end crash is one bad answer instead of a dead session. The
#     worker's death is reported to whoever was waiting, its successor
#     starts on the next request, and the person keeps typing.
#   * the server the worker runs is *exactly* today's server. The proxy
#     tracks the session state and routes requests between workers.
#     Malformed frames still reach the worker, so protocol refusals come
#     from the server that implements them.
require "json"
require "./text"
require "./reader"

module Iyi::Lsp
  class Proxy
    # What a worker may cost before it is replaced, in resident
    # megabytes, as the worker itself reports it (`iyi/footprint`). The
    # number is measured, not chosen: one compile of a mid-sized module
    # costs a collector-free front end about 39 MB and never gives it
    # back, a fresh worker starts at about 90 MB, and replacing one
    # costs a fifth of a second — so half a gigabyte buys ten edits per
    # retirement, and the person's session holds at half a gigabyte
    # instead of reaching 1.6 GB in forty edits, which is what a single
    # process was measured doing.
    RETIRE_FOOTPRINT = 512

    # How far past what it cost by its first answer a worker must have
    # grown before the bound above retires it: more than one compile of
    # a mid-sized module (39 MB). A module whose one compile costs the
    # bound by itself left every successor at the bound the moment it
    # answered, so each was retired after one question and the next paid
    # the whole compile again: std/acme's first compile reached 514 MB,
    # std/autocert's 527, and the cursor sweep over them took 620 to
    # 1,400 s on CI's runners where 22 s was its cost (jobs 134257615300,
    # 134616844992). A successor would cost the same, so replacing it buys
    # nothing; what it grows past that is what an edit costs, and that is
    # still bounded.
    RETIRE_GROWTH = 64

    # The bound where the worker cannot say what it costs (`Lsp.footprint`
    # answers 0): a count of requests, assuming the worst of each. Cruder
    # on purpose — a bound that is always there beats a measure that
    # sometimes is.
    RETIRE_AFTER = 24

    # Quiet on the wire before the successor is warmed. Long enough that
    # a typing burst is not interrupted, short enough that a coffee
    # leaves a fresh worker behind — and the replacement's first compile
    # is paid out of the silence rather than out of the next keystroke.
    RETIRE_IDLE = 2.seconds

    # Proxy-owned ids distinguish its requests and worker requests sent
    # to the client from ids the client chose for its own requests.
    PRIVATE_ID = "iyi/proxy:"

    # One worker: the process, what it owes, and what it has cost.
    private class Worker
      getter process : Process
      # The client's requests this worker still has to answer.
      getter outstanding = Set(String).new
      # Requests the worker made of the client, awaiting its reply.
      getter client_requests = Set(String).new
      # Buffer lifetimes captured when this worker starts draining.
      getter generations = {} of String => Int64
      property answered = 0
      # Resident megabytes, as it last said. Zero where the platform has
      # no cheap way to ask.
      property footprint = 0
      # What it had cost by the first answer it gave, as it said right
      # after: one compile of the file asked about, the floor any
      # successor would start from. Zero until then.
      property settled = 0
      property answered_once = false
      # Requests and buffer changes it has seen. A worker that has done
      # nothing is not worth replacing.
      property worked = 0
      # The buffers it was handed a change to and has not published the
      # verdict on, by the version that verdict will carry. A change is
      # a notification and has no id, but it is owed an answer all the
      # same: a worker killed between taking a change and publishing on
      # it took the verdict with it, its successor adopted the buffer
      # and said nothing, and a client waiting on the verdict waited for
      # ever. Held to two cores beside a busy loop, a compile ran past
      # `RETIRE_IDLE`, the quiet replaced the worker 2.06 s into it, and
      # `bench/lsp_memory.py`'s paced session stopped at its 36th edit.
      getter verdicts = {} of String => Int64

      def initialize(@process : Process)
      end

      def idle? : Bool
        @outstanding.empty? && @client_requests.empty? && @verdicts.empty?
      end

      # Has it cost enough to be worth the fifth of a second its
      # successor's first compile takes?
      def spent? : Bool
        return @answered >= RETIRE_AFTER if @footprint.zero?
        @footprint >= RETIRE_FOOTPRINT && @footprint >= @settled + RETIRE_GROWTH
      end
    end

    @worker : Worker?
    # A spent worker finishes its existing work while its successor
    # accepts new traffic. Only one predecessor may drain at a time.
    @draining : Worker?
    # uri => text, applied the same way the worker applies it.
    @documents = {} of String => String
    # The handshake, kept verbatim: a fresh worker is the same server
    # with the same client, so it is told what the client said.
    @initialize_frame : Bytes?
    @initialized_frame : Bytes?
    # The document the person is in, so a fresh worker is warmed on the
    # file the next question will be about.
    @focus : String?
    # A successor made on the memory bound whose warm-up waits for the
    # wire to go quiet (`retire`).
    @warm_pending = false

    # The version of each buffer as this proxy has applied it, and the
    # text of the last version a worker called clean.
    #
    # A successor inherits the buffers, and the buffers are not the
    # state its predecessor had: a cursor question in one that does not
    # compile is answered from the last program that did, and nothing
    # crossed the handover to build one from. The last *clean* text is
    # that thing, and the version is what makes it exact — a verdict can
    # arrive about a version the person has already typed past, and
    # pairing it with whatever the buffer holds now would hand over a
    # text that never compiled.
    @versions = {} of String => Int64
    # Versions can be reused after a close and reopen of the same URI.
    @generations = {} of String => Int64
    @generation = 0_i64
    @clean = {} of String => String
    # The focused buffer and its text when the last worker died, which
    # its successors are not warmed on (`warm`).
    @fatal : {String, String}?
    @shut_down = false
    # The client's `shutdown`, kept verbatim like the handshake and for
    # the same reason: the refusal of every request after it but `exit`
    # lives in the worker, and a successor never told of it answered as
    # if none had come. Kept after the frame is forwarded, as the
    # handshake is, so a worker this frame spawned is not also handed it.
    @shutdown_frame : Bytes?
    @running = true
    @private_id = 0
    getter exit_code = 0

    def initialize(@input : IO = STDIN, @output : IO = STDOUT)
      @self_exe = Process.executable_path || "iyi"
      @origin = IyiPath.origin
    end

    # Where this binary started, pinned at startup and handed to every
    # worker (`IyiPath::ORIGIN_VARIABLE`): a worker started a moment
    # before a rebuild unlinked the binary asked for its own path after,
    # found none, and every compile it ran answered "Missing executable
    # path to expand $ORIGIN path".
    @origin : String?

    # Editor → here. A fiber reads frames so the loop can also watch the
    # worker and the clock.
    @frames = Channel(Bytes?).new(64)
    # Worker → here, tagged with the worker it came from: a retired
    # worker's last words are not the current one's.
    @answers = Channel({Worker, Bytes?}).new(64)
    # Here → editor. One fiber writes, so a header cannot land inside a
    # body.
    @outbox = Channel(Bytes).new(64)
    # Frames read off the wire while gathering a burst, waiting for
    # their turn, and whether the client's side has ended.
    @pending = Deque(Bytes).new
    @eof = false
    # A client's `workspace/diagnostic` in flight, by id: its params, and
    # the items answered so far by the workers that carried it (`pulled`).
    @pulls = {} of String => {JSON::Any?, Hash(String, JSON::Any)}
    # A partial workspace pull waits here if the drain slot is occupied
    # and its worker still owes other answers.
    @continued_pulls = {} of String => {Worker, JSON::Any?, Hash(String, JSON::Any)}
    # Client-visible request id => issuing worker and its original id.
    @client_requests = {} of String => {Worker, JSON::Any}

    def run : Nil
      spawn do
        while body = @outbox.receive?
          @output << "Content-Length: " << body.bytesize << "\r\n\r\n"
          @output.write body
          @output.flush
        end
      end
      frames = @frames
      Lsp.read_loop("lsp-stdin") do
        loop do
          body = read_frame(@input)
          frames.send body
          break unless body
        end
      end

      while @running
        finish_drain
        continue_pulls
        # Frames the burst-gathering below took off the wire and did not
        # use come first; nothing may overtake them.
        # Answers and footprint reports may pass pending client frames.
        # Otherwise a sustained input burst starves the retirement signal
        # while the worker continues compiling everything already queued.
        unless @pending.empty?
          select
          when packet = @answers.receive
            receive_answer(packet)
            next
          else
          end
        end
        if body = @pending.shift?
          dispatch(body)
          next
        end
        break if @eof
        select
        when body = frames.receive
          break unless body
          dispatch(body)
        when packet = @answers.receive
          receive_answer(packet)
        when timeout(RETIRE_IDLE)
          # A worker that owes something and has died without its pipe
          # closing: a process it started still holds that pipe (on
          # Windows every child inherits it), so no end of stream is
          # coming, and whoever waits on it is told now rather than
          # when that process ends (`dead?`).
          if (worker = @worker) && !worker.idle? && dead?(worker)
            bury(worker)
            next
          end
          if (draining = @draining) && dead?(draining)
            bury(draining)
            next
          end
          # Nothing on either side for two seconds: the person is
          # reading. Spend it on a fresh worker rather than on their
          # next keystroke - or, when the last one was replaced on the
          # memory bound mid-traffic, on the warm-up that retirement
          # left for the quiet. Past `shutdown` there is no next
          # keystroke, and nothing is warmed or replaced (`retire`,
          # `@shutdown_frame`).
          if !@shut_down && (worker = @worker) && worker.idle?
            if @warm_pending
              @warm_pending = false
              # A successor that has worked since the memory bound made
              # it is replaced here too, rather than only warmed: warming
              # it kept every edit it had taken since, so how much a
              # pause handed back depended on where in the typing the
              # bound had landed - one edit earlier, from a slightly
              # larger prelude, and the session rested at 241 MB, then
              # 283, then 326, where it had rested at 198.
              worker.worked > 0 ? retire : warm(worker)
            elsif worker.worked > 0
              retire
            end
          end
        end
      end
    ensure
      if worker = @worker
        stop(worker)
      end
      if draining = @draining
        stop(draining)
      end
      @outbox.close
    end

    # ── The editor's frames ──────────────────────────────────────────────

    private def receive_answer(packet : {Worker, Bytes?}) : Nil
      worker, body = packet
      return unless worker.same?(@worker) || worker.same?(@draining)
      if body
        answer(worker, body)
      else
        bury(worker)
      end
    end

    private def dispatch(body : Bytes) : Nil
      message = parse(body)
      # A lone surrogate escape is valid JSON the JSON library refuses
      # (`Text.mend`). The mended frame is the one kept and the one the
      # worker is handed, so the buffer it opens is the buffer here.
      if message.nil? && (mended = Text.mend(body))
        body = mended
        message = parse(body)
      end
      table = message.try(&.as_h?)
      method = table.try(&.["method"]?).try(&.as_s?)
      params = table.try(&.["params"]?)
      id = table.try(&.["id"]?)

      # A dead predecessor can still have its pipe held by a child. Check
      # it on traffic too, not only after an idle timeout.
      if (draining = @draining) && dead?(draining)
        bury(draining)
      end
      if method == "$/cancelRequest" &&
         (cancel_id = params.try(&.as_h?).try(&.["id"]?)) && !cancel_id.raw.nil?
        key = cancel_id.to_json
        if @continued_pulls.delete(key)
          @pulls.delete(key)
          cancelled(key)
          return
        end
        if (draining = @draining) && draining.outstanding.includes?(key)
          bury(draining) unless write_frame(draining, body)
          return
        end
      end

      # The proxy reads what it has to keep and nothing else. Every
      # frame still reaches the worker below, so a method this case
      # does not name is not a method this proxy has to know — and a
      # frame of the wrong shape is kept by nobody here and refused by
      # the worker. These were read as the protocol spells them, and any
      # other shape raised outside every rescue: a didOpen with no text
      # ("Missing hash key"), a didSave whose params were a string
      # ("Expected Hash"), a didChange with no contentChanges each ended
      # the session with exit 1, where the worker alone had survived
      # them all.
      case method
      when "initialize", "initialized"
        # Kept for a successor to be handed, and kept *after* the frame
        # is forwarded (below): a worker spawned by this very frame must
        # not also be handed a replay of it.
      when "textDocument/didOpen"
        document = params.try(&.as_h?).try(&.["textDocument"]?).try(&.as_h?)
        if document && (uri = document["uri"]?.try(&.as_s?)) &&
           (text = document["text"]?.try(&.as_s?))
          @documents[uri] = text
          @generation += 1
          @generations[uri] = @generation
          @versions[uri] = document["version"]?.try(&.as_i64?) || 0_i64
          @focus = uri
          opened = uri
        end
      when "textDocument/didChange"
        if params && (uri = uri_of(params)) && (first = changes_of(params))
          text = @documents[uri]? || ""
          changes = [] of JSON::Any
          first.each do |change|
            text = Text.apply(text, change)
            changes << change
          end
          # A typing burst is one compile. The worker coalesces its own
          # queue, but it can only coalesce what it has been given, and
          # the proxy is what hands it over — so the burst is gathered
          # here, where the client's stream arrives, and leaves as one
          # frame carrying every change in order. Six keystrokes are six
          # ranges and one verdict, as they were before this proxy
          # existed.
          newest = params
          loop do
            absorb
            break unless queued = @pending.first?
            other = parse(queued).try(&.as_h?)
            break unless other && other["method"]?.try(&.as_s?) == "textDocument/didChange"
            # One of the wrong shape ends the burst, and reaches the
            # worker on its own, as it came.
            break unless (other_params = other["params"]?) && uri_of(other_params) == uri &&
                         (more = changes_of(other_params))
            @pending.shift
            newest = other_params
            more.each do |change|
              text = Text.apply(text, change)
              changes << change
            end
          end
          @focus = uri
          # Posted before the buffer here takes the change. A frame that
          # finds no worker spawns one and hands it `@documents` with
          # `iyi/adopt`, and then the change itself: taken here first,
          # the successor adopted a buffer that already held it and
          # applied it again - after a worker's death, `ab` with one `c`
          # typed after it was `abcc` to the worker and `abc` to the
          # editor, and every later answer was about a text nobody had.
          # A didOpen carries its whole text and can be applied twice; a
          # didChange cannot.
          post(one_change(newest, changes), nil)
          @documents[uri] = text
          unless @generations.has_key?(uri)
            @generation += 1
            @generations[uri] = @generation
          end
          @versions[uri] = newest.dig?("textDocument", "version").try(&.as_i64?) ||
                           (@versions[uri]? || 0_i64) + 1
          owe(uri, newest.dig?("textDocument", "version").try(&.as_i64?))
          return
        end
      when "textDocument/didSave"
        # Params of the wrong shape name no file, and the focus stays.
        @focus = uri_of(params) || @focus
      when "textDocument/didClose"
        if uri = uri_of(params)
          @documents.delete(uri)
          # iyi: the version and the last clean text go with the buffer.
          # Kept, a session that opened and closed files held the clean
          # text of every one it ever opened, and a reopened buffer that
          # did not compile was handed to a successor seeded with the
          # text from before it was closed.
          @versions.delete(uri)
          @generations.delete(uri)
          @clean.delete(uri)
          @focus = nil if @focus == uri
          @worker.try &.verdicts.delete(uri)
          @draining.try &.verdicts.delete(uri)
        end
      when "workspace/diagnostic"
        # Kept to be carried on in a successor where this worker stops at
        # its bound (`pulled`).
        @pulls[id.to_json] = {params, {} of String => JSON::Any} if id && !id.raw.nil?
      when "shutdown"
        @shut_down = true
        @continued_pulls.each_key { |key| refuse(key, nil) }
        @continued_pulls.clear
        if draining = @draining
          stop(draining)
          bury(draining)
        end
      when "exit"
        # The protocol's own rule: 0 after a `shutdown`, 1 for an `exit`
        # that skipped it. The worker is told too, so it exits for the
        # same reason rather than because a pipe closed.
        @exit_code = @shut_down ? 0 : 1
        post(body, id)
        @running = false
        return
      end

      # Anything that is not an answer may be owed one, and its id is
      # registered so the worker's reply is let through. A frame with an
      # id and no method is usually the client answering the *server* —
      # but it is also how a client asks something malformed, and that
      # gets the protocol's refusal rather than silence. `result` or
      # `error` is what tells the two apart.
      answering = table ? (table.has_key?("result") || table.has_key?("error")) : false
      if answering && id && (pending = @client_requests.delete(id.to_json))
        issuer, original_id = pending
        issuer.client_requests.delete(id.to_json)
        if issuer.same?(@worker) || issuer.same?(@draining)
          reply = original_id.to_json == id.to_json ? body : replace_id(table.not_nil!, original_id)
          if dead?(issuer) || !write_frame(issuer, reply)
            bury(issuer)
          else
            reply_barrier(issuer)
          end
        end
        return
      end
      # The client's reply to `watch_files` belongs only to the proxy.
      return if answering && id.try(&.as_s?).try(&.starts_with?(PRIVATE_ID))
      post(body, id, request: !answering)
      # The worker publishes a didOpen's verdict at the version the frame
      # said, or 0 where it said none, which is the number kept here.
      owe(opened, @versions[opened]?) if opened

      case method
      when "initialize" then @initialize_frame = body
      when "initialized"
        @initialized_frame = body
        watch_files
      when "shutdown" then @shutdown_frame = body
      end
    end

    # The verdict a buffer's change is owed, on the worker that took it
    # (`Worker#verdicts`). Only where the frame said its version: a
    # successor was handed the buffers and not their versions, so a
    # change that said none is published under a number this proxy
    # cannot predict, and waiting on it would keep the worker for ever.
    # Nor before `initialize`, when the worker drops the notification.
    private def owe(uri : String, version : Int64?) : Nil
      return unless @initialize_frame && (worker = @worker)
      if version
        worker.verdicts[uri] = version
      else
        worker.verdicts.delete(uri)
      end
    end

    # iyi: asks the client to say when a file a verdict reads changes on
    # disk, where it can be asked (dynamic registration, LSP 3.17). A
    # module an open buffer imports changes under it - `git checkout`, a
    # rename, another process's write - and without the notification an
    # editor that only listens kept the verdict the buffer last had.
    # Asked here and once: a worker is replaced mid-session and handed the
    # handshake again, and each successor registering would leave the
    # client a watcher per worker.
    private def watch_files : Nil
      frame = @initialize_frame
      return unless frame
      dynamic = parse(frame).try(&.dig?("params", "capabilities", "workspace", "didChangeWatchedFiles", "dynamicRegistration")).try(&.as_bool?)
      return unless dynamic
      @outbox.send(JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id", private_id
          json.field "method", "client/registerCapability"
          json.field "params" do
            json.object do
              json.field "registrations" do
                json.array do
                  json.object do
                    json.field "id", "iyi/watched-files"
                    json.field "method", "workspace/didChangeWatchedFiles"
                    json.field "registerOptions" do
                      json.object do
                        json.field "watchers" do
                          json.array do
                            {"**/*.iyi", "**/iyi.mod", "**/iyi.sum"}.each do |glob|
                              json.object { json.field "globPattern", glob }
                            end
                          end
                        end
                      end
                    end
                  end
                end
              end
            end
          end
        end
      end.to_slice)
    end

    # Take whatever the client has already sent, so a burst can be seen
    # as a burst. The millisecond is the server's own trick and it is
    # here for the same reason: the reader rides a fiber, and a purely
    # non-blocking look at the channel finds it empty because that fiber
    # has not had a turn yet. At a thousandth of a compile it does not
    # show, and without it every keystroke is its own verdict.
    private def absorb : Nil
      return if @eof
      frames = @frames
      select
      when body = frames.receive
        if body
          @pending << body
        else
          @eof = true
        end
      when timeout(1.millisecond)
      end
      loop do
        select
        when body = frames.receive
          if body
            @pending << body
          else
            @eof = true
          end
        else
          break
        end
      end
    end

    # The `textDocument.uri` a notification names, or nil where its
    # params are the wrong shape to have one.
    private def uri_of(params : JSON::Any?) : String?
      params.try(&.as_h?).try(&.["textDocument"]?).try(&.as_h?).try(&.["uri"]?).try(&.as_s?)
    end

    # A didChange's `contentChanges`, or nil where they are not a list.
    private def changes_of(params : JSON::Any?) : Array(JSON::Any)?
      params.try(&.as_h?).try(&.["contentChanges"]?).try(&.as_a?)
    end

    # One `didChange` carrying a burst's changes in order, addressed to
    # the version the last of them named. The ranges stay ranges: the
    # worker applies them exactly as it would have applied the frames
    # they came in.
    private def one_change(params : JSON::Any, changes : Array(JSON::Any)) : Bytes
      JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "method", "textDocument/didChange"
          json.field "params" do
            json.object do
              json.field "textDocument" { params["textDocument"].to_json(json) }
              json.field "contentChanges" do
                json.array { changes.each(&.to_json(json)) }
              end
            end
          end
        end
      end.to_slice
    end

    # Hand a frame to the worker, spawning one if the last is gone. A
    # request's id is registered first: an answer nobody is waiting for
    # is dropped, which is what makes a replayed handshake invisible to
    # the client. Only the client's *requests* are registered — a frame
    # with an id and no method is the client answering the server, and
    # registering that id would leave the worker for ever busy and so
    # never retired.
    private def post(body : Bytes, id : JSON::Any?, request : Bool = true) : Nil
      worker = @worker
      # Dead, and its pipe still open: the frame would be written into a
      # pipe a process the worker started is holding, and nobody would
      # ever read it. It goes to a successor instead, as a frame the
      # pipe refused does (`dead?`).
      if worker && dead?(worker)
        bury(worker, retry: body, id: id, request: request)
        return
      end
      unless worker
        unless worker = spawn_worker
          # There is no compiler to run any more — the binary this
          # server started from is gone. Saying so is the honest answer;
          # dying is not, because the client is holding open buffers.
          if id && request
            @pulls.delete(id.to_json)
            unstartable(id)
          end
          return
        end
        @worker = worker
        # A worker the session did not start with inherits the session:
        # the handshake it never saw, the buffers, the focused file.
        hand_over(worker) if @initialize_frame
      end
      worker.outstanding << id.to_json if id && request
      worker.worked += 1
      return if write_frame(worker, body)
      # The pipe is gone: the worker died before it read this. Bury it,
      # and give the frame to its successor — the client asked once.
      bury(worker, retry: body, id: id, request: request)
    end

    # Writing a reply to the pipe does not mean the worker has read it.
    # A private request behind it keeps a draining worker alive until its
    # response proves the earlier frame was handled.
    private def reply_barrier(worker : Worker) : Nil
      id = private_id
      worker.outstanding << id.to_json
      frame = JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id", id
          json.field "method", "iyi/proxy/barrier"
        end
      end
      bury(worker) unless write_frame(worker, frame.to_slice)
    end

    # ── The worker's frames ──────────────────────────────────────────────

    private def answer(worker : Worker, body : Bytes) : Nil
      table = parse(body).try(&.as_h?)

      if table && table["method"]?.try(&.as_s?) == "iyi/footprint"
        # The predecessor's cost cannot decide the successor's retirement.
        if worker.same?(@worker)
          worker.footprint = table["params"]["megabytes"].as_i
          worker.settled = worker.footprint if worker.answered_once && worker.settled.zero?
          reconsider(worker)
        end
        return
      end

      unless table && (id = table["id"]?) && (table.has_key?("result") || table.has_key?("error"))
        method = table.try(&.["method"]?).try(&.as_s?)
        if method == "textDocument/publishDiagnostics"
          params = table.try(&.["params"]?).try(&.as_h?)
          uri = params.try(&.["uri"]?).try(&.as_s?)
          version = params.try(&.["version"]?).try(&.as_i64?)
          if uri
            worker.verdicts.delete(uri) if version && worker.verdicts[uri]? == version
            # A draining worker may finish a version that the editor has
            # already changed or closed. The successor owes newer changes.
            return if worker.same?(@draining) &&
                      (version.nil? || version != @versions[uri]? ||
                      worker.generations[uri]? != @generations[uri]?)
            if version && version == @versions[uri]? &&
               params.try(&.["diagnostics"]?).try(&.as_a?).try(&.empty?) &&
               (held = @documents[uri]?)
              @clean[uri] = held
            end
          elsif worker.same?(@draining)
            return
          end
        elsif method && (server_id = table.try(&.["id"]?)) && !server_id.raw.nil?
          # Namespace every worker request. Workers can reuse the same id,
          # and a reply to a dead worker must never reach its successor.
          visible_id = JSON::Any.new(private_id)
          key = visible_id.to_json
          body = replace_id(table.not_nil!, visible_id)
          @client_requests[key] = {worker, server_id}
          worker.client_requests << key
        end
        # Progress and log notifications remain useful while work drains.
        @outbox.send body
        reconsider(worker)
        return
      end

      # Parse errors carry a null id and must reach the client.
      if id.raw.nil?
        @outbox.send body
        return
      end
      key = id.to_json
      waited = worker.outstanding.delete(key)
      worker.answered_once = true if waited
      if waited && (pull = @pulls.delete(key))
        return unless merged = pulled(worker, key, pull, table, body)
        body = merged
      end
      # Replay and warm-up answers were not requested by the client.
      if waited && !key.starts_with?(%("#{PRIVATE_ID}))
        worker.answered += 1
        @outbox.send body
      end
      reconsider(worker)
    end

    # The answer to a client's workspace pull, from every worker that
    # carried it: the items this one judged added to the ones before it.
    # A partial answer is carried on the current worker if its author is
    # draining. Otherwise it waits for a successor, without killing other
    # requests that worker still owes.
    private def pulled(worker : Worker, key : String, pull : {JSON::Any?, Hash(String, JSON::Any)},
                       table : Hash(String, JSON::Any), body : Bytes) : Bytes?
      params, judged = pull
      result = table["result"]?.try(&.as_h?)
      items = result.try(&.["items"]?).try(&.as_a?)
      # A refusal, a cancel, a retrigger: as it came.
      return body unless result && items
      items.each do |item|
        next unless (fields = item.as_h?) && (uri = fields["uri"]?.try(&.as_s?))
        next if judged[uri]?.try(&.["kind"]?).try(&.as_s?) == "full"
        judged[uri] = item
      end
      if result["iyi/partial"]?.try(&.as_bool?)
        if @shut_down
          refuse(key, nil)
        else
          @pulls[key] = pull
          @continued_pulls[key] = {worker, params, judged}
          continue_pulls
        end
        return
      end
      JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id" { json.raw key }
          json.field "result" do
            json.object do
              json.field "items" do
                json.array { judged.each_value(&.to_json(json)) }
              end
            end
          end
        end
      end.to_slice
    end

    # One outstanding client pull remains one answer across workers. A
    # second busy predecessor cannot be created while the first drains.
    private def continue_pulls : Nil
      return if @shut_down
      while pair = @continued_pulls.first?
        key, continuation = pair
        worker, params, judged = continuation
        if worker.same?(@worker)
          return if @draining && !worker.idle?
          retire(warm_now: false)
          if worker.same?(@worker)
            @continued_pulls.delete(key)
            refuse(key, nil)
            next
          end
        end
        @continued_pulls.delete(key)
        post(continued_pull(key, params, judged), JSON.parse(key))
      end
    end

    # The client's pull again, as the client sent it, with the files
    # judged so far among the ids it already holds.
    private def continued_pull(key : String, params : JSON::Any?, judged : Hash(String, JSON::Any)) : Bytes
      fields = params.try(&.as_h?)
      JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id" { json.raw key }
          json.field "method", "workspace/diagnostic"
          json.field "params" do
            json.object do
              fields.try &.each do |name, value|
                json.field(name) { value.to_json(json) } unless name == "previousResultIds"
              end
              json.field "previousResultIds" do
                json.array do
                  fields.try(&.["previousResultIds"]?).try(&.as_a?).try &.each(&.to_json(json))
                  judged.each do |uri, item|
                    next unless item["kind"]?.try(&.as_s?) == "full" && (value = item["resultId"]?)
                    json.object do
                      json.field "uri", uri
                      json.field "value" { value.to_json(json) }
                    end
                  end
                end
              end
            end
          end
        end
      end.to_slice
    end

    # A worker's stdout closed, or its process ended with the pipe still
    # open (`dead?`). Whoever was waiting is told by the code the
    # protocol has for "the server broke", because the alternative is a
    # client waiting forever for a process that no longer exists. A frame
    # the dead worker never read (*retry*) goes to its successor as it
    # came, a client's answer to a server request still unregistered.
    private def bury(worker : Worker, retry : Bytes? = nil, id : JSON::Any? = nil, request : Bool = true) : Nil
      current = worker.same?(@worker)
      draining = worker.same?(@draining)
      return unless current || draining
      status = worker.process.wait rescue nil
      worker.client_requests.each { |key| @client_requests.delete(key) }
      if current
        @worker = nil
        # Do not warm the same focused text after it killed a worker.
        if (focus = @focus) && (held = @documents[focus]?)
          @fatal = {focus, held}
        end
      else
        @draining = nil
      end
      worker.outstanding.each do |key|
        next if key.starts_with?(%("#{PRIVATE_ID}))
        next if retry && id && key == id.to_json
        refuse(key, status)
      end
      if draining && !@shut_down
        worker.verdicts.each do |uri, version|
          next unless (text = @documents[uri]?) && @versions[uri]? == version
          next if @worker.try(&.verdicts[uri]?) == version
          # The successor adopted this text without publishing it. Ask it
          # for the verdict the dead predecessor could not deliver.
          frame = JSON.build do |json|
            json.object do
              json.field "jsonrpc", "2.0"
              json.field "method", "textDocument/didChange"
              json.field "params" do
                json.object do
                  json.field "textDocument" do
                    json.object do
                      json.field "uri", uri
                      json.field "version", version
                    end
                  end
                  json.field "contentChanges" do
                    json.array { json.object { json.field "text", text } }
                  end
                end
              end
            end
          end
          post(frame.to_slice, nil)
          owe(uri, version)
        end
      end
      post(retry, id, request) if retry
      if draining && (current_worker = @worker)
        reconsider(current_worker)
      end
    end

    # Whether the worker has exited, asked of the process rather than of
    # its pipe. The end of the worker's stdout is how its death usually
    # arrives, and it does not arrive while another process holds that
    # pipe: a macro's `system` starts one, and on Windows every handle
    # the worker could hand on is inherited by it, the worker's own stdin
    # and stdout among them. A worker killed during a macro's `ping` left
    # the proxy with no worker and a request written into the dead one's
    # stdin, unanswered for the 180 s the session gate waited (Windows
    # CI, step 73c); reproduced on Linux by a `sleep` that opens the
    # worker's two pipes through `/proc`, it was unanswered until the
    # `sleep` ended. One probe of the process a frame: `kill(pid, 0)`, or
    # `GetExitCodeProcess` on Windows.
    private def dead?(worker : Worker) : Bool
      worker.process.terminated?
    end

    # ── Retirement ───────────────────────────────────────────────────────

    # Replace the current worker without interrupting its requests.
    # An idle predecessor stops; a busy predecessor drains. The successor
    # adopts the open buffers before it receives new frames.
    #
    # The successor is started *before* the predecessor is stopped, and
    # a failure to start is a retirement that does not happen rather than
    # a session that ends. That is not hypothetical: rebuilding `iyi`
    # unlinks the binary under the running server, which the session gate
    # does on purpose, and a retirement a second later would otherwise
    # have taken the editor down with an exception where before there was
    # one warm process that needed nothing from the disk.
    #
    # A successor on the memory bound is warmed at the next quiet
    # (`@warm_pending`), so a warm-up does not delay the next request.
    #
    # Past `shutdown` nothing is retired: there is no keystroke left to
    # save a compile for. The refusal of every request but `exit` lives in
    # the worker, and the successor was not told (`@shutdown_frame`): a
    # hover right after `shutdown` was -32600, the same hover after a 3.5 s
    # pause was answered in full by a fresh worker.
    private def retire(warm_now : Bool = true) : Nil
      return if @shut_down
      return unless old = @worker
      # An idle current worker can be replaced even while an older one
      # drains; a busy one must wait for the single drain slot.
      return if @draining && !old.idle?
      if ENV["IYI_LSP_MEMORY_TRACE"]?
        STDERR.puts "lsp-memory-event time_unix_ms=#{Time.utc.to_unix_ms} pid=#{Process.pid} event=retire_start old_pid=#{old.process.pid} reported_peak_mib=#{old.footprint} outstanding=#{old.outstanding.size} verdicts=#{old.verdicts.size} warm_now=#{warm_now}"
        STDERR.flush
      end
      unless successor = spawn_worker
        if ENV["IYI_LSP_MEMORY_TRACE"]?
          STDERR.puts "lsp-memory-event time_unix_ms=#{Time.utc.to_unix_ms} pid=#{Process.pid} event=retire_spawn_failed old_pid=#{old.process.pid}"
          STDERR.flush
        end
        return
      end
      if ENV["IYI_LSP_MEMORY_TRACE"]?
        STDERR.puts "lsp-memory-event time_unix_ms=#{Time.utc.to_unix_ms} pid=#{Process.pid} event=retire_spawned old_pid=#{old.process.pid} new_pid=#{successor.process.pid}"
        STDERR.flush
      end
      @worker = successor
      if old.idle?
        stop(old)
      else
        @draining = old
        old.generations.merge!(@generations)
      end
      if ENV["IYI_LSP_MEMORY_TRACE"]?
        STDERR.puts "lsp-memory-event time_unix_ms=#{Time.utc.to_unix_ms} pid=#{Process.pid} event=#{old.idle? ? "retire_stopped" : "retire_draining"} old_pid=#{old.process.pid} new_pid=#{successor.process.pid}"
        STDERR.flush
      end
      hand_over(successor, warm_now)
    end

    private def reconsider(worker : Worker) : Nil
      return unless worker.same?(@worker) && worker.spent?
      retire(warm_now: false) if worker.idle? || @draining.nil?
    end

    private def finish_drain : Nil
      return unless worker = @draining
      if dead?(worker)
        bury(worker)
      elsif worker.idle?
        @draining = nil
        stop(worker)
        if current = @worker
          reconsider(current)
        end
      end
    end

    # A worker, or nil if this binary can no longer be started.
    private def spawn_worker : Worker?
      process = Process.new(
        @self_exe,
        ["lsp", "--worker"],
        env: @origin.try { |origin| {IyiPath::ORIGIN_VARIABLE => origin} },
        input: Process::Redirect::Pipe,
        output: Process::Redirect::Pipe,
        error: Process::Redirect::Inherit,
      )
      worker = Worker.new(process)
      answers = @answers
      output = process.output.not_nil!
      spawn do
        loop do
          body = read_frame(output)
          answers.send({worker, body})
          break unless body
        end
      end
      worker
    rescue File::Error | IO::Error | RuntimeError
      nil
    end

    # The handshake, then the buffers, then the file the person is in.
    # The replayed frames are answered to nobody: their ids are not
    # outstanding, so `answer` drops them.
    private def hand_over(worker : Worker, warm_now : Bool = true) : Nil
      if frame = @initialize_frame
        write_frame(worker, frame)
      end
      if frame = @initialized_frame
        write_frame(worker, frame)
      end
      # A successor started past `shutdown` - its predecessor died, and
      # the next request needs someone to refuse it - is told the session
      # is over, and that is all it is told. Without it a request after a
      # dead worker's `shutdown` was answered as if none had come.
      if frame = @shutdown_frame
        write_frame(worker, frame)
        return
      end
      adopt(worker)
      if warm_now
        warm(worker)
      else
        @warm_pending = true
      end
    end

    # Hand over the open buffers without asking for a verdict. A replayed
    # `didOpen` would publish diagnostics the client already has, once
    # per open file; `iyi/adopt` is the same state with no answers.
    private def adopt(worker : Worker) : Nil
      return if @documents.empty?
      frame = JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "method", "iyi/adopt"
          json.field "params" do
            json.object do
              json.field "documents" do
                json.array do
                  @documents.each do |uri, text|
                    json.object do
                      json.field "uri", uri
                      json.field "text", text
                      # The last text a verdict called clean, where the
                      # buffer has stopped compiling since. It is what a
                      # cursor question in one is answered from, and the
                      # successor has no other way to get it.
                      if (clean = @clean[uri]?) && clean != text
                        json.field "clean", clean
                      end
                    end
                  end
                end
              end
            end
          end
        end
      end
      write_frame(worker, frame.to_slice)
    end

    # The one compile retirement costs, paid while the wire is quiet
    # rather than on the next keystroke. Its answer is dropped.
    private def warm(worker : Worker) : Nil
      return unless uri = @focus
      # Not the text a worker died holding (`bury`): the warm-up is an
      # answer nobody asked for, and the request behind it was the one
      # refused. An edit makes it a text no worker has died on.
      return if (fatal = @fatal) && fatal[0] == uri && @documents[uri]? == fatal[1]
      key = private_id
      worker.outstanding << key.to_json
      frame = JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id", key
          json.field "method", "textDocument/diagnostic"
          json.field "params" do
            json.object do
              json.field "textDocument" do
                json.object { json.field "uri", uri }
              end
            end
          end
        end
      end
      write_frame(worker, frame.to_slice)
    end

    private def private_id : String
      @private_id += 1
      "#{PRIVATE_ID}#{@private_id}"
    end

    # ── Transport ────────────────────────────────────────────────────────

    # The body of one frame, or nil at end of stream. Headers beyond the
    # length are dropped: the frame this proxy writes carries the length
    # the body has, which is the only header the protocol reads.
    private def read_frame(io : IO) : Bytes?
      length = nil
      while line = io.gets(chomp: false)
        line = line.chomp
        break if line.empty? && length
        next if line.empty?
        if line.starts_with?("Content-Length:")
          length = line.split(':')[1]?.try(&.strip.to_i?)
        end
      end
      return nil unless length
      return nil if length < 0 || length > 64 * 1024 * 1024
      body = Bytes.new(length)
      io.read_fully(body)
      body
    rescue IO::Error
      nil
    end

    private def write_frame(worker : Worker, body : Bytes) : Bool
      io = worker.process.input.not_nil!
      io << "Content-Length: " << body.bytesize << "\r\n\r\n"
      io.write body
      io.flush
      true
    rescue IO::Error
      false
    end

    private def parse(body : Bytes) : JSON::Any?
      JSON.parse(String.new(body))
    rescue
      nil
    end

    private def replace_id(table : Hash(String, JSON::Any), id : JSON::Any) : Bytes
      JSON.build do |json|
        json.object do
          table.each do |name, value|
            json.field(name) { (name == "id" ? id : value).to_json(json) }
          end
        end
      end.to_slice
    end

    private def cancelled(key : String) : Nil
      @outbox.send(JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id" { json.raw key }
          json.field "error" do
            json.object do
              json.field "code", -32800
              json.field "message", "the client cancelled the request"
            end
          end
        end
      end.to_slice)
    end

    # What a client waiting on a dead worker is told. The status is in
    # the message because "the server broke" without a signal number is
    # a bug report nobody can act on.
    private def refuse(key : String, status : Process::Status?) : Nil
      @pulls.delete(key)
      how =
        if status.nil?
          "it is gone"
        elsif status.normal_exit?
          "it exited with #{status.exit_code}"
        else
          "it was killed by signal #{status.exit_reason}"
        end
      frame = JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id" { json.raw key }
          json.field "error" do
            json.object do
              json.field "code", -32603
              json.field "message", "the compile this request ran in did not survive it: #{how}. " \
                                    "The session continues; ask again."
            end
          end
        end
      end
      @outbox.send frame.to_slice
    end

    # And what it is told when there is nothing left to start. Rebuilding
    # `iyi` unlinks the binary a running session started from; the warm
    # worker survives that, a successor cannot be born from it, and this
    # is the honest answer for the window in between. Restoring the
    # binary is all it takes: the next request spawns again.
    private def unstartable(id : JSON::Any) : Nil
      frame = JSON.build do |json|
        json.object do
          json.field "jsonrpc", "2.0"
          json.field "id" { id.to_json(json) }
          json.field "error" do
            json.object do
              json.field "code", -32603
              json.field "message", "the compiler this server runs to answer is not there: " \
                                    "#{@self_exe} could not be started. The session is still " \
                                    "here; put the binary back and ask again."
            end
          end
        end
      end
      @outbox.send frame.to_slice
    end

    private def stop(worker : Worker) : Nil
      worker.process.input.try(&.close) rescue nil
      worker.process.terminate rescue nil
      worker.process.wait rescue nil
    end
  end
end
