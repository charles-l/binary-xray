//! bx: one command for binary-xray, made for a terminal on a remote machine.
//!
//! `bx run` starts a program under DynamoRIO with libbx.so, detached from the
//! terminal (so it survives the ssh session ending) with its output in a log,
//! and opens bxtop's view on it. The other commands find running sessions,
//! print reports, and stop programs; they are bxtop's --dump modes by name.
const std = @import("std");
const shm = @import("shm");
const tui = @import("tui");
const c = @import("c");
const build_options = @import("build_options");

const Session = shm.Session;
const Allocator = std.mem.Allocator;
const die = tui.die;

const usage =
    \\usage: bx <command> [options]
    \\
    \\  run [opts] [--] PROGRAM [ARGS]  start PROGRAM under the client and open the view on it
    \\      --focus FN      open on FN, counting its lines exactly (--dataflow: and its data)
    \\      --sample-ms N   sampling period in ms of CPU time (default 1)
    \\      --log FILE      where its stdout/stderr go (default /tmp/bx-PROGRAM-PID.log)
    \\      -d, --detach    only start it: print its pid and return
    \\      The program runs in its own session: it outlives the viewer and the ssh
    \\      connection. Come back with `bx top`, end it with `bx stop`.
    \\  ls                              list running sessions
    \\  top [PID] [--focus FN]          the interactive view (bxtop)
    \\  report [PID]                    hottest functions, once (-n ROWS, --wait SECONDS)
    \\  focus FN [PID]                  FN's lines, counted exactly for --wait seconds
    \\                                  (--disasm: and per instruction, --dataflow: and its data)
    \\  disasm FN [PID]                 FN's annotated disassembly
    \\  callers FN [PID]                who calls FN (sampled call paths)
    \\  callees FN [PID]                what FN calls
    \\  ab FN LIB.so:SYMBOL [PID]       swap SYMBOL in for FN live, compare calls/s
    \\  stop [PID]                      end the program (SIGTERM; with -9, SIGKILL if that fails)
    \\  clean                           remove sessions left by programs that crashed
    \\
    \\PID defaults to the newest session. Commands taking a report accept -n ROWS
    \\and --wait SECONDS. Environment: BX_DRRUN (drrun to use), BX_CLIENT (libbx.so),
    \\DYNAMORIO_HOME.
    \\
;

pub fn main(init: std.process.Init) !void {
    tui.prog = "bx";
    const gpa = init.arena.allocator();
    const io = init.io;
    var it = init.minimal.args.iterate();
    _ = it.next();
    const cmd = it.next() orelse {
        std.debug.print("{s}", .{usage});
        std.process.exit(2);
    };
    const eql = std.mem.eql;
    if (eql(u8, cmd, "-h") or eql(u8, cmd, "--help") or eql(u8, cmd, "help")) {
        std.debug.print("{s}", .{usage});
    } else if (eql(u8, cmd, "run")) {
        try run(gpa, io, &it);
    } else if (eql(u8, cmd, "ls") or eql(u8, cmd, "list")) {
        list(gpa, io);
    } else if (eql(u8, cmd, "clean")) {
        clean();
    } else if (eql(u8, cmd, "stop") or eql(u8, cmd, "kill")) {
        try stop(io, &it);
    } else if (eql(u8, cmd, "top")) {
        try tui.run(gpa, io, viewArgs(&it, 0, .{}));
    } else if (eql(u8, cmd, "report")) {
        try tui.run(gpa, io, viewArgs(&it, 0, .{ .dump = true }));
    } else if (eql(u8, cmd, "focus") or eql(u8, cmd, "disasm")) {
        var a = viewArgs(&it, 1, .{ .dump = true, .rows = 5, .disasm = eql(u8, cmd, "disasm") });
        a.focus = positional[0];
        try tui.run(gpa, io, a);
    } else if (eql(u8, cmd, "callers") or eql(u8, cmd, "callees")) {
        var a = viewArgs(&it, 1, .{ .dump = true, .rows = 0 });
        a.tree = .{ .name = positional[0], .dir = if (eql(u8, cmd, "callers")) .callers else .callees };
        try tui.run(gpa, io, a);
    } else if (eql(u8, cmd, "ab")) {
        var a = viewArgs(&it, 2, .{ .dump = true, .rows = 0, .wait_s = 2 });
        a.focus = positional[0];
        a.ab = positional[1];
        try tui.run(gpa, io, a);
    } else {
        die("unknown command '{s}' (`bx help` for usage)", .{cmd});
    }
}

/// Positional arguments of the current command (see viewArgs).
var positional: [2][]const u8 = undefined;

/// Options shared by the viewing commands, after `n_pos` positional arguments
/// (into `positional`), and an optional PID.
fn viewArgs(it: anytype, n_pos: usize, defaults: tui.Args) tui.Args {
    var a = defaults;
    var got: usize = 0;
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "-p")) {
            a.pid = parsePid(it.next() orelse die("-p needs a pid", .{}));
        } else if (std.mem.eql(u8, arg, "-n")) {
            const v = it.next() orelse die("-n needs a number", .{});
            a.rows = std.fmt.parseInt(usize, v, 10) catch die("bad -n: {s}", .{v});
        } else if (std.mem.eql(u8, arg, "--wait") or std.mem.eql(u8, arg, "-w")) {
            const v = it.next() orelse die("--wait needs seconds", .{});
            a.wait_s = std.fmt.parseFloat(f64, v) catch die("bad --wait: {s}", .{v});
        } else if (std.mem.eql(u8, arg, "--focus")) {
            a.focus = it.next() orelse die("--focus needs a function name", .{});
        } else if (std.mem.eql(u8, arg, "--dataflow")) {
            a.dataflow = true;
        } else if (std.mem.eql(u8, arg, "--disasm")) {
            a.disasm = true;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            die("unknown option '{s}' (`bx help` for usage)", .{arg});
        } else if (got < n_pos) {
            positional[got] = arg;
            got += 1;
        } else if (a.pid == null and isNumber(arg)) {
            a.pid = parsePid(arg);
        } else {
            die("unexpected argument '{s}' (`bx help` for usage)", .{arg});
        }
    }
    if (got < n_pos) die("missing argument{s} (`bx help` for usage)", .{if (n_pos > 1) "s" else ""});
    if (a.dataflow and a.focus == null) die("--dataflow needs a function: --focus FN", .{});
    return a;
}

fn isNumber(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |ch| if (!std.ascii.isDigit(ch)) return false;
    return true;
}

fn parsePid(s: []const u8) u32 {
    return std.fmt.parseInt(u32, s, 10) catch die("bad pid: {s}", .{s});
}

fn getenv(name: [*:0]const u8) ?[]const u8 {
    const v = c.getenv(name) orelse return null;
    const s = std.mem.span(v);
    return if (s.len == 0) null else s;
}

fn exists(path: [:0]const u8) bool {
    return c.access(path.ptr, c.X_OK) == 0 or c.access(path.ptr, c.R_OK) == 0;
}

fn wallMs(io: std.Io) u64 {
    return @intCast(@divTrunc(std.Io.Clock.real.now(io).toNanoseconds(), std.time.ns_per_ms));
}

// ---------------------------------------------------------------------------
// run

/// The drrun to start programs with: $BX_DRRUN, $DYNAMORIO_HOME's, the
/// DynamoRIO libbx was built against, or the one on $PATH.
fn findDrrun(gpa: Allocator) [:0]const u8 {
    if (getenv("BX_DRRUN")) |p| return gpa.dupeSentinel(u8, p, 0) catch die("out of memory", .{});
    const homes = [_]?[]const u8{ getenv("DYNAMORIO_HOME"), build_options.dynamorio };
    for (homes) |home| {
        const h = home orelse continue;
        const p = std.fs.path.joinZ(gpa, &.{ h, "bin64", "drrun" }) catch continue;
        if (exists(p)) return p;
    }
    return "drrun";
}

/// libbx.so: $BX_CLIENT, or ../lib/libbx.so next to this executable (as
/// `zig build` installs them).
fn findClient(gpa: Allocator) [:0]const u8 {
    if (getenv("BX_CLIENT")) |p| return gpa.dupeSentinel(u8, p, 0) catch die("out of memory", .{});
    var buf: [4096]u8 = undefined;
    const n = c.readlink("/proc/self/exe", &buf, buf.len);
    if (n > 0) {
        const dir = std.fs.path.dirname(buf[0..@intCast(n)]) orelse ".";
        const p = std.fs.path.joinZ(gpa, &.{ dir, "..", "lib", "libbx.so" }) catch die("out of memory", .{});
        if (exists(p)) return p;
    }
    die("can't find libbx.so next to bx (looked in ../lib); set BX_CLIENT=/path/to/libbx.so", .{});
}

fn run(gpa: Allocator, io: std.Io, it: anytype) !void {
    var focus: ?[]const u8 = null;
    var dataflow = false;
    var sample_ms: ?[]const u8 = null;
    var log_path: ?[]const u8 = null;
    var detach = false;
    var program: std.ArrayList(?[*:0]const u8) = .empty;
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "--")) {
            break;
        } else if (std.mem.eql(u8, arg, "--focus")) {
            focus = it.next() orelse die("--focus needs a function name", .{});
        } else if (std.mem.eql(u8, arg, "--dataflow")) {
            dataflow = true;
        } else if (std.mem.eql(u8, arg, "--sample-ms") or std.mem.eql(u8, arg, "-sample_ms")) {
            const v = it.next() orelse die("--sample-ms needs a number", .{});
            if (!isNumber(v) or std.mem.eql(u8, v, "0")) die("bad --sample-ms: {s}", .{v});
            sample_ms = v;
        } else if (std.mem.eql(u8, arg, "--log")) {
            log_path = it.next() orelse die("--log needs a file", .{});
        } else if (std.mem.eql(u8, arg, "-d") or std.mem.eql(u8, arg, "--detach")) {
            detach = true;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            die("unknown option '{s}' (put the program after --) (`bx help` for usage)", .{arg});
        } else {
            try program.append(gpa, arg.ptr);
            break;
        }
    }
    while (it.next()) |arg| try program.append(gpa, arg.ptr);
    if (program.items.len == 0) die("run what? bx run [options] [--] PROGRAM [ARGS]", .{});
    if (dataflow and focus == null) die("--dataflow needs a function: --focus FN", .{});
    const interactive = !detach and c.isatty(0) != 0 and c.isatty(1) != 0;

    const name = std.fs.path.basename(std.mem.span(program.items[0].?));
    const drrun = findDrrun(gpa);
    const client = findClient(gpa);
    var argv: std.ArrayList(?[*:0]const u8) = .empty;
    try argv.appendSlice(gpa, &.{ drrun.ptr, "-c", client.ptr });
    if (sample_ms) |v| try argv.appendSlice(gpa, &.{ "-sample_ms", (try gpa.dupeSentinel(u8, v, 0)).ptr });
    try argv.append(gpa, "--");
    try argv.appendSlice(gpa, program.items);
    try argv.append(gpa, null);

    // the log is named after the child, so open it in the child: make the
    // path here with a placeholder for the pid
    const started = wallMs(io);
    const pid = c.fork();
    if (pid < 0) die("fork failed", .{});
    if (pid == 0) {
        // its own session: no terminal, so no SIGHUP when ssh goes, no ^C
        _ = c.setsid();
        var pbuf: [4096]u8 = undefined;
        const path = if (log_path) |p|
            std.fmt.bufPrintSentinel(&pbuf, "{s}", .{p}, 0) catch "/dev/null"
        else
            std.fmt.bufPrintSentinel(&pbuf, "/tmp/bx-{s}-{d}.log", .{ name, c.getpid() }, 0) catch "/dev/null";
        const log = c.open(path.ptr, c.O_WRONLY | c.O_CREAT | c.O_TRUNC | c.O_CLOEXEC, @as(c_uint, 0o644));
        const devnull = c.open("/dev/null", c.O_RDONLY);
        if (devnull >= 0) _ = c.dup2(devnull, 0);
        if (log >= 0) {
            _ = c.dup2(log, 1);
            _ = c.dup2(log, 2);
        }
        _ = c.execvp(drrun.ptr, @ptrCast(argv.items.ptr));
        const msg = "bx: couldn't start drrun (set BX_DRRUN or DYNAMORIO_HOME)\n";
        _ = c.write(2, msg, msg.len);
        c._exit(127);
    }
    const log_shown = if (log_path) |p| p else try std.fmt.allocPrint(gpa, "/tmp/bx-{s}-{d}.log", .{ name, pid });

    // wait for its session: the program's pid is drrun's (it execs the
    // program), but may not be if drrun is a wrapper, so take the newest
    // session started since
    const session_pid = while (true) {
        if (sessionSince(@intCast(pid), started)) |p| break p;
        var status: c_int = 0;
        if (c.waitpid(pid, &status, c.WNOHANG) == pid) {
            std.debug.print("bx: {s} exited before the client started ({s}). Its output, in {s}:\n", .{ name, describeStatus(status), log_shown });
            printTail(log_shown);
            std.process.exit(1);
        }
        if (wallMs(io) - started > 60_000) die("no session after 60s; output in {s}", .{log_shown});
        try io.sleep(.fromMilliseconds(20), .awake);
    };

    if (!interactive) {
        std.debug.print("{s} running as pid {d}, output in {s}\n", .{ name, session_pid, log_shown });
        if (!detach) std.debug.print("(not a terminal, so no view: `bx report`, `bx top` from a terminal, `bx stop`)\n", .{});
        return;
    }
    // give the client a moment to load the program's symbols before a focus
    if (focus != null) try io.sleep(.fromMilliseconds(300), .awake);
    try tui.run(gpa, io, .{ .pid = session_pid, .focus = focus, .dataflow = dataflow });

    if (shm.processAlive(session_pid)) {
        std.debug.print("{s} (pid {d}) is still running, output in {s}\n  bx top     to look again\n  bx stop    to end it\n", .{ name, session_pid, log_shown });
    } else {
        std.debug.print("{s} (pid {d}) has exited, output in {s}\n", .{ name, session_pid, log_shown });
    }
}

/// `pid`'s session, or else the newest one started at `since_ms` or later.
fn sessionSince(pid: u32, since_ms: u64) ?u32 {
    if (shm.open(pid)) |s| {
        shm.unmap(s);
        return pid;
    } else |_| {}
    const newest = shm.findSession() orelse return null;
    const s = shm.open(newest) catch return null;
    defer shm.unmap(s);
    // DynamoRIO's clock and ours may disagree by a little
    return if (s.unixStartedMs() + 1000 >= since_ms) newest else null;
}

fn describeStatus(status: c_int) []const u8 {
    const S = struct {
        var buf: [64]u8 = undefined;
    };
    const st: u32 = @bitCast(status);
    if (st & 0x7f == 0) return std.fmt.bufPrint(&S.buf, "exit status {d}", .{(st >> 8) & 0xff}) catch "";
    return std.fmt.bufPrint(&S.buf, "signal {d}", .{st & 0x7f}) catch "";
}

/// Prints the last few KB of a file to stderr.
fn printTail(path: []const u8) void {
    var pbuf: [4096]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&pbuf, "{s}", .{path}, 0) catch return;
    const fd = c.open(p.ptr, c.O_RDONLY);
    if (fd < 0) return;
    defer _ = c.close(fd);
    const size = c.lseek(fd, 0, c.SEEK_END);
    _ = c.lseek(fd, @max(0, size - 4096), c.SEEK_SET);
    var buf: [4096]u8 = undefined;
    const n = c.read(fd, &buf, buf.len);
    if (n > 0) std.debug.print("{s}\n", .{buf[0..@intCast(n)]});
}

// ---------------------------------------------------------------------------
// ls, clean, stop

/// Calls `f` with the pid of every session in /dev/shm.
fn forEachSession(ctx: anytype, comptime f: fn (@TypeOf(ctx), u32) void) void {
    const dir = c.opendir("/dev/shm") orelse return;
    defer _ = c.closedir(dir);
    while (c.readdir(dir)) |ent| {
        const name = shm.cstr(&ent.*.d_name);
        if (!std.mem.startsWith(u8, name, "bx.")) continue;
        const pid = std.fmt.parseInt(u32, name[3..], 10) catch continue;
        f(ctx, pid);
    }
}

const Row = struct { pid: u32, started_ms: u64, samples: u64, focus: [64]u8 = @splat(0), cmd: [160]u8 = @splat(0) };

fn list(gpa: Allocator, io: std.Io) void {
    const L = struct {
        rows: std.ArrayList(Row) = .empty,
        stale: usize = 0,
        gpa: Allocator,
        fn add(l: *@This(), pid: u32) void {
            if (!shm.processAlive(pid)) {
                l.stale += 1;
                return;
            }
            const s = shm.open(pid) catch return;
            defer shm.unmap(s);
            var r: Row = .{ .pid = pid, .started_ms = s.unixStartedMs(), .samples = Session.load(&s.total_samples) };
            if (s.currentFocus()) |fi| shm.setCstr(&r.focus, s.funcName(fi));
            readCmdline(pid, &r.cmd);
            l.rows.append(l.gpa, r) catch {};
        }
    };
    var l: L = .{ .gpa = gpa };
    forEachSession(&l, L.add);
    std.mem.sort(Row, l.rows.items, {}, struct {
        fn lt(_: void, a: Row, b: Row) bool {
            return a.started_ms > b.started_ms;
        }
    }.lt);
    if (l.rows.items.len == 0) {
        std.debug.print("no running sessions. Start one with: bx run PROGRAM [ARGS]\n", .{});
    } else {
        var out: std.ArrayList(u8) = .empty;
        out.print(gpa, "{s:>8} {s:>9} {s:>10}  {s:<16}  COMMAND\n", .{ "PID", "UP", "SAMPLES", "FOCUS" }) catch {};
        const now_ms = wallMs(io);
        for (l.rows.items) |r| {
            var up: [16]u8 = undefined;
            out.print(gpa, "{d:>8} {s:>9} {d:>10}  {s:<16}  {s}\n", .{
                r.pid, fmtDuration(&up, now_ms -| r.started_ms), r.samples, shm.cstr(&r.focus), shm.cstr(&r.cmd),
            }) catch {};
        }
        _ = c.write(1, out.items.ptr, out.items.len);
    }
    if (l.stale > 0) std.debug.print("({d} session{s} of exited programs: `bx clean` removes them)\n", .{ l.stale, if (l.stale == 1) "" else "s" });
}

fn fmtDuration(buf: []u8, ms: u64) []const u8 {
    const s = ms / 1000;
    if (s < 60) return std.fmt.bufPrint(buf, "{d}s", .{s}) catch "";
    if (s < 3600) return std.fmt.bufPrint(buf, "{d}m{d:0>2}s", .{ s / 60, s % 60 }) catch "";
    if (s < 86400) return std.fmt.bufPrint(buf, "{d}h{d:0>2}m", .{ s / 3600, s / 60 % 60 }) catch "";
    return std.fmt.bufPrint(buf, "{d}d{d:0>2}h", .{ s / 86400, s / 3600 % 24 }) catch "";
}

/// /proc/PID/cmdline with spaces between arguments, cut to fit `out`.
fn readCmdline(pid: u32, out: []u8) void {
    var pbuf: [32]u8 = undefined;
    const p = std.fmt.bufPrintSentinel(&pbuf, "/proc/{d}/cmdline", .{pid}, 0) catch return;
    const fd = c.open(p.ptr, c.O_RDONLY);
    if (fd < 0) return;
    defer _ = c.close(fd);
    const n = c.read(fd, out.ptr, out.len - 1);
    if (n <= 0) return;
    const len: usize = @intCast(n);
    for (out[0..len]) |*ch| if (ch.* == 0) {
        ch.* = ' ';
    };
    out[len] = 0;
    if (len > 0 and out[len - 1] == ' ') out[len - 1] = 0;
}

fn clean() void {
    const C = struct {
        n: usize = 0,
        fn rm(cl: *@This(), pid: u32) void {
            if (shm.processAlive(pid)) return;
            shm.unlink(pid);
            cl.n += 1;
        }
    };
    var cl: C = .{};
    forEachSession(&cl, C.rm);
    std.debug.print("removed {d} stale session{s}\n", .{ cl.n, if (cl.n == 1) "" else "s" });
}

fn stop(io: std.Io, it: anytype) !void {
    var pid: ?u32 = null;
    var force = false;
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "-9") or std.mem.eql(u8, arg, "--force")) {
            force = true;
        } else if (std.mem.eql(u8, arg, "-p")) {
            pid = parsePid(it.next() orelse die("-p needs a pid", .{}));
        } else if (isNumber(arg)) {
            pid = parsePid(arg);
        } else die("unexpected argument '{s}' (`bx help` for usage)", .{arg});
    }
    const p = pid orelse shm.findSession() orelse die("no running session", .{});
    // only programs running under bx: don't kill an arbitrary pid by mistake
    const s = shm.open(p) catch die("pid {d} has no bx session", .{p});
    defer shm.unmap(s);
    var cmd: [160]u8 = @splat(0);
    readCmdline(p, &cmd);
    if (c.kill(@intCast(p), c.SIGTERM) != 0) die("can't signal pid {d}", .{p});
    var waited: u32 = 0;
    while (shm.processAlive(p)) : (waited += 50) {
        // The app gets its SIGTERM first, handler and all. DynamoRIO can sit
        // on it, though (see libbx's clientThread), so after a while ask the
        // client to end the process as if by SIGTERM.
        if (waited == 2000) Session.store(&s.exit_request, @as(u32, c.SIGTERM));
        if (waited >= 7000) {
            if (!force) die("pid {d} is still running 7s after SIGTERM; `bx stop -9 {d}` kills it", .{ p, p });
            _ = c.kill(@intCast(p), c.SIGKILL);
            std.debug.print("killed {d} ({s})\n", .{ p, shm.cstr(&cmd) });
            return;
        }
        try io.sleep(.fromMilliseconds(50), .awake);
    }
    std.debug.print("stopped {d} ({s})\n", .{ p, shm.cstr(&cmd) });
}
