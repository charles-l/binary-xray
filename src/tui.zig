//! bxtop: terminal viewer for a running binary-xray session.
//!
//! Function view: every function the sampler has seen, sorted by how hot it is
//! right now. Press enter on one to switch the client to exact per-block
//! counting for it, and see its source with per-line execution counts.
const std = @import("std");
const shm = @import("shm");
const view = @import("view");
const c = @import("c");

const Session = shm.Session;
const Allocator = std.mem.Allocator;

const usage =
    \\usage: bxtop [-p PID] [--dump [--focus FUNCTION [--disasm]] [--wait SECONDS] [-n ROWS]]
    \\
    \\Attaches to the newest running `drrun -c libbx.so` session (or PID's).
    \\
    \\  -p PID          attach to this process's session
    \\  --dump          print a report instead of the interactive view
    \\  --focus NAME    (with --dump) count NAME's lines exactly before reporting
    \\  --wait SECONDS  (with --dump) how long to measure for (default 1)
    \\  -n ROWS         (with --dump) how many functions to list (default 20)
    \\  --disasm        (with --focus) also print its annotated disassembly
    \\
    \\keys: up/down/j/k move, pgup/pgdn page, enter focus function (exact line counts),
    \\      b/esc/left back to functions, d toggle disassembly, s toggle sort (recent/total), q quit
    \\
;

const Args = struct {
    pid: ?u32 = null,
    dump: bool = false,
    focus: ?[]const u8 = null,
    wait_s: f64 = 1,
    rows: usize = 20,
    disasm: bool = false,
};

fn die(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("bxtop: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

fn parseArgs(init: std.process.Init) Args {
    var a: Args = .{};
    var it = init.minimal.args.iterate();
    _ = it.next();
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("{s}", .{usage});
            std.process.exit(0);
        } else if (std.mem.eql(u8, arg, "-p")) {
            const v = it.next() orelse die("-p needs a pid", .{});
            a.pid = std.fmt.parseInt(u32, v, 10) catch die("bad pid: {s}", .{v});
        } else if (std.mem.eql(u8, arg, "--disasm")) {
            a.disasm = true;
        } else if (std.mem.eql(u8, arg, "--dump")) {
            a.dump = true;
        } else if (std.mem.eql(u8, arg, "--focus")) {
            a.focus = it.next() orelse die("--focus needs a function name", .{});
        } else if (std.mem.eql(u8, arg, "--wait")) {
            const v = it.next() orelse die("--wait needs seconds", .{});
            a.wait_s = std.fmt.parseFloat(f64, v) catch die("bad --wait: {s}", .{v});
        } else if (std.mem.eql(u8, arg, "-n")) {
            const v = it.next() orelse die("-n needs a number", .{});
            a.rows = std.fmt.parseInt(usize, v, 10) catch die("bad -n: {s}", .{v});
        } else {
            die("unknown argument: {s}\n\n{s}", .{ arg, usage });
        }
    }
    if (a.focus != null and !a.dump) die("--focus is only for --dump; in the interactive view press enter on a function", .{});
    return a;
}

var g_io: std.Io = undefined;

fn now() f64 {
    const ns = std.Io.Clock.awake.now(g_io).toNanoseconds();
    return @as(f64, @floatFromInt(ns)) / 1e9;
}

fn writeAll(bytes: []const u8) void {
    var rest = bytes;
    while (rest.len > 0) {
        const n = c.write(1, rest.ptr, rest.len);
        if (n <= 0) return;
        rest = rest[@intCast(n)..];
    }
}

// ---------------------------------------------------------------------------
// shared model

const Model = struct {
    s: *Session,
    samples: std.ArrayList(u64) = .empty,
    rates: view.Rates = .{},
    order: std.ArrayList(u32) = .empty,
    total_rate: f64 = 0,
    sample_rate: view.Rates = .{},
    last_t: f64,
    sort_recent: bool = true,

    // focused function
    exec: std.ArrayList(u64) = .empty,
    exec_rates: view.Rates = .{},
    line_samples: std.ArrayList(u64) = .empty,
    insn_exec: std.ArrayList(u64) = .empty,
    insn_rates: view.Rates = .{},
    lines_for: ?u32 = null,

    /// `alpha`: weight of this interval in the smoothed rates; null = ~1.5s smoothing
    fn update(m: *Model, gpa: Allocator, alpha_override: ?f64) !void {
        const t = now();
        const dt = t - m.last_t;
        m.last_t = t;
        const alpha = alpha_override orelse @min(1.0, dt / 1.5);

        try view.funcSamples(gpa, m.s, &m.samples);
        try m.rates.update(gpa, m.samples.items, dt, alpha);
        try m.sample_rate.update(gpa, &.{Session.load(&m.s.total_samples)}, dt, alpha);
        m.total_rate = 0;
        for (m.rates.rate.items) |r| m.total_rate += r;

        m.order.clearRetainingCapacity();
        for (0..m.samples.items.len) |i| try m.order.append(gpa, @intCast(i));
        std.mem.sort(u32, m.order.items, m, struct {
            fn lt(mm: *const Model, a: u32, b: u32) bool {
                if (mm.sort_recent) {
                    const ra = mm.rates.rate.items[a];
                    const rb = mm.rates.rate.items[b];
                    if (ra != rb) return ra > rb;
                }
                return mm.samples.items[a] > mm.samples.items[b];
            }
        }.lt);

        if (m.s.currentFocus()) |f| {
            if (m.lines_for != f) {
                m.exec_rates.reset();
                m.insn_rates.reset();
                m.lines_for = f;
            }
            try view.lineExecCounts(gpa, m.s, f, &m.exec);
            try view.lineSampleCounts(gpa, m.s, f, &m.line_samples);
            try m.exec_rates.update(gpa, m.exec.items, dt, alpha);
            try view.insnExecCounts(gpa, m.s, f, &m.insn_exec);
            try m.insn_rates.update(gpa, m.insn_exec.items, dt, alpha);
        } else {
            m.lines_for = null;
        }
    }

    fn totalSamples(m: *const Model) u64 {
        var t: u64 = 0;
        for (m.samples.items) |n| t += n;
        return t;
    }
};

fn location(buf: []u8, s: *const Session, f: *const shm.Func) []const u8 {
    const where = if (f.file != shm.none)
        std.fmt.bufPrint(buf, "{s}:{d}", .{ std.fs.path.basename(s.filePath(f.file)), f.first_line }) catch buf
    else
        std.fmt.bufPrint(buf, "{s}", .{std.fs.path.basename(s.modulePath(f.module))}) catch buf;
    if (f.inlined_into == shm.none) return where;
    const more = std.fmt.bufPrint(buf[where.len..], " (inlined into {s})", .{s.funcName(f.inlined_into)}) catch "";
    return buf[0 .. where.len + more.len];
}

fn pct(part: f64, whole: f64) f64 {
    return if (whole > 0) 100 * part / whole else 0;
}

/// Truncate to `width` columns (bytes; tabs expanded) and append.
/// Appends `text` cut to `width` columns, dropping control characters (so text
/// can't inject escape sequences: emit those separately). Returns columns used.
fn appendClipped(out: *std.ArrayList(u8), gpa: Allocator, text: []const u8, width: usize) !usize {
    var col: usize = 0;
    for (text) |ch| {
        const continuation = ch & 0xc0 == 0x80; // UTF-8 tail byte: same column
        if (col >= width and !continuation) break;
        if (ch == '\t') {
            const spaces = @min(4 - col % 4, width - col);
            try out.appendNTimes(gpa, ' ', spaces);
            col += spaces;
        } else if (continuation) {
            try out.append(gpa, ch);
        } else if (ch >= 0x20 and ch != 0x7f) {
            try out.append(gpa, ch);
            col += 1;
        }
    }
    return col;
}

fn bar(out: *std.ArrayList(u8), gpa: Allocator, frac: f64, width: usize) !void {
    const eighths = [_][]const u8{ " ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█" };
    const total: usize = @intFromFloat(@round(std.math.clamp(frac, 0, 1) * @as(f64, @floatFromInt(width * 8))));
    var i: usize = 0;
    while (i < width) : (i += 1) {
        const cell = @min(8, total -| i * 8);
        try out.appendSlice(gpa, eighths[cell]);
    }
}

fn fmtCount(buf: []u8, n: f64) []const u8 {
    if (n >= 1e9) return std.fmt.bufPrint(buf, "{d:.1}G", .{n / 1e9}) catch buf;
    if (n >= 1e6) return std.fmt.bufPrint(buf, "{d:.1}M", .{n / 1e6}) catch buf;
    if (n >= 1e4) return std.fmt.bufPrint(buf, "{d:.1}k", .{n / 1e3}) catch buf;
    return std.fmt.bufPrint(buf, "{d:.0}", .{n}) catch buf;
}

// ---------------------------------------------------------------------------
// disassembly (shared by --dump and the interactive view)

/// Source files by index, loaded on first use (null if unreadable).
const Sources = struct {
    map: std.AutoHashMapUnmanaged(u32, ?view.Source) = .empty,

    fn line(srcs: *Sources, gpa: Allocator, io: std.Io, s: *const Session, file: u32, n: u32) []const u8 {
        if (file == shm.none) return "";
        const gop = srcs.map.getOrPut(gpa, file) catch return "";
        if (!gop.found_existing) gop.value_ptr.* = view.Source.load(gpa, io, s.filePath(file)) catch null;
        return if (gop.value_ptr.*) |src| src.line(n) else "";
    }
};

/// Rows of the annotated disassembly: each run of instructions from one
/// source line is preceded by that line.
const DisRow = union(enum) {
    source: struct { file: u32, line: u32 },
    insn: usize, // index into the function's insns
};

fn disasmRows(gpa: Allocator, insns: []const shm.Insn, rows: *std.ArrayList(DisRow)) !void {
    rows.clearRetainingCapacity();
    var file: u32 = shm.none;
    var line: u32 = 0;
    for (insns, 0..) |insn, i| {
        if (insn.line != 0 and (insn.file != file or insn.line != line)) {
            file = insn.file;
            line = insn.line;
            try rows.append(gpa, .{ .source = .{ .file = file, .line = line } });
        }
        try rows.append(gpa, .{ .insn = i });
    }
}

fn sourceRowText(buf: []u8, s: *const Session, srcs: *Sources, gpa: Allocator, io: std.Io, file: u32, line: u32) []const u8 {
    const text = std.mem.trim(u8, srcs.line(gpa, io, s, file, line), " \t");
    return std.fmt.bufPrint(buf, "{s}:{d}  {s}", .{ std.fs.path.basename(s.filePath(file)), line, text }) catch buf;
}

/// OFFSET EXEC/s EXECS SAMPLES columns of an instruction row.
fn insnCols(buf: []u8, func_start: u64, insn: *const shm.Insn, rate: f64, execs: u64, samples: u64) []const u8 {
    var off: [24]u8 = undefined;
    const o = std.fmt.bufPrint(&off, "+{x:0>4}", .{insn.addr -% func_start}) catch "";
    if (execs == 0 and samples == 0)
        return std.fmt.bufPrint(buf, "{s:>7} {s:>8} {s:>8} {s:>7}  ", .{ o, "", "", "" }) catch buf;
    var b1: [16]u8 = undefined;
    var b2: [16]u8 = undefined;
    return std.fmt.bufPrint(buf, "{s:>7} {s:>8} {s:>8} {d:>7}  ", .{ o, fmtCount(&b1, rate), fmtCount(&b2, @floatFromInt(execs)), samples }) catch buf;
}

const disasm_header = "{s:>7} {s:>8} {s:>8} {s:>7}  ";
const disasm_header_args = .{ "OFFSET", "EXEC/s", "EXECS", "SAMPLES" };

// ---------------------------------------------------------------------------
// --dump

fn dump(gpa: Allocator, io: std.Io, s: *Session, a: Args) !void {
    var focused: ?u32 = null;
    if (a.focus) |name| {
        focused = view.focusByName(s, io, name, 2000) catch |err| switch (err) {
            error.NotFound => die("no function named '{s}' in the target", .{name}),
            else => die("the client didn't answer the focus request (is the process still running?)", .{}),
        };
        // wait for the client to apply it
        var waited: u32 = 0;
        while (s.currentFocus() != focused and waited < 2000) : (waited += 10) try io.sleep(.fromMilliseconds(10), .awake);
    }

    // Two snapshots `wait` apart, with the second at full weight: the rates are
    // exactly the averages over the wait.
    var m: Model = .{ .s = s, .last_t = now() };
    try m.update(gpa, 1);
    try io.sleep(.fromNanoseconds(@intFromFloat(a.wait_s * 1e9)), .awake);
    try m.update(gpa, 1);

    var out: std.ArrayList(u8) = .empty;
    const total = m.totalSamples();
    try out.print(gpa, "pid {d}{s}: {d} samples ({d} in app code, {d} dropped), sampling every {d}ms of CPU time\n\n", .{
        s.pid,
        if (Session.load(&s.exited) != 0) " (exited)" else "",
        Session.load(&s.total_samples),
        Session.load(&s.app_samples),
        Session.load(&s.dropped_samples),
        s.sample_period_ms,
    });
    try out.print(gpa, "{s:>7} {s:>7} {s:>9}  {s:<32} {s}\n", .{ "RECENT", "TOTAL", "SAMPLES", "FUNCTION", "LOCATION" });
    for (m.order.items[0..@min(a.rows, m.order.items.len)]) |i| {
        const f = &s.funcs[i];
        var loc_buf: [256]u8 = undefined;
        try out.print(gpa, "{d:>6.1}% {d:>6.1}% {d:>9}  {s:<32} {s}\n", .{
            pct(m.rates.rate.items[i], m.total_rate),
            pct(@floatFromInt(m.samples.items[i]), @floatFromInt(total)),
            m.samples.items[i],
            s.funcName(i),
            location(&loc_buf, s, f),
        });
    }

    if (focused) |fi| {
        const f = &s.funcs[fi];
        try out.print(gpa, "\n{s} ({s}), {d} blocks counted exactly over {d:.1}s:\n", .{ s.funcName(fi), s.filePath(f.file), view.instrumentedBlocks(s, fi), a.wait_s });
        try out.print(gpa, "{s:>6} {s:>10} {s:>12} {s:>8}\n", .{ "LINE", "EXEC/s", "EXECS", "SAMPLES" });
        const src: ?view.Source = if (f.file != shm.none) view.Source.load(gpa, io, s.filePath(f.file)) catch null else null;
        for (m.exec.items, 0..) |n, k| {
            const line = f.first_line + @as(u32, @intCast(k));
            try out.print(gpa, "{d:>6} {d:>10.0} {d:>12} {d:>8}  ", .{ line, m.exec_rates.rate.items[k], n, m.line_samples.items[k] });
            if (src) |sr| _ = try appendClipped(&out, gpa, sr.line(line), 100);
            try out.append(gpa, '\n');
        }
        if (a.disasm) try dumpDisasm(gpa, io, s, &m, fi, &out);
        s.requestFocus(null);
    }
    writeAll(out.items);
}

fn dumpDisasm(gpa: Allocator, io: std.Io, s: *const Session, m: *const Model, fi: u32, out: *std.ArrayList(u8)) !void {
    const owner = view.blockOwner(s, fi);
    const insns = s.funcInsns(owner);
    if (insns.len == 0) {
        try out.appendSlice(gpa, "\n(no disassembly published yet)\n");
        return;
    }
    try out.print(gpa, "\ndisassembly of {s} ({d} instructions):\n" ++ disasm_header ++ "\n", .{s.funcName(owner)} ++ .{insns.len} ++ disasm_header_args);
    var rows: std.ArrayList(DisRow) = .empty;
    try disasmRows(gpa, insns, &rows);
    var srcs: Sources = .{};
    const start = s.funcs[owner].start;
    for (rows.items) |row| switch (row) {
        .source => |sl| {
            var buf: [256]u8 = undefined;
            try out.appendSlice(gpa, "                                    ");
            _ = try appendClipped(out, gpa, sourceRowText(&buf, s, &srcs, gpa, io, sl.file, sl.line), 100);
            try out.append(gpa, '\n');
        },
        .insn => |k| {
            var buf: [96]u8 = undefined;
            const execs = if (k < m.insn_exec.items.len) m.insn_exec.items[k] else 0;
            const rate = if (k < m.insn_rates.rate.items.len) m.insn_rates.rate.items[k] else 0;
            try out.appendSlice(gpa, insnCols(&buf, start, &insns[k], rate, execs, s.pcSamples(insns[k].addr)));
            try out.appendSlice(gpa, "    ");
            _ = try appendClipped(out, gpa, shm.cstr(&insns[k].text), 100);
            try out.append(gpa, '\n');
        },
    };
}

// ---------------------------------------------------------------------------
// interactive

var orig_termios: c.struct_termios = undefined;

fn enterRaw() void {
    _ = c.tcgetattr(0, &orig_termios);
    var raw = orig_termios;
    raw.c_lflag &= ~@as(c.tcflag_t, c.ICANON | c.ECHO | c.ISIG | c.IEXTEN);
    raw.c_iflag &= ~@as(c.tcflag_t, c.IXON | c.ICRNL);
    raw.c_cc[c.VMIN] = 0;
    raw.c_cc[c.VTIME] = 0;
    _ = c.tcsetattr(0, c.TCSAFLUSH, &raw);
    writeAll("\x1b[?1049h\x1b[?25l");
}

fn leaveRaw() void {
    writeAll("\x1b[0m\x1b[?25h\x1b[?1049l");
    _ = c.tcsetattr(0, c.TCSAFLUSH, &orig_termios);
}

fn termSize() struct { rows: usize, cols: usize } {
    var ws: c.struct_winsize = undefined;
    if (c.ioctl(1, c.TIOCGWINSZ, &ws) == 0 and ws.ws_row > 0 and ws.ws_col > 0) {
        return .{ .rows = ws.ws_row, .cols = ws.ws_col };
    }
    return .{ .rows = 24, .cols = 80 };
}

const Key = enum { none, quit, up, down, page_up, page_down, home, end, enter, back, sort, disasm };

fn readKeys(buf: []Key) []Key {
    var bytes: [64]u8 = undefined;
    const n = c.read(0, &bytes, bytes.len);
    if (n <= 0) return buf[0..0];
    const in = bytes[0..@intCast(n)];
    var k: usize = 0;
    var i: usize = 0;
    while (i < in.len and k < buf.len) {
        const rest = in[i..];
        const Seq = struct { s: []const u8, key: Key };
        const seqs = [_]Seq{
            .{ .s = "\x1b[A", .key = .up },         .{ .s = "\x1b[B", .key = .down },
            .{ .s = "\x1b[D", .key = .back },       .{ .s = "\x1b[5~", .key = .page_up },
            .{ .s = "\x1b[6~", .key = .page_down }, .{ .s = "\x1b[H", .key = .home },
            .{ .s = "\x1b[F", .key = .end },        .{ .s = "\x1bOA", .key = .up },
            .{ .s = "\x1bOB", .key = .down },       .{ .s = "\x1bOD", .key = .back },
        };
        var matched = false;
        for (seqs) |sq| {
            if (std.mem.startsWith(u8, rest, sq.s)) {
                buf[k] = sq.key;
                k += 1;
                i += sq.s.len;
                matched = true;
                break;
            }
        }
        if (matched) continue;
        buf[k] = switch (rest[0]) {
            'q', 3 => .quit,
            'k' => .up,
            'j' => .down,
            'g' => .home,
            'G' => .end,
            '\r', '\n', 'l' => .enter,
            'b', 'h', 127, 8 => .back,
            0x1b => if (rest.len == 1) .back else .none,
            's' => .sort,
            'd' => .disasm,
            else => .none,
        };
        k += 1;
        i += 1;
    }
    return buf[0..k];
}

const Ui = struct {
    m: Model,
    in_lines: bool = false,
    sel: usize = 0, // index into m.order
    top: usize = 0,
    sel_func: ?u32 = null,
    line_top: usize = 0,
    src: ?view.Source = null,
    src_file: u32 = shm.none,
    /// in the line view: show the annotated disassembly instead
    disasm: bool = false,
    srcs: Sources = .{},
    dis_rows: std.ArrayList(DisRow) = .empty,
    io: std.Io,
    status: []const u8 = "",

    fn handle(ui: *Ui, key: Key, page: usize) bool {
        const s = ui.m.s;
        switch (key) {
            .quit => return false,
            .sort => ui.m.sort_recent = !ui.m.sort_recent,
            .disasm => if (ui.in_lines) {
                ui.disasm = !ui.disasm;
                ui.line_top = 0;
            },
            .enter => if (!ui.in_lines and ui.sel < ui.m.order.items.len) {
                const f = ui.m.order.items[ui.sel];
                if (s.funcs[f].file == shm.none) {
                    ui.status = "no line info for that function (built without -g?)";
                } else {
                    s.requestFocus(f);
                    ui.in_lines = true;
                    ui.line_top = 0;
                    ui.status = "";
                }
            },
            .back => if (ui.in_lines) {
                s.requestFocus(null);
                ui.in_lines = false;
            },
            .up => if (ui.in_lines) {
                ui.line_top -|= 1;
            } else {
                ui.sel -|= 1;
            },
            .down => if (ui.in_lines) {
                ui.line_top += 1;
            } else {
                ui.sel += 1;
            },
            .page_up => if (ui.in_lines) {
                ui.line_top -|= page;
            } else {
                ui.sel -|= page;
            },
            .page_down => if (ui.in_lines) {
                ui.line_top += page;
            } else {
                ui.sel += page;
            },
            .home => if (ui.in_lines) {
                ui.line_top = 0;
            } else {
                ui.sel = 0;
            },
            .end => if (ui.in_lines) {
                ui.line_top = std.math.maxInt(usize) / 2;
            } else {
                ui.sel = std.math.maxInt(usize) / 2;
            },
            .none => {},
        }
        return true;
    }

    fn render(ui: *Ui, gpa: Allocator, out: *std.ArrayList(u8)) !void {
        const s = ui.m.s;
        const size = termSize();
        const w = size.cols;
        out.clearRetainingCapacity();
        try out.appendSlice(gpa, "\x1b[H");

        // header
        const total = Session.load(&s.total_samples);
        const in_app = Session.load(&s.app_samples);
        const alive = Session.load(&s.exited) == 0 and shm.processAlive(s.pid);
        var head: [256]u8 = undefined;
        const h = std.fmt.bufPrint(&head, " bxtop  pid {d} {s}  {d} samples ({d:.0}/s)  app code {d:.1}%  dropped {d}", .{
            s.pid,
            if (alive) "running" else "EXITED",
            total,
            ui.m.sample_rate.rate.items[0],
            pct(@floatFromInt(in_app), @floatFromInt(total)),
            Session.load(&s.dropped_samples),
        }) catch &head;
        try out.appendSlice(gpa, "\x1b[7m");
        _ = try appendClipped(out, gpa, h, w);
        try out.appendNTimes(gpa, ' ', w -| h.len);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        if (ui.in_lines) {
            try ui.renderLines(gpa, out, size.rows - 1, w);
        } else {
            try ui.renderFuncs(gpa, out, size.rows - 1, w);
        }
        try out.appendSlice(gpa, "\x1b[J");
    }

    fn renderFuncs(ui: *Ui, gpa: Allocator, out: *std.ArrayList(u8), rows: usize, w: usize) !void {
        const s = ui.m.s;
        const m = &ui.m;
        var help: [200]u8 = undefined;
        const hl = std.fmt.bufPrint(&help, " sorted by {s} (s)   enter: exact line counts   q: quit   {s}", .{
            if (m.sort_recent) "recent samples" else "total samples",
            ui.status,
        }) catch &help;
        try out.appendSlice(gpa, "\x1b[2m");
        _ = try appendClipped(out, gpa, hl, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        var hdr: [128]u8 = undefined;
        try out.appendSlice(gpa, "\x1b[1m");
        _ = try appendClipped(out, gpa, std.fmt.bufPrint(&hdr, "  {s:>7} {s:>7} {s:>9}  {s:<16}  FUNCTION", .{ "RECENT", "TOTAL", "SAMPLES", "" }) catch &hdr, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        const list_rows = rows -| 3;
        const n = m.order.items.len;
        if (n == 0) {
            try out.appendSlice(gpa, "  (no samples yet)\x1b[K\r\n");
            return;
        }
        ui.sel = @min(ui.sel, n - 1);
        if (ui.sel < ui.top) ui.top = ui.sel;
        if (ui.sel >= ui.top + list_rows) ui.top = ui.sel + 1 - list_rows;

        const total: f64 = @floatFromInt(m.totalSamples());
        const focus = s.currentFocus();
        for (m.order.items[ui.top..@min(n, ui.top + list_rows)], ui.top..) |fi, row| {
            const f = &s.funcs[fi];
            const recent = pct(m.rates.rate.items[fi], m.total_rate);
            try out.appendSlice(gpa, if (row == ui.sel) "\x1b[7m" else "");
            var line: [512]u8 = undefined;
            var loc: [256]u8 = undefined;
            const marker: []const u8 = if (focus == fi) "*" else " ";
            const prefix = std.fmt.bufPrint(&line, "{s} {d:>6.1}% {d:>6.1}% {d:>9}  ", .{
                marker,
                recent,
                pct(@floatFromInt(m.samples.items[fi]), total),
                m.samples.items[fi],
            }) catch &line;
            _ = try appendClipped(out, gpa, prefix, w);
            var used = prefix.len;
            if (used + 16 < w) {
                try out.appendSlice(gpa, if (row == ui.sel) "" else "\x1b[31m");
                try bar(out, gpa, recent / 100, 16);
                try out.appendSlice(gpa, if (row == ui.sel) "" else "\x1b[0m");
                try out.appendSlice(gpa, "  ");
                used += 18;
            }
            used += try appendClipped(out, gpa, s.funcName(fi), w -| used);
            used += try appendClipped(out, gpa, "  ", w -| used);
            try out.appendSlice(gpa, "\x1b[2m");
            _ = try appendClipped(out, gpa, location(&loc, s, f), w -| used);
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        }
    }

    fn renderDisasm(ui: *Ui, gpa: Allocator, out: *std.ArrayList(u8), rows: usize, w: usize, fi: u32) !void {
        const s = ui.m.s;
        const m = &ui.m;
        const owner = view.blockOwner(s, fi);
        const insns = s.funcInsns(owner);

        var help: [512]u8 = undefined;
        const hl = std.fmt.bufPrint(&help, " {s}  disassembly of {s}, {d} instructions   d: source   b/esc: back to functions", .{
            s.funcName(fi), s.funcName(owner), insns.len,
        }) catch &help;
        try out.appendSlice(gpa, "\x1b[2m");
        _ = try appendClipped(out, gpa, hl, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        try out.appendSlice(gpa, "\x1b[1m");
        var hdr: [128]u8 = undefined;
        _ = try appendClipped(out, gpa, std.fmt.bufPrint(&hdr, disasm_header ++ "{s:<12}  INSTRUCTION", disasm_header_args ++ .{""}) catch &hdr, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        if (insns.len == 0) {
            try out.appendSlice(gpa, "  (disassembling...)\x1b[K\r\n");
            return;
        }
        try disasmRows(gpa, insns, &ui.dis_rows);
        const list_rows = rows -| 3;
        ui.line_top = @min(ui.line_top, ui.dis_rows.items.len -| list_rows);

        var max_rate: f64 = 0;
        for (m.insn_rates.rate.items) |r| max_rate = @max(max_rate, r);
        const start = s.funcs[owner].start;
        const end = @min(ui.dis_rows.items.len, ui.line_top + list_rows);
        for (ui.dis_rows.items[ui.line_top..end]) |row| {
            switch (row) {
                .source => |sl| {
                    var buf: [256]u8 = undefined;
                    // a source line, under the columns: the code below is its
                    const own = sl.file == s.funcs[fi].file and sl.line >= s.funcs[fi].first_line and sl.line <= s.funcs[fi].last_line;
                    try out.appendSlice(gpa, if (own) "\x1b[1;36m" else "\x1b[36m");
                    var used = try appendClipped(out, gpa, "                                       ", w);
                    used += try appendClipped(out, gpa, sourceRowText(&buf, s, &ui.srcs, gpa, ui.io, sl.file, sl.line), w -| used);
                },
                .insn => |k| {
                    const execs = if (k < m.insn_exec.items.len) m.insn_exec.items[k] else 0;
                    const rate = if (k < m.insn_rates.rate.items.len) m.insn_rates.rate.items[k] else 0;
                    const samples = s.pcSamples(insns[k].addr);
                    var cols: [96]u8 = undefined;
                    const prefix = insnCols(&cols, start, &insns[k], rate, execs, samples);
                    if (execs == 0) try out.appendSlice(gpa, "\x1b[2m");
                    var used = try appendClipped(out, gpa, prefix, w);
                    if (used + 14 < w) {
                        try out.appendSlice(gpa, "\x1b[31m");
                        try bar(out, gpa, if (max_rate > 0) rate / max_rate else 0, 12);
                        try out.appendSlice(gpa, "\x1b[39m  ");
                        used += 14;
                    }
                    _ = try appendClipped(out, gpa, shm.cstr(&insns[k].text), w -| used);
                },
            }
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        }
    }

    fn renderLines(ui: *Ui, gpa: Allocator, out: *std.ArrayList(u8), rows: usize, w: usize) !void {
        const s = ui.m.s;
        const m = &ui.m;
        const fi = s.currentFocus() orelse {
            try out.appendSlice(gpa, " switching to exact counting...\x1b[K\r\n");
            return;
        };
        if (ui.disasm) return ui.renderDisasm(gpa, out, rows, w, fi);
        const f = &s.funcs[fi];

        if (ui.src_file != f.file) {
            if (ui.src) |sr| sr.deinit(gpa);
            ui.src = view.Source.load(gpa, ui.io, s.filePath(f.file)) catch null;
            ui.src_file = f.file;
        }

        var help: [512]u8 = undefined;
        const hl = std.fmt.bufPrint(&help, " {s}  {s}:{d}-{d}   {d} blocks counted exactly   d: disassembly   b/esc: back to functions", .{
            s.funcName(fi), s.filePath(f.file), f.first_line, f.last_line, view.instrumentedBlocks(s, fi),
        }) catch &help;
        try out.appendSlice(gpa, "\x1b[2m");
        _ = try appendClipped(out, gpa, hl, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        try out.appendSlice(gpa, "\x1b[1m");
        var hdr: [128]u8 = undefined;
        _ = try appendClipped(out, gpa, std.fmt.bufPrint(&hdr, "{s:>6} {s:>8} {s:>8} {s:>7}  {s:<12}  SOURCE", .{ "LINE", "EXEC/s", "EXECS", "SAMPLES", "" }) catch &hdr, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        // a little context around the function
        const first = f.first_line -| 2;
        const last = f.last_line + 2;
        const list_rows = rows -| 3;
        const span = last - first + 1;
        ui.line_top = @min(ui.line_top, span -| list_rows);

        var max_rate: f64 = 0;
        for (m.exec_rates.rate.items) |r| max_rate = @max(max_rate, r);

        var line_no = first + @as(u32, @intCast(ui.line_top));
        var drawn: usize = 0;
        while (line_no <= last and drawn < list_rows) : ({
            line_no += 1;
            drawn += 1;
        }) {
            const in_func = line_no >= f.first_line and line_no <= f.last_line;
            const k = line_no -% f.first_line;
            const rate = if (in_func and k < m.exec_rates.rate.items.len) m.exec_rates.rate.items[k] else 0;
            const execs = if (in_func and k < m.exec.items.len) m.exec.items[k] else 0;
            const samples = if (in_func and k < m.line_samples.items.len) m.line_samples.items[k] else 0;

            var cols: [128]u8 = undefined;
            var b1: [16]u8 = undefined;
            var b2: [16]u8 = undefined;
            const prefix = if (in_func and (execs > 0 or samples > 0))
                std.fmt.bufPrint(&cols, "{d:>6} {s:>8} {s:>8} {d:>7}  ", .{ line_no, fmtCount(&b1, rate), fmtCount(&b2, @floatFromInt(execs)), samples }) catch &cols
            else
                std.fmt.bufPrint(&cols, "{d:>6} {s:>8} {s:>8} {s:>7}  ", .{ line_no, "", "", "" }) catch &cols;
            if (!in_func or execs == 0) try out.appendSlice(gpa, "\x1b[2m");
            _ = try appendClipped(out, gpa, prefix, w);
            var used = prefix.len;
            if (used + 14 < w) {
                try out.appendSlice(gpa, "\x1b[31m");
                try bar(out, gpa, if (max_rate > 0) rate / max_rate else 0, 12);
                try out.appendSlice(gpa, "\x1b[39m  ");
                used += 14;
            }
            if (ui.src) |sr| _ = try appendClipped(out, gpa, sr.line(line_no), w -| used);
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        }
    }
};

fn interactive(gpa: Allocator, io: std.Io, s: *Session) !void {
    if (c.isatty(0) == 0 or c.isatty(1) == 0) die("the interactive view needs a terminal; use --dump for a report", .{});
    var ui: Ui = .{ .m = .{ .s = s, .last_t = now() }, .io = io };
    try ui.m.update(gpa, null);

    enterRaw();
    defer leaveRaw();

    var out: std.ArrayList(u8) = .empty;
    var keys: [32]Key = undefined;
    var last_update = now();
    while (true) {
        if (now() - last_update >= 0.25) {
            try ui.m.update(gpa, null);
            last_update = now();
        }
        try ui.render(gpa, &out);
        writeAll(out.items);

        var pfd: c.struct_pollfd = .{ .fd = 0, .events = c.POLLIN, .revents = 0 };
        _ = c.poll(&pfd, 1, 250);
        if (pfd.revents & c.POLLIN != 0) {
            const page = termSize().rows -| 4;
            for (readKeys(&keys)) |k| {
                if (!ui.handle(k, page)) {
                    if (ui.in_lines) s.requestFocus(null);
                    return;
                }
            }
        }
    }
}

pub fn main(init: std.process.Init) !void {
    // everything lives as long as the process
    const gpa = init.arena.allocator();
    g_io = init.io;
    const a = parseArgs(init);
    const s = view.attach(a.pid) catch |err| die("{s}", .{view.attachErrorMessage(err)});
    defer shm.unmap(s);
    if (a.dump) try dump(gpa, init.io, s, a) else try interactive(gpa, init.io, s);
}
