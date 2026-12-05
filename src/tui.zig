//! bxtop: terminal viewer for a running binary-xray session.
//!
//! Function view: every function the sampler has seen, sorted by how hot it is
//! right now. Press enter on one to switch the client to exact per-block
//! counting for it, and see its source with per-line execution counts.
const std = @import("std");
const shm = @import("shm");
const view = @import("view");
const c = @import("c");
const cfg = @import("cfg");

const Session = shm.Session;
const Allocator = std.mem.Allocator;

const usage =
    \\usage: bxtop [-p PID] [--focus FUNCTION [--dataflow]]
    \\       bxtop [-p PID] --dump [--focus FUNCTION [--disasm] [--dataflow] [--ab LIB.so:FN]]
    \\                             [--callers|--callees FUNCTION] [--wait SECONDS] [-n ROWS]
    \\
    \\Attaches to the newest running `drrun -c libbx.so` session (or PID's).
    \\See also `bx`, which also starts programs under the client.
    \\
    \\  -p PID          attach to this process's session
    \\  --dump          print a report instead of the interactive view
    \\  --focus NAME    count NAME's lines exactly: open the view on it, or
    \\                  (with --dump) before reporting
    \\  --wait SECONDS  (with --dump) how long to measure for (default 1)
    \\  -n ROWS         (with --dump) how many functions to list (default 20)
    \\  --disasm        (with --focus) also print its annotated disassembly
    \\  --dataflow      (with --focus) also profile the values and addresses it works on
    \\  --ab LIB.so:FN  (with --focus) time it against FN from LIB.so, swapped in live:
    \\                  calls/s for --wait seconds each way (FN takes the same arguments)
    \\  --callers NAME  (with --dump) also print who calls NAME (sampled call paths)
    \\  --callees NAME  (with --dump) also print what NAME calls
    \\
    \\keys: up/down/j/k move, pgup/pgdn page, enter focus function (exact line counts),
    \\      c callers/callees of the function, b/esc/left back, d toggle disassembly,
    \\      v toggle dataflow profiling, s cycle sort (recent/total/inclusive),
    \\      p freeze the order of the list, q quit
    \\
;

pub const Tree = struct { name: []const u8, dir: view.Direction };

pub const Args = struct {
    pid: ?u32 = null,
    dump: bool = false,
    /// count it exactly: before the report (--dump), or open the view on it
    focus: ?[]const u8 = null,
    wait_s: f64 = 1,
    rows: usize = 20,
    disasm: bool = false,
    dataflow: bool = false,
    /// LIB:SYMBOL to A/B against the focused function
    ab: ?[]const u8 = null,
    tree: ?Tree = null,
};

/// What error messages start with (the bx command sets its own name).
pub var prog: []const u8 = "bxtop";

pub fn die(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("{s}: " ++ fmt ++ "\n", .{prog} ++ args);
    std.process.exit(1);
}

/// Parses bxtop's arguments from `it`, past the program name.
pub fn parseArgs(it: anytype) Args {
    var a: Args = .{};
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("{s}", .{usage});
            std.process.exit(0);
        } else if (std.mem.eql(u8, arg, "-p")) {
            const v = it.next() orelse die("-p needs a pid", .{});
            a.pid = std.fmt.parseInt(u32, v, 10) catch die("bad pid: {s}", .{v});
        } else if (std.mem.eql(u8, arg, "--callers") or std.mem.eql(u8, arg, "--callees")) {
            const name = it.next() orelse die("{s} needs a function name", .{arg});
            a.tree = .{ .name = name, .dir = if (std.mem.eql(u8, arg, "--callers")) .callers else .callees };
        } else if (std.mem.eql(u8, arg, "--ab")) {
            a.ab = it.next() orelse die("--ab needs LIB.so:FUNCTION", .{});
        } else if (std.mem.eql(u8, arg, "--dataflow")) {
            a.dataflow = true;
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
    if (!a.dump and (a.ab != null or a.tree != null or a.disasm)) die("--ab, --disasm, --callers and --callees are for --dump", .{});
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

const Sort = enum {
    recent,
    total,
    inclusive,

    fn next(so: Sort) Sort {
        return switch (so) {
            .recent => .total,
            .total => .inclusive,
            .inclusive => .recent,
        };
    }

    fn label(so: Sort) []const u8 {
        return switch (so) {
            .recent => "recent samples",
            .total => "total samples",
            .inclusive => "samples including callees",
        };
    }
};

const Model = struct {
    s: *Session,
    samples: std.ArrayList(u64) = .empty,
    rates: view.Rates = .{},
    /// samples including callees (from the sampled call stacks)
    incl: std.ArrayList(u64) = .empty,
    order: std.ArrayList(u32) = .empty,
    total_rate: f64 = 0,
    sample_rate: view.Rates = .{},
    last_t: f64,
    sort: Sort = .recent,
    /// the sort `order` was last put in from scratch (see reorder)
    ordered_by: ?Sort = null,
    /// keep the order as it is (p)
    frozen: bool = false,
    /// sort from scratch every time (reports: exact, not steady)
    strict: bool = false,

    // focused function
    exec: std.ArrayList(u64) = .empty,
    exec_rates: view.Rates = .{},
    line_samples: std.ArrayList(u64) = .empty,
    insn_exec: std.ArrayList(u64) = .empty,
    insn_rates: view.Rates = .{},
    branches: std.ArrayList(view.BranchStat) = .empty,
    loops: std.ArrayList(view.Loop) = .empty,
    lines_for: ?u32 = null,

    /// Orders the functions by `sort`, steadily: the list keeps its previous
    /// order where neighbours are close, so rows don't trade places at every
    /// refresh. (With `frozen`, only new functions are added, at the end.)
    fn reorder(m: *Model, gpa: Allocator) !void {
        const n_funcs = m.samples.items.len;
        // functions only ever seen as callers have no samples of their own
        const listed = struct {
            fn f(mm: *const Model, i: usize) bool {
                return mm.samples.items[i] != 0 or mm.incl.items[i] != 0;
            }
        }.f;
        var seen = try std.DynamicBitSetUnmanaged.initEmpty(gpa, n_funcs);
        defer seen.deinit(gpa);
        // the previous order, then newcomers
        var w: usize = 0;
        for (m.order.items) |i| {
            if (i >= n_funcs or !listed(m, i) or seen.isSet(i)) continue;
            seen.set(i);
            m.order.items[w] = i;
            w += 1;
        }
        m.order.items.len = w;
        for (0..n_funcs) |i| if (!seen.isSet(i) and listed(m, i)) try m.order.append(gpa, @intCast(i));
        if (m.frozen) return;

        const key = struct {
            fn f(mm: *const Model, i: u32) f64 {
                return switch (mm.sort) {
                    .recent => mm.rates.rate.items[i],
                    .total => @floatFromInt(mm.samples.items[i]),
                    .inclusive => @floatFromInt(mm.incl.items[i]),
                };
            }
        }.f;
        if (m.ordered_by != m.sort or m.strict) {
            // a new sort (or the first): from scratch
            m.ordered_by = m.sort;
            std.mem.sort(u32, m.order.items, m, struct {
                fn lt(mm: *const Model, a: u32, b: u32) bool {
                    const ka = key(mm, a);
                    const kb = key(mm, b);
                    if (ka != kb) return ka > kb;
                    return mm.samples.items[a] > mm.samples.items[b];
                }
            }.lt);
            return;
        }
        // Neighbours swap only when the lower one is clearly ahead: for the
        // smoothed recent rates by 30% and a sample a second, for the counts
        // (which only grow) by any amount. Bubble passes: few moves each time.
        const factor: f64, const slack: f64 = if (m.sort == .recent) .{ 1.3, 1 } else .{ 1, 0 };
        const items = m.order.items;
        var pass: usize = 0;
        while (pass < items.len) : (pass += 1) {
            var swapped = false;
            for (0..items.len -| 1) |j| {
                if (key(m, items[j + 1]) > key(m, items[j]) * factor + slack) {
                    std.mem.swap(u32, &items[j], &items[j + 1]);
                    swapped = true;
                }
            }
            if (!swapped) break;
        }
    }

    /// `alpha`: weight of this interval in the smoothed rates; null = ~1.5s smoothing
    fn update(m: *Model, gpa: Allocator, alpha_override: ?f64) !void {
        const t = now();
        const dt = t - m.last_t;
        m.last_t = t;
        const alpha = alpha_override orelse @min(1.0, dt / 1.5);

        try view.funcSamples(gpa, m.s, &m.samples);
        try m.rates.update(gpa, m.samples.items, dt, alpha);
        try m.sample_rate.update(gpa, &.{Session.load(&m.s.total_samples)}, dt, alpha);
        try view.inclusiveSamples(gpa, m.s, &m.incl);
        m.incl.items.len = @min(m.incl.items.len, m.samples.items.len);
        try m.incl.appendNTimes(gpa, 0, m.samples.items.len - m.incl.items.len);
        m.total_rate = 0;
        for (m.rates.rate.items) |r| m.total_rate += r;

        try m.reorder(gpa);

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
            try view.branchStats(gpa, m.s, f, m.insn_exec.items, &m.branches);
            try view.loops(gpa, m.s, f, m.insn_exec.items, m.branches.items, &m.loops);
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

/// Columns `text` takes (as appendClipped counts them, tabs as one).
fn textCols(text: []const u8) usize {
    var n: usize = 0;
    for (text) |ch| {
        if (ch & 0xc0 != 0x80 and ch >= 0x20 and ch != 0x7f) n += 1;
    }
    return n;
}

/// Appends a note (items separated by two spaces) to the row being drawn, which
/// has `used` of `w` columns filled: after it if it fits, else on rows of its
/// own under it, indented to `indent`, at most `max_rows` of them (wrapping
/// between items; "…" if some didn't fit). Leaves the last row unterminated.
/// Returns the number of rows added.
fn appendNote(out: *std.ArrayList(u8), gpa: Allocator, note: []const u8, used: usize, w: usize, indent: usize, max_rows: usize) !usize {
    if (note.len == 0) return 0;
    if (used + 3 + textCols(note) <= w or max_rows == 0) {
        try out.appendSlice(gpa, "\x1b[0;33m");
        const u = used + try appendClipped(out, gpa, "   ", w -| used);
        _ = try appendClipped(out, gpa, note, w -| u);
        return 0;
    }
    const ind = if (indent + 30 <= w) indent else @min(4, w);
    var rows: usize = 0;
    var col: usize = 0;
    var it = std.mem.splitSequence(u8, note, "  ");
    while (it.next()) |raw| {
        const item = std.mem.trim(u8, raw, " ");
        if (item.len == 0) continue;
        if (rows == 0 or col + 2 + textCols(item) > w) {
            if (rows == max_rows) {
                if (col + 2 <= w) try out.appendSlice(gpa, " …");
                break;
            }
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n\x1b[0;33m");
            try out.appendNTimes(gpa, ' ', ind);
            col = ind;
            rows += 1;
        } else {
            try out.appendSlice(gpa, "  ");
            col += 2;
        }
        col += try appendClipped(out, gpa, item, w -| col);
    }
    return rows;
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
// notes on loops and branches (focused function)

/// A share as a percentage, with the precision a branch's needs: "33%",
/// "0.02%", "<0.01%", "99.98%".
fn printPct(w: *std.Io.Writer, f: f64) void {
    const p = 100 * f;
    (if (p <= 0)
        w.writeAll("0%")
    else if (p >= 100)
        w.writeAll("100%")
    else if (p < 0.01)
        w.writeAll("<0.01%")
    else if (p > 99.99)
        w.writeAll(">99.99%")
    else if (p < 1 or p > 99)
        w.print("{d:.2}%", .{p})
    else
        w.print("{d:.0}%", .{p})) catch {};
}

/// What a branch's share means, per role (see view.BranchInfo).
fn roleLabel(role: view.BranchRole) []const u8 {
    return switch (role) {
        .loop_back => "loops back",
        .loop_exit => "exits loop",
        .skips_loop => "skips loop",
        .other => "taken",
    };
}

/// "loop 8000×/entry", "exits loop 0.02%", "taken 33%" for instruction `k`
/// of the focused code.
fn insnNote(buf: []u8, m: *const Model, k: usize) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    for (m.loops.items) |l| if (l.header == k and l.iterationsPerEntry() >= 1.05) {
        w.print("loop {s}×/entry  ", .{fmtIters(l.iterationsPerEntry())}) catch {};
    };
    if (m.lines_for) |f| {
        const owner = view.blockOwner(m.s, f);
        const insns = m.s.funcInsns(owner);
        for (m.branches.items) |b| if (b.insn == k and b.runs > 0 and k < insns.len) {
            const info = view.branchInfo(insns, m.loops.items, b);
            w.print("{s} ", .{roleLabel(info.role)}) catch {};
            printPct(&w, info.fraction);
        };
        if (k < insns.len) insnSiteNotes(&w, m.s, owner, insns[k].addr);
    }
    return std.mem.trim(u8, w.buffered(), " ");
}

/// The same for source line `line` of `file`: its loops, and what its
/// conditional branches do. Only branches that run about as often as the
/// line's busiest are shown, the rest (checks before or after a loop, say)
/// counted as "cold"; a loop's own back edge is left to its "loop" note.
fn lineNote(buf: []u8, m: *const Model, insns: []const shm.Insn, file: u32, line: u32) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    for (m.loops.items) |l| {
        const h = insns[loopLineInsn(insns, l.header)];
        if (h.file == file and h.line == line and l.iterationsPerEntry() >= 1.05) w.print("loop {s}×/entry  ", .{fmtIters(l.iterationsPerEntry())}) catch {};
    }
    var busiest: u64 = 0;
    for (m.branches.items) |b| {
        const i = insns[b.insn];
        if (i.file == file and i.line == line) busiest = @max(busiest, b.runs);
    }
    var cold: usize = 0;
    var prev: ?view.BranchRole = null;
    for (m.branches.items) |b| {
        const i = insns[b.insn];
        if (i.file != file or i.line != line or b.runs == 0) continue;
        const info = view.branchInfo(insns, m.loops.items, b);
        if (info.role == .loop_back) continue;
        if (b.runs * 100 < busiest) {
            cold += 1;
            continue;
        }
        // "taken 33%/33%": the same kind in a row shares its label
        if (prev == info.role) {
            w.writeAll("/") catch {};
        } else {
            w.print("{s}{s} ", .{ if (prev != null) "  " else "", roleLabel(info.role) }) catch {};
        }
        printPct(&w, info.fraction);
        prev = info.role;
    }
    if (cold > 0) w.print("{s}+{d} cold", .{ if (prev != null) "  " else "", cold }) catch {};
    if (m.lines_for) |f| {
        w.writeAll("  ") catch {};
        lineSiteNotes(&w, m.s, insns, view.blockOwner(m.s, f), file, line);
    }
    return std.mem.trim(u8, w.buffered(), " ");
}

/// The instruction whose source line a loop is shown on: its header, or if
/// that has no line (compiler-made code, common in rotated loops) the nearest
/// one before it that has, typically the loop statement's setup.
fn loopLineInsn(insns: []const shm.Insn, header: usize) usize {
    var k = header;
    while (true) {
        if (insns[k].line != 0) return k;
        if (k == 0) return header;
        k -= 1;
    }
}

fn fmtIters(x: f64) []const u8 {
    const S = struct {
        threadlocal var buf: [16]u8 = undefined;
    };
    if (x >= 100) return std.fmt.bufPrint(&S.buf, "{d:.0}", .{x}) catch "";
    return std.fmt.bufPrint(&S.buf, "{d:.1}", .{x}) catch "";
}

// ---------------------------------------------------------------------------
// dataflow notes (sites of the focused code, see shm.Site)

const arg_names = [_][]const u8{ "rdi", "rsi", "rdx", "rcx", "r8", "r9" };

fn humanBytes(buf: []u8, n: u64) []const u8 {
    const f: f64 = @floatFromInt(n);
    if (n >= 1 << 30) return std.fmt.bufPrint(buf, "{d:.1} GB", .{f / (1 << 30)}) catch "";
    if (n >= 1 << 20) return std.fmt.bufPrint(buf, "{d:.1} MB", .{f / (1 << 20)}) catch "";
    if (n >= 1 << 10) return std.fmt.bufPrint(buf, "{d:.1} KB", .{f / (1 << 10)}) catch "";
    return std.fmt.bufPrint(buf, "{d} B", .{n}) catch "";
}

/// "÷3 100%", "ld stride +8, 1.2 MB", "rdi 8000 100%" ...
fn siteNote(w: *std.Io.Writer, st: *const shm.Site) void {
    const events = Session.load(&st.events);
    if (events == 0) return;
    const ev: f64 = @floatFromInt(events);
    const top = Session.load(&st.values[0]);
    const share = @as(f64, @floatFromInt(Session.load(&st.counts[0]))) / ev;
    const distinct = Session.load(&st.distinct);
    switch (st.kind) {
        .arg, .divisor => {
            if (st.kind == .arg) w.print("{s} ", .{arg_names[@min(st.arg, 5)]}) catch {} else w.writeAll("÷") catch {};
            w.print("{d} {d:.0}%", .{ top, 100 * share }) catch {};
            if (distinct > 1) {
                const second = Session.load(&st.counts[1]);
                if (second > 0) w.print(" {d} {d:.0}%", .{ Session.load(&st.values[1]), 100 * @as(f64, @floatFromInt(second)) / ev }) catch {};
                if (distinct > 2) w.print(" (+{d}{s} more)", .{ distinct - 2, if (distinct >= shm.Site.distinct_cap) "+" else "" }) catch {};
            }
        },
        .load, .store => {
            w.print("{s}{d} ", .{ if (st.kind == .load) "ld" else "st", st.arg }) catch {};
            const stride: i64 = @bitCast(top);
            if (events < 2 or Session.load(&st.counts[0]) == 0) {
                w.writeAll("?") catch {};
            } else if (share >= 0.8) {
                if (stride == 0) w.writeAll("same address") catch {} else w.print("stride {s}{d}", .{ if (stride > 0) "+" else "", stride }) catch {};
            } else {
                const share2 = @as(f64, @floatFromInt(Session.load(&st.counts[1]))) / ev;
                const stride2: i64 = @bitCast(Session.load(&st.values[1]));
                if (share + share2 >= 0.8) {
                    w.print("strides {s}{d} {d:.0}% {s}{d} {d:.0}%", .{ if (stride > 0) "+" else "", stride, 100 * share, if (stride2 > 0) "+" else "", stride2, 100 * share2 }) catch {};
                } else {
                    w.print("irregular (stride {s}{d} {d:.0}%)", .{ if (stride > 0) "+" else "", stride, 100 * share }) catch {};
                }
            }
            var b: [16]u8 = undefined;
            const lines = Session.load(&st.lines);
            w.print(", {s}{s}", .{ if (Session.load(&st.lines_capped) != 0) "≥" else "", humanBytes(&b, lines * 64) }) catch {};
        },
    }
}

/// Notes of the sites on a source line of the focused code.
fn lineSiteNotes(w: *std.Io.Writer, s: *const Session, insns: []const shm.Insn, owner: u32, file: u32, line: u32) void {
    var first = true;
    for (s.sites[0..@min(Session.load(&s.n_sites), shm.max_sites)]) |*st| {
        if (st.func != owner or st.kind == .arg) continue;
        const k = cfg.index(insns, st.addr) orelse continue;
        if (insns[k].file != file or insns[k].line != line) continue;
        if (Session.load(&st.events) == 0) continue;
        w.writeAll(if (first) "" else "  ") catch {};
        siteNote(w, st);
        first = false;
    }
}

/// Notes of the sites at one instruction.
fn insnSiteNotes(w: *std.Io.Writer, s: *const Session, owner: u32, addr: u64) void {
    for (s.sites[0..@min(Session.load(&s.n_sites), shm.max_sites)]) |*st| {
        if (st.func != owner or st.addr != addr or Session.load(&st.events) == 0) continue;
        w.writeAll("  ") catch {};
        siteNote(w, st);
    }
}

/// "args: rdi 8000 100%  rsi ..." for the entry of `owner`, or "".
fn argsSummary(buf: []u8, s: *const Session, owner: u32) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    var any = false;
    for (s.sites[0..@min(Session.load(&s.n_sites), shm.max_sites)]) |*st| {
        if (st.func != owner or st.kind != .arg or Session.load(&st.events) == 0) continue;
        w.writeAll(if (any) "  " else "args: ") catch {};
        siteNote(&w, st);
        any = true;
    }
    return w.buffered();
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
        if (a.dataflow) {
            s.requestDataflow(true);
            waited = 0;
            while (Session.load(&s.dataflow_current) == 0 and waited < 2000) : (waited += 10) try io.sleep(.fromMilliseconds(10), .awake);
        }
    }

    // Two snapshots `wait` apart, with the second at full weight: the rates are
    // exactly the averages over the wait.
    var m: Model = .{ .s = s, .last_t = now(), .strict = true };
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
    if (a.rows > 0) try out.print(gpa, "{s:>7} {s:>7} {s:>7} {s:>9}  {s:<32} {s}\n", .{ "RECENT", "TOTAL", "INCL", "SAMPLES", "FUNCTION", "LOCATION" });
    for (m.order.items[0..@min(a.rows, m.order.items.len)]) |i| {
        const f = &s.funcs[i];
        var loc_buf: [256]u8 = undefined;
        try out.print(gpa, "{d:>6.1}% {d:>6.1}% {d:>6.1}% {d:>9}  {s:<32} {s}\n", .{
            pct(m.rates.rate.items[i], m.total_rate),
            pct(@floatFromInt(m.samples.items[i]), @floatFromInt(total)),
            pct(@floatFromInt(m.incl.items[i]), @floatFromInt(total)),
            m.samples.items[i],
            s.funcName(i),
            location(&loc_buf, s, f),
        });
    }

    if (a.tree) |t| try dumpTree(gpa, s, &m, t.name, t.dir, &out);

    if (focused) |fi| {
        const f = &s.funcs[fi];
        const has_lines = f.file != shm.none;
        try out.print(gpa, "\n{s} ({s}), {d} basic blocks, over {d:.1}s:\n", .{
            s.funcName(fi), if (has_lines) s.filePath(f.file) else "no line info", view.instrumentedBlocks(s, fi), a.wait_s,
        });
        if (has_lines) try out.print(gpa, "{s:>6} {s:>10} {s:>12} {s:>8}\n", .{ "LINE", "EXEC/s", "EXECS", "SAMPLES" });
        const src: ?view.Source = if (has_lines) view.Source.load(gpa, io, s.filePath(f.file)) catch null else null;
        for (m.exec.items, 0..) |n, k| {
            if (!has_lines) break;
            const line = f.first_line + @as(u32, @intCast(k));
            try out.print(gpa, "{d:>6} {d:>10.0} {d:>12} {d:>8}  ", .{ line, m.exec_rates.rate.items[k], n, m.line_samples.items[k] });
            if (src) |sr| _ = try appendClipped(&out, gpa, sr.line(line), 100);
            var nb: [512]u8 = undefined;
            const note = lineNote(&nb, &m, s.funcInsns(view.blockOwner(s, fi)), f.file, line);
            if (note.len > 0) try out.print(gpa, "   [{s}]", .{note});
            try out.append(gpa, '\n');
        }
        if (a.dataflow) try dumpSites(gpa, s, fi, &out);
        try dumpCalls(gpa, s, &m, fi, &out);
        // without line info, the instructions are all there is to show
        if (a.disasm or !has_lines) try dumpDisasm(gpa, io, s, &m, fi, &out);
        if (a.ab) |spec| try dumpAB(gpa, io, s, fi, spec, a.wait_s, &out);
        if (a.dataflow) s.requestDataflow(false);
        s.requestFocus(null);
    }
    writeAll(out.items);
}

fn dumpTree(gpa: Allocator, s: *const Session, m: *const Model, name: []const u8, dir: view.Direction, out: *std.ArrayList(u8)) !void {
    // the copy of `name` (out of line, or inlined somewhere) with the most samples
    var root: ?u32 = null;
    for (s.publishedFuncs(), 0..) |*f, i| {
        if (!std.mem.eql(u8, shm.cstr(&f.name), name) or i >= m.incl.items.len) continue;
        if (root == null or m.incl.items[i] > m.incl.items[root.?]) root = @intCast(i);
    }
    const r = root orelse {
        try out.print(gpa, "\nno samples in a function named '{s}'\n", .{name});
        return;
    };
    var rows: std.ArrayList(view.TreeRow) = .empty;
    try view.callTree(gpa, s, r, dir, 0.005, 64, &rows);
    const total = rows.items[0].samples;
    try out.print(gpa, "\n{s} of {s} ({d} samples incl. callees):\n{s:>7} {s:>9}  {s}\n", .{
        if (dir == .callers) "callers" else "callees", name, total, "SHARE", "SAMPLES", "CALL PATH",
    });
    for (rows.items) |row| {
        var loc: [256]u8 = undefined;
        try out.print(gpa, "{d:>6.1}% {d:>9}  ", .{ pct(@floatFromInt(row.samples), @floatFromInt(total)), row.samples });
        if (row.depth > 0) {
            for (1..row.depth) |_| try out.appendSlice(gpa, "   ");
            try out.appendSlice(gpa, if (dir == .callers) "<- " else "-> ");
        }
        try out.print(gpa, "{s}  {s}\n", .{ s.funcName(row.func), location(&loc, s, &s.funcs[row.func]) });
    }
}

/// The focused code's call sites, by how often they ran.
fn dumpCalls(gpa: Allocator, s: *const Session, m: *const Model, fi: u32, out: *std.ArrayList(u8)) !void {
    const owner = view.blockOwner(s, fi);
    const insns = s.funcInsns(owner);
    var calls: std.ArrayList(usize) = .empty;
    for (insns, 0..) |insn, k| {
        if ((insn.kind == .call or insn.kind == .indirect_call) and k < m.insn_exec.items.len and m.insn_exec.items[k] > 0) try calls.append(gpa, k);
    }
    if (calls.items.len == 0) return;
    std.mem.sort(usize, calls.items, m, struct {
        fn gt(mm: *const Model, a: usize, b: usize) bool {
            return mm.insn_exec.items[a] > mm.insn_exec.items[b];
        }
    }.gt);
    try out.print(gpa, "\ncall sites in {s}:\n{s:>7} {s:>10} {s:>12}  {s}\n", .{ s.funcName(owner), "OFFSET", "CALLS/s", "CALLS", "CALL" });
    for (calls.items[0..@min(calls.items.len, 15)]) |k| {
        var off: [24]u8 = undefined;
        try out.print(gpa, "{s:>7} {d:>10.0} {d:>12}  {s}   ({s}:{d})\n", .{
            std.fmt.bufPrint(&off, "+{x:0>4}", .{insns[k].addr - s.funcs[owner].start}) catch "",
            if (k < m.insn_rates.rate.items.len) m.insn_rates.rate.items[k] else 0,
            m.insn_exec.items[k],
            shm.cstr(&insns[k].text),
            std.fs.path.basename(s.filePath(insns[k].file)),
            insns[k].line,
        });
    }
}

/// The focused code's dataflow sites, line by line.
fn dumpSites(gpa: Allocator, s: *const Session, fi: u32, out: *std.ArrayList(u8)) !void {
    const owner = view.blockOwner(s, fi);
    const insns = s.funcInsns(owner);
    try out.print(gpa, "\ndataflow of {s} (a sample of executions):\n", .{s.funcName(owner)});
    var buf: [1024]u8 = undefined;
    const args = argsSummary(&buf, s, owner);
    if (args.len > 0) try out.print(gpa, "  {s}\n", .{args});
    for (s.sites[0..@min(Session.load(&s.n_sites), shm.max_sites)]) |*st| {
        if (st.func != owner or st.kind == .arg or Session.load(&st.events) == 0) continue;
        const k = cfg.index(insns, st.addr) orelse continue;
        var w: std.Io.Writer = .fixed(&buf);
        siteNote(&w, st);
        try out.print(gpa, "  +{x:0>4} {s}:{d}  {d:>9} seen  {s:<40}  {s}\n", .{
            st.addr - s.funcs[owner].start,
            std.fs.path.basename(s.filePath(insns[k].file)),
            insns[k].line,
            Session.load(&st.events),
            shm.cstr(&insns[k].text),
            w.buffered(),
        });
    }
}

/// Calls of the (out-of-line) function `fi` so far: runs of its entry.
fn entryCalls(gpa: Allocator, s: *const Session, fi: u32) !u64 {
    var exec: std.ArrayList(u64) = .empty;
    defer exec.deinit(gpa);
    try view.insnExecCounts(gpa, s, fi, &exec);
    return if (exec.items.len > 0) exec.items[0] else 0;
}

fn sleepS(io: std.Io, seconds: f64) !void {
    try io.sleep(.fromNanoseconds(@intFromFloat(seconds * 1e9)), .awake);
}

/// Wait up to 2s for `cond`.
fn waitFor(io: std.Io, s: *const Session, comptime cond: fn (*const Session) bool) !bool {
    var waited: u32 = 0;
    while (!cond(s)) : (waited += 10) {
        if (waited >= 2000) return false;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    return true;
}

/// Time the focused function `fi` against a replacement swapped in live.
fn dumpAB(gpa: Allocator, io: std.Io, s: *Session, fi: u32, spec: []const u8, wait_s: f64, out: *std.ArrayList(u8)) !void {
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse die("--ab needs LIB.so:FUNCTION, got '{s}'", .{spec});
    var lib = spec[0..colon];
    const sym = spec[colon + 1 ..];
    // the client resolves paths from the target's directory: make it absolute
    var abs: [4096]u8 = undefined;
    var lib_z: [4096]u8 = undefined;
    if (lib.len >= lib_z.len) die("path too long", .{});
    @memcpy(lib_z[0..lib.len], lib);
    lib_z[lib.len] = 0;
    if (c.realpath(@ptrCast(&lib_z), @ptrCast(&abs)) == null) die("no such file: {s}", .{lib});
    lib = std.mem.sliceTo(&abs, 0);
    if (s.funcs[fi].inlined_into != shm.none) die("{s} is inlined here: there's no function entry to swap", .{s.funcName(fi)});

    const seq = s.requestReplacement(lib, sym);
    var waited: u32 = 0;
    while (Session.load(&s.replace_ack) != seq) : (waited += 10) {
        if (waited >= 3000) die("the client didn't answer the replacement request", .{});
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    if (Session.load(&s.replace_loaded) == 0) {
        try out.print(gpa, "\nA/B: {s}\n", .{shm.cstr(&s.replace_error)});
        return;
    }

    // A: the original, counted at its entry only (counting every block would
    // slow it down)
    Session.store(&s.calls_only, 1);
    defer Session.store(&s.calls_only, 0);
    try sleepS(io, 0.3); // let the client rebuild it
    const a0 = try entryCalls(gpa, s, fi);
    const t0 = now();
    try sleepS(io, wait_s);
    const a_rate = @as(f64, @floatFromInt(try entryCalls(gpa, s, fi) - a0)) / (now() - t0);

    // B: the replacement, counted by the client's shim
    Session.store(&s.replace_on, 1);
    if (!try waitFor(io, s, struct {
        fn f(ss: *const Session) bool {
            return Session.load(&ss.replace_active) != 0;
        }
    }.f)) {
        try out.print(gpa, "\nA/B: the replacement didn't take effect ({s})\n", .{shm.cstr(&s.replace_error)});
        Session.store(&s.replace_on, 0);
        return;
    }
    try sleepS(io, 0.2); // let threads leave the old code
    const b0 = Session.load(&s.replace_calls);
    const t1 = now();
    try sleepS(io, wait_s);
    const b_rate = @as(f64, @floatFromInt(Session.load(&s.replace_calls) - b0)) / (now() - t1);
    Session.store(&s.replace_on, 0);
    _ = try waitFor(io, s, struct {
        fn f(ss: *const Session) bool {
            return Session.load(&ss.replace_active) == 0;
        }
    }.f);

    var b1: [16]u8 = undefined;
    var b2: [16]u8 = undefined;
    var short: [256]u8 = undefined;
    try out.print(gpa,
        \\
        \\A/B of {s}, {d:.1}s each, swapped live:
        \\  A  original     {s:<32} {s:>9} calls/s
        \\  B  replacement  {s:<32} {s:>9} calls/s   {d:.2}x
        \\
    , .{
        s.funcName(fi),                         wait_s,
        s.funcName(fi),                         fmtCount(&b1, a_rate),
        shortSpec(&short, spec),                fmtCount(&b2, b_rate),
        if (a_rate > 0) b_rate / a_rate else 0,
    });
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
            var nb: [512]u8 = undefined;
            const note = insnNote(&nb, m, k);
            if (note.len > 0) try out.print(gpa, "   [{s}]", .{note});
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

const Key = enum { none, quit, up, down, page_up, page_down, home, end, enter, back, sort, disasm, tree, dataflow, freeze };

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
            'c' => .tree,
            'v' => .dataflow,
            'p' => .freeze,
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
    dataflow: bool = false,
    /// LIB:SYMBOL to A/B against the focused function
    ab: ?[]const u8 = null,
    tree: ?struct { name: []const u8, dir: view.Direction } = null,
    srcs: Sources = .{},
    dis_rows: std.ArrayList(DisRow) = .empty,
    /// call tree view (callers or callees of `tree_root`)
    in_tree: bool = false,
    tree_root: u32 = 0,
    tree_dir: view.Direction = .callers,
    tree_rows: std.ArrayList(view.TreeRow) = .empty,
    tree_sel: usize = 0,
    tree_top: usize = 0,
    io: std.Io,
    status: []const u8 = "",
    /// when zoomInto asked the client to count a function
    zoom_t: f64 = 0,

    fn handle(ui: *Ui, key: Key, page: usize) bool {
        const s = ui.m.s;
        // what up/down move: the line view scrolls, the lists move a selection
        const cursor: *usize = if (ui.in_lines) &ui.line_top else if (ui.in_tree) &ui.tree_sel else &ui.sel;
        switch (key) {
            .quit => return false,
            .sort => ui.m.sort = ui.m.sort.next(),
            .freeze => ui.m.frozen = !ui.m.frozen,
            .tree => if (ui.in_lines) {} else if (ui.in_tree) {
                ui.tree_dir = if (ui.tree_dir == .callers) .callees else .callers;
                ui.tree_sel = 0;
            } else if (ui.sel < ui.m.order.items.len) {
                ui.in_tree = true;
                ui.tree_root = ui.m.order.items[ui.sel];
                ui.tree_dir = .callers;
                ui.tree_sel = 0;
                ui.tree_top = 0;
            },
            .dataflow => if (ui.in_lines) s.requestDataflow(Session.load(&s.dataflow_request) == 0),
            .disasm => if (ui.in_lines) {
                ui.disasm = !ui.disasm;
                ui.line_top = 0;
            },
            .enter => if (ui.in_lines) {} else if (ui.in_tree) {
                const n = ui.tree_rows.items.len;
                if (n > 0) ui.zoomInto(ui.tree_rows.items[@min(ui.tree_sel, n - 1)].func);
            } else if (ui.m.order.items.len > 0) {
                ui.zoomInto(ui.m.order.items[@min(ui.sel, ui.m.order.items.len - 1)]);
            },
            // from the line view back to where we came from (and stop counting)
            .back => if (ui.in_lines) {
                s.requestFocus(null);
                ui.in_lines = false;
            } else {
                ui.in_tree = false;
            },
            .up => cursor.* -|= 1,
            .down => cursor.* += 1,
            .page_up => cursor.* -|= page,
            .page_down => cursor.* += page,
            .home => cursor.* = 0,
            .end => cursor.* = std.math.maxInt(usize) / 2,
            .none => {},
        }
        // the cursor names a function from now on, wherever the list moves it
        const moved = switch (key) {
            .up, .down, .page_up, .page_down, .home, .end => true,
            else => false,
        };
        if (moved and !ui.in_lines and !ui.in_tree) ui.followSelection(true);
        return true;
    }

    /// Puts the cursor back on the selected function after the list was
    /// reordered, or after the cursor moved (`moved`), selects what it's on.
    fn followSelection(ui: *Ui, moved: bool) void {
        const order = ui.m.order.items;
        if (order.len == 0) return;
        if (!moved) if (ui.sel_func) |f| {
            if (std.mem.indexOfScalar(u32, order, f)) |i| {
                ui.sel = i;
                return;
            }
        };
        ui.sel = @min(ui.sel, order.len - 1);
        ui.sel_func = order[ui.sel];
    }

    /// Switch to the line view of `f`, counting it exactly.
    fn zoomInto(ui: *Ui, f: u32) void {
        ui.m.s.requestFocus(f);
        ui.in_lines = true;
        ui.line_top = 0;
        ui.zoom_t = now();
        ui.status = "";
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
        } else if (ui.in_tree) {
            try ui.renderTree(gpa, out, size.rows - 1, w);
        } else {
            try ui.renderFuncs(gpa, out, size.rows - 1, w);
        }
        try out.appendSlice(gpa, "\x1b[J");
    }

    fn renderTree(ui: *Ui, gpa: Allocator, out: *std.ArrayList(u8), rows: usize, w: usize) !void {
        const s = ui.m.s;
        try view.callTree(gpa, s, ui.tree_root, ui.tree_dir, 0.002, 64, &ui.tree_rows);
        const total = if (ui.tree_rows.items.len > 0) ui.tree_rows.items[0].samples else 0;

        var help: [256]u8 = undefined;
        const hl = std.fmt.bufPrint(&help, " {s} of {s} ({d} samples incl. callees)   c: show {s}   enter: exact line counts   b: back", .{
            if (ui.tree_dir == .callers) "callers" else "callees",
            s.funcName(ui.tree_root),
            total,
            if (ui.tree_dir == .callers) "callees" else "callers",
        }) catch &help;
        try out.appendSlice(gpa, "\x1b[2m");
        _ = try appendClipped(out, gpa, hl, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        try out.appendSlice(gpa, "\x1b[1m");
        var hdr: [128]u8 = undefined;
        _ = try appendClipped(out, gpa, std.fmt.bufPrint(&hdr, "  {s:>7} {s:>9}  {s}", .{ "SHARE", "SAMPLES", if (ui.tree_dir == .callers) "CALL PATH (callers below)" else "CALL TREE (callees below)" }) catch &hdr, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        const list_rows = rows -| 3;
        const n = ui.tree_rows.items.len;
        if (n == 0) {
            try out.appendSlice(gpa, "  (no call stacks sampled yet)\x1b[K\r\n");
            return;
        }
        ui.tree_sel = @min(ui.tree_sel, n - 1);
        if (ui.tree_sel < ui.tree_top) ui.tree_top = ui.tree_sel;
        if (ui.tree_sel >= ui.tree_top + list_rows) ui.tree_top = ui.tree_sel + 1 - list_rows;
        for (ui.tree_rows.items[ui.tree_top..@min(n, ui.tree_top + list_rows)], ui.tree_top..) |row, i| {
            try out.appendSlice(gpa, if (i == ui.tree_sel) "\x1b[7m" else "");
            var line: [64]u8 = undefined;
            const prefix = std.fmt.bufPrint(&line, "  {d:>6.1}% {d:>9}  ", .{ pct(@floatFromInt(row.samples), @floatFromInt(total)), row.samples }) catch &line;
            var used = try appendClipped(out, gpa, prefix, w);
            if (row.depth > 0) {
                for (1..row.depth) |_| used += try appendClipped(out, gpa, "   ", w -| used);
                used += try appendClipped(out, gpa, if (ui.tree_dir == .callers) "← " else "→ ", w -| used);
            }
            used += try appendClipped(out, gpa, s.funcName(row.func), w -| used);
            used += try appendClipped(out, gpa, "  ", w -| used);
            var loc: [256]u8 = undefined;
            try out.appendSlice(gpa, "\x1b[2m");
            _ = try appendClipped(out, gpa, location(&loc, s, &s.funcs[row.func]), w -| used);
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        }
    }

    fn renderFuncs(ui: *Ui, gpa: Allocator, out: *std.ArrayList(u8), rows: usize, w: usize) !void {
        const s = ui.m.s;
        const m = &ui.m;
        var help: [512]u8 = undefined;
        const hl = std.fmt.bufPrint(&help, " sorted by {s} (s)   {s}   enter: exact line counts   c: callers/callees   q: quit   {s}", .{
            m.sort.label(),
            if (m.frozen) "ORDER FROZEN (p)" else "p: freeze order",
            ui.status,
        }) catch &help;
        try out.appendSlice(gpa, "\x1b[2m");
        _ = try appendClipped(out, gpa, hl, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        var hdr: [128]u8 = undefined;
        try out.appendSlice(gpa, "\x1b[1m");
        _ = try appendClipped(out, gpa, std.fmt.bufPrint(&hdr, "  {s:>7} {s:>7} {s:>7} {s:>9}  {s:<16}  FUNCTION", .{ "RECENT", "TOTAL", "INCL", "SAMPLES", "" }) catch &hdr, w);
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
            const prefix = std.fmt.bufPrint(&line, "{s} {d:>6.1}% {d:>6.1}% {d:>6.1}% {d:>9}  ", .{
                marker,
                recent,
                pct(@floatFromInt(m.samples.items[fi]), total),
                pct(@floatFromInt(m.incl.items[fi]), total),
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
        const hl = std.fmt.bufPrint(&help, " {s}  disassembly of {s}, {d} instructions   {s}   v: dataflow {s}   b/esc: back to functions", .{
            s.funcName(fi),
            s.funcName(owner),
            insns.len,
            if (s.funcs[fi].file == shm.none) "no line info (no -g, or a library)" else "d: source",
            if (Session.load(&s.dataflow_current) != 0) "on" else "off",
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
        var drawn: usize = 0;
        for (ui.dis_rows.items[ui.line_top..]) |row| {
            if (drawn >= list_rows) break;
            drawn += 1;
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
                    const text_col = used;
                    used += try appendClipped(out, gpa, shm.cstr(&insns[k].text), w -| used);
                    var nb: [512]u8 = undefined;
                    drawn += try appendNote(out, gpa, insnNote(&nb, m, k), used, w, text_col + 2, @min(3, list_rows - drawn));
                },
            }
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        }
    }

    fn renderLines(ui: *Ui, gpa: Allocator, out: *std.ArrayList(u8), rows: usize, w: usize) !void {
        const s = ui.m.s;
        const m = &ui.m;
        const fi = s.currentFocus() orelse {
            // the client answers within a few of its 20ms rounds, unless it
            // can't count this one (no code range: not in executable memory)
            if (now() - ui.zoom_t > 3) {
                s.requestFocus(null);
                ui.in_lines = false;
                ui.status = "couldn't count that one: it has no code range to instrument";
                return;
            }
            try out.appendSlice(gpa, " switching to exact counting...\x1b[K\r\n");
            return;
        };
        // without line info (no -g), the instructions are all there is
        if (ui.disasm or s.funcs[fi].file == shm.none) return ui.renderDisasm(gpa, out, rows, w, fi);
        const f = &s.funcs[fi];

        if (ui.src_file != f.file) {
            if (ui.src) |sr| sr.deinit(gpa);
            ui.src = view.Source.load(gpa, ui.io, s.filePath(f.file)) catch null;
            ui.src_file = f.file;
        }

        var help: [1024]u8 = undefined;
        var args_buf: [512]u8 = undefined;
        const dataflow_on = Session.load(&s.dataflow_current) != 0;
        const dataflow_state = if (dataflow_on) "on" else if (Session.load(&s.dataflow_request) != 0) "starting..." else "off";
        const hl = std.fmt.bufPrint(&help, " {s}  {s}:{d}-{d}   {d} basic blocks   v: dataflow {s}   d: disassembly   b/esc: back", .{
            s.funcName(fi), s.filePath(f.file), f.first_line, f.last_line, view.instrumentedBlocks(s, fi), dataflow_state,
        }) catch &help;
        try out.appendSlice(gpa, "\x1b[2m");
        _ = try appendClipped(out, gpa, hl, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        // the arguments it's called with get a row of their own
        var header_rows: usize = 3;
        if (dataflow_on) {
            const args = argsSummary(&args_buf, s, view.blockOwner(s, fi));
            try out.appendSlice(gpa, "\x1b[33m");
            _ = try appendClipped(out, gpa, " ", w);
            _ = try appendClipped(out, gpa, if (args.len > 0) args else "args: none recorded yet", w -| 1);
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
            header_rows += 1;
        }

        try out.appendSlice(gpa, "\x1b[1m");
        var hdr: [128]u8 = undefined;
        _ = try appendClipped(out, gpa, std.fmt.bufPrint(&hdr, "{s:>6} {s:>8} {s:>8} {s:>7}  {s:<12}  SOURCE", .{ "LINE", "EXEC/s", "EXECS", "SAMPLES", "" }) catch &hdr, w);
        try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");

        // a little context around the function
        const first = f.first_line -| 2;
        const last = f.last_line + 2;
        const list_rows = rows -| header_rows;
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
            const text_col = used;
            if (ui.src) |sr| used += try appendClipped(out, gpa, sr.line(line_no), w -| used);
            if (in_func and execs > 0) {
                var nb: [512]u8 = undefined;
                const note = lineNote(&nb, m, s.funcInsns(view.blockOwner(s, fi)), f.file, line_no);
                drawn += try appendNote(out, gpa, note, used, w, text_col + 4, @min(3, list_rows - drawn - 1));
            }
            try out.appendSlice(gpa, "\x1b[0m\x1b[K\r\n");
        }
    }
};

var quit_signal: std.atomic.Value(bool) = .init(false);

fn onQuitSignal(_: std.posix.SIG) callconv(.c) void {
    quit_signal.store(true, .monotonic);
}

fn interactive(gpa: Allocator, io: std.Io, s: *Session, a: Args) !void {
    if (c.isatty(0) == 0 or c.isatty(1) == 0) die("the interactive view needs a terminal; use --dump for a report", .{});
    var ui: Ui = .{ .m = .{ .s = s, .last_t = now() }, .io = io };
    try ui.m.update(gpa, null);
    ui.followSelection(false);
    if (a.focus) |name| {
        const fi = view.focusByName(s, io, name, 2000) catch |err| switch (err) {
            error.NotFound => die("no function named '{s}' in the target (yet?)", .{name}),
            else => die("the client didn't answer the focus request (is the process still running?)", .{}),
        };
        ui.zoomInto(fi);
        if (a.dataflow) s.requestDataflow(true);
    }

    // a dropped ssh connection (SIGHUP) or a kill: stop counting on the way
    // out, or the program keeps paying for it with no one watching
    const sa: std.posix.Sigaction = .{ .handler = .{ .handler = onQuitSignal }, .mask = std.posix.sigemptyset(), .flags = 0 };
    std.posix.sigaction(.HUP, &sa, null);
    std.posix.sigaction(.TERM, &sa, null);

    enterRaw();
    defer leaveRaw();

    var out: std.ArrayList(u8) = .empty;
    var keys: [32]Key = undefined;
    var last_update = now();
    while (true) {
        if (quit_signal.load(.monotonic)) {
            if (ui.in_lines) s.requestFocus(null);
            return;
        }
        if (now() - last_update >= 0.25) {
            try ui.m.update(gpa, null);
            ui.followSelection(false);
            last_update = now();
        }
        try ui.render(gpa, &out);
        writeAll(out.items);

        var pfd: c.struct_pollfd = .{ .fd = 0, .events = c.POLLIN, .revents = 0 };
        _ = c.poll(&pfd, 1, 250);
        if (pfd.revents & (c.POLLHUP | c.POLLERR | c.POLLNVAL) != 0) quit_signal.store(true, .monotonic);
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

/// Attaches to the session (`a.pid`'s or the newest) and shows it: the
/// interactive view, or with `a.dump` a report on stdout.
/// `gpa` should be an arena: allocations live as long as the process.
pub fn run(gpa: Allocator, io: std.Io, a: Args) !void {
    g_io = io;
    const s = view.attach(a.pid) catch |err| die("{s}", .{view.attachErrorMessage(err)});
    defer shm.unmap(s);
    if (a.dump) try dump(gpa, io, s, a) else try interactive(gpa, io, s, a);
}

/// "dir/lib.so:fn" → "lib.so:fn"
fn shortSpec(buf: []u8, spec: []const u8) []const u8 {
    const colon = std.mem.lastIndexOfScalar(u8, spec, ':') orelse return spec;
    return std.fmt.bufPrint(buf, "{s}{s}", .{ std.fs.path.basename(spec[0..colon]), spec[colon..] }) catch spec;
}
