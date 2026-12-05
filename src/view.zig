//! Viewer-side helpers shared by bxtop and bxgui: attaching to a session and
//! turning its raw counters into per-function and per-line statistics.
const std = @import("std");
const shm = @import("shm");
const Session = shm.Session;

pub const AttachError = error{ NoSession, NoSuchSession, IncompatibleSession, FailedToMMAP };

/// Attach to the session of `pid`, or the newest live one.
pub fn attach(pid: ?u32) AttachError!*Session {
    const p = pid orelse shm.findSession() orelse return error.NoSession;
    return shm.open(p) catch |err| switch (err) {
        error.NoSuchSession => error.NoSuchSession,
        error.IncompatibleSession => error.IncompatibleSession,
        else => error.FailedToMMAP,
    };
}

pub fn attachErrorMessage(err: AttachError) []const u8 {
    return switch (err) {
        error.NoSession => "no running bx session found. Start a program with: drrun -c zig-out/lib/libbx.so -- <program>",
        error.NoSuchSession => "no bx session for that pid",
        error.IncompatibleSession => "session was created by an incompatible libbx.so version",
        error.FailedToMMAP => "couldn't map the session",
    };
}

/// Smoothed per-second rates from monotonically increasing counters.
pub const Rates = struct {
    prev: std.ArrayList(u64) = .empty,
    rate: std.ArrayList(f64) = .empty,

    /// `alpha` = weight of the newest interval.
    pub fn update(r: *Rates, gpa: std.mem.Allocator, counts: []const u64, dt_s: f64, alpha: f64) !void {
        while (r.prev.items.len < counts.len) {
            // new entries start from their current value, i.e. no burst on first sight
            try r.prev.append(gpa, counts[r.prev.items.len]);
            try r.rate.append(gpa, 0);
        }
        if (dt_s <= 0) return;
        for (counts, 0..) |n, i| {
            const delta: f64 = @floatFromInt(n -| r.prev.items[i]);
            r.rate.items[i] = r.rate.items[i] * (1 - alpha) + (delta / dt_s) * alpha;
            r.prev.items[i] = n;
        }
    }

    pub fn reset(r: *Rates) void {
        r.prev.clearRetainingCapacity();
        r.rate.clearRetainingCapacity();
    }
};

/// Current sample count of every published function.
pub fn funcSamples(gpa: std.mem.Allocator, s: *const Session, out: *std.ArrayList(u64)) !void {
    out.clearRetainingCapacity();
    for (s.publishedFuncs()) |*f| try out.append(gpa, Session.load(&f.samples));
}

/// The function whose blocks hold `func`'s code: itself, or for inlined code
/// the function it was inlined into.
pub fn blockOwner(s: *const Session, func: u32) u32 {
    const into = s.funcs[func].inlined_into;
    return if (into == shm.none) func else into;
}

/// Exact execution counts of the source lines of `func`, from its
/// instrumented basic blocks. `out[i]` is the count for line `first_line + i`.
/// Within one copy of the code, a line runs as often as the hottest block
/// containing one of its statement starts (a `for` line has several: init,
/// condition, increment); copies (one per inlined call) add up.
pub fn lineExecCounts(gpa: std.mem.Allocator, s: *const Session, func: u32, out: *std.ArrayList(u64)) !void {
    const f = &s.funcs[func];
    out.clearRetainingCapacity();
    if (f.file == shm.none or f.last_line < f.first_line) return;
    try out.appendNTimes(gpa, 0, f.last_line - f.first_line + 1);
    const owner = blockOwner(s, func);

    // (line, site) → max over that copy's blocks
    var per_site: std.AutoArrayHashMapUnmanaged(struct { u32, u32 }, u64) = .empty;
    defer per_site.deinit(gpa);
    const n = @min(Session.load(&s.n_bb_lines), shm.max_bb_lines);
    for (s.bb_lines[0..n]) |bl| {
        if (bl.file != f.file or bl.line < f.first_line or bl.line > f.last_line) continue;
        if (s.bbs[bl.bb].func != owner) continue;
        const gop = try per_site.getOrPut(gpa, .{ bl.line, bl.site });
        const count = Session.load(&s.bb_counts[bl.bb]);
        gop.value_ptr.* = if (gop.found_existing) @max(gop.value_ptr.*, count) else count;
    }
    for (per_site.keys(), per_site.values()) |k, count| out.items[k[0] - f.first_line] += count;
}

/// Exact execution counts of the instructions of `func`'s disassembly
/// (`s.funcInsns(blockOwner(s, func))`, same order): an instruction runs once
/// per execution of each block containing it (blocks can overlap, e.g. when
/// a jump lands in the middle of one).
pub fn insnExecCounts(gpa: std.mem.Allocator, s: *const Session, func: u32, out: *std.ArrayList(u64)) !void {
    const owner = blockOwner(s, func);
    const insns = s.funcInsns(owner);
    out.clearRetainingCapacity();
    try out.appendNTimes(gpa, 0, insns.len);
    if (insns.len == 0) return;

    // +count at each block start, -count at its end; then one sweep
    const Edge = struct { addr: u64, delta: i128 };
    var edges: std.ArrayList(Edge) = .empty;
    defer edges.deinit(gpa);
    for (s.bbs[0..@min(Session.load(&s.n_bbs), shm.max_bbs)], 0..) |bb, i| {
        if (bb.func != owner) continue;
        const n = Session.load(&s.bb_counts[i]);
        try edges.append(gpa, .{ .addr = bb.start, .delta = n });
        try edges.append(gpa, .{ .addr = bb.end, .delta = -@as(i128, n) });
    }
    std.mem.sort(Edge, edges.items, {}, struct {
        fn lt(_: void, a: Edge, b: Edge) bool {
            return a.addr < b.addr;
        }
    }.lt);
    var running: i128 = 0;
    var e: usize = 0;
    for (insns, 0..) |insn, k| {
        while (e < edges.items.len and edges.items[e].addr <= insn.addr) : (e += 1) running += edges.items[e].delta;
        out.items[k] = @intCast(@max(running, 0));
    }
}

/// Samples of every published function including its callees: the number
/// of sampled stacks it appears in (once per stack, for recursion).
pub fn inclusiveSamples(gpa: std.mem.Allocator, s: *const Session, out: *std.ArrayList(u64)) !void {
    const n = @min(Session.load(&s.n_funcs), shm.max_funcs);
    out.clearRetainingCapacity();
    try out.appendNTimes(gpa, 0, n);
    for (s.publishedStacks()) |*st| {
        const frames = st.slice();
        const samples = Session.load(&st.samples);
        for (frames, 0..) |f, i| {
            if (f >= n) continue;
            if (std.mem.indexOfScalar(u32, frames[0..i], f) != null) continue; // counted already
            out.items[f] += samples;
        }
    }
}

pub const Direction = enum {
    /// who calls the root, and who calls them...
    callers,
    /// what the root calls, and what they call...
    callees,
};

pub const TreeRow = struct {
    func: u32,
    depth: u32,
    /// samples of the root that went through this path
    samples: u64,
};

/// The call tree around `root` from the sampled stacks, flattened depth
/// first with the hottest branches first. Branches with less than
/// `min_fraction` of the root's samples are left out. The first row is the
/// root itself, with its inclusive samples.
pub fn callTree(gpa: std.mem.Allocator, s: *const Session, root: u32, dir: Direction, min_fraction: f64, max_depth: u32, out: *std.ArrayList(TreeRow)) !void {
    out.clearRetainingCapacity();
    const Node = struct { func: u32, samples: u64, children: std.ArrayList(u32) = .empty };
    var nodes: std.ArrayList(Node) = .empty;
    defer {
        for (nodes.items) |*nd| nd.children.deinit(gpa);
        nodes.deinit(gpa);
    }
    try nodes.append(gpa, .{ .func = root, .samples = 0 });

    for (s.publishedStacks()) |*st| {
        const frames = st.slice();
        const samples = Session.load(&st.samples);
        // callers: from the innermost occurrence outwards;
        // callees: from the outermost occurrence inwards
        const k = switch (dir) {
            .callers => std.mem.indexOfScalar(u32, frames, root),
            .callees => std.mem.lastIndexOfScalar(u32, frames, root),
        } orelse continue;
        nodes.items[0].samples += samples;
        var cur: u32 = 0;
        var depth: u32 = 0;
        var i = k;
        while (depth < max_depth) : (depth += 1) {
            const f = switch (dir) {
                .callers => if (i + 1 < frames.len) frames[i + 1] else break,
                .callees => if (i > 0) frames[i - 1] else break,
            };
            i = if (dir == .callers) i + 1 else i - 1;
            const child = for (nodes.items[cur].children.items) |ch| {
                if (nodes.items[ch].func == f) break ch;
            } else blk: {
                const idx: u32 = @intCast(nodes.items.len);
                try nodes.append(gpa, .{ .func = f, .samples = 0 });
                try nodes.items[cur].children.append(gpa, idx);
                break :blk idx;
            };
            nodes.items[child].samples += samples;
            cur = child;
        }
    }

    const total = nodes.items[0].samples;
    const min: u64 = @intFromFloat(@ceil(@as(f64, @floatFromInt(total)) * min_fraction));
    // depth-first, hottest child first
    const Ctx = struct {
        nodes: []Node,
        fn walk(ctx: @This(), g: std.mem.Allocator, o: *std.ArrayList(TreeRow), idx: u32, depth: u32, min_samples: u64) !void {
            const nd = &ctx.nodes[idx];
            try o.append(g, .{ .func = nd.func, .depth = depth, .samples = nd.samples });
            std.mem.sort(u32, nd.children.items, ctx.nodes, struct {
                fn gt(ns: []Node, a: u32, b: u32) bool {
                    return ns[a].samples > ns[b].samples;
                }
            }.gt);
            for (nd.children.items) |ch| {
                if (ctx.nodes[ch].samples < @max(min_samples, 1)) continue;
                try ctx.walk(g, o, ch, depth + 1, min_samples);
            }
        }
    };
    try (Ctx{ .nodes = nodes.items }).walk(gpa, out, 0, 0, min);
}

/// Number of blocks instrumented for `func`.
pub fn instrumentedBlocks(s: *const Session, func: u32) usize {
    const owner = blockOwner(s, func);
    var n: usize = 0;
    for (s.bbs[0..@min(Session.load(&s.n_bbs), shm.max_bbs)]) |bb| {
        if (bb.func == owner) n += 1;
    }
    return n;
}

pub fn lineSampleCounts(gpa: std.mem.Allocator, s: *const Session, func: u32, out: *std.ArrayList(u64)) !void {
    const f = &s.funcs[func];
    out.clearRetainingCapacity();
    if (f.file == shm.none or f.last_line < f.first_line) return;
    var line = f.first_line;
    while (line <= f.last_line) : (line += 1) try out.append(gpa, s.lineSamples(f.file, line));
}

/// Index of the published function called `name`, if any.
pub fn findFunc(s: *const Session, name: []const u8) ?u32 {
    for (s.publishedFuncs(), 0..) |*f, i| {
        if (std.mem.eql(u8, shm.cstr(&f.name), name)) return @intCast(i);
    }
    return null;
}

pub const Source = struct {
    text: []const u8,
    /// byte offset of the start of each line (0-based line index)
    line_starts: []const usize,

    pub fn load(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !Source {
        const text = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 << 20));
        var starts: std.ArrayList(usize) = .empty;
        try starts.append(gpa, 0);
        for (text, 0..) |ch, i| if (ch == '\n') try starts.append(gpa, i + 1);
        return .{ .text = text, .line_starts = try starts.toOwnedSlice(gpa) };
    }

    pub fn lineCount(src: Source) usize {
        return src.line_starts.len;
    }

    /// 1-based line, without the newline; "" past the end
    pub fn line(src: Source, n: usize) []const u8 {
        if (n == 0 or n > src.line_starts.len) return "";
        const start = src.line_starts[n - 1];
        const end = if (n < src.line_starts.len) src.line_starts[n] - 1 else src.text.len;
        if (start > end) return "";
        return std.mem.trimEnd(u8, src.text[start..end], "\r");
    }

    pub fn deinit(src: Source, gpa: std.mem.Allocator) void {
        gpa.free(src.text);
        gpa.free(src.line_starts);
    }
};

/// Wait (polling) for the client to resolve a focus-by-name request.
pub fn focusByName(s: *Session, io: std.Io, name: []const u8, timeout_ms: u32) !u32 {
    const seq = s.requestFocusByName(name);
    var waited: u32 = 0;
    while (Session.load(&s.focus_name_ack) != seq) : (waited += 10) {
        if (waited >= timeout_ms or Session.load(&s.exited) != 0) return error.Timeout;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    if (Session.load(&s.focus_name_found) == 0) return error.NotFound;
    return (Session.load(&s.focus_request)) -| 1;
}

test "rates" {
    const gpa = std.testing.allocator;
    var r: Rates = .{};
    defer {
        r.prev.deinit(gpa);
        r.rate.deinit(gpa);
    }
    try r.update(gpa, &.{ 10, 0 }, 1, 1);
    try std.testing.expectEqual(@as(f64, 0), r.rate.items[0]);
    try r.update(gpa, &.{ 30, 5 }, 2, 1);
    try std.testing.expectEqual(@as(f64, 10), r.rate.items[0]);
    try std.testing.expectEqual(@as(f64, 2.5), r.rate.items[1]);
}

test "source lines" {
    const gpa = std.testing.allocator;
    var starts = [_]usize{ 0, 4, 8 };
    const src: Source = .{ .text = "abc\ndef\nghi", .line_starts = &starts };
    try std.testing.expectEqualStrings("abc", src.line(1));
    try std.testing.expectEqualStrings("ghi", src.line(3));
    try std.testing.expectEqualStrings("", src.line(4));
    _ = gpa;
}

test "line exec counts" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    s.n_funcs = 2;
    s.funcs[0].file = 0;
    s.funcs[0].first_line = 10;
    s.funcs[0].last_line = 12;
    s.funcs[0].inlined_into = shm.none;
    s.funcs[1].inlined_into = shm.none;
    s.n_bbs = 3;
    s.bbs[0] = .{ .start = 1, .end = 2, .func = 0 };
    s.bbs[1] = .{ .start = 2, .end = 3, .func = 0 };
    s.bbs[2] = .{ .start = 3, .end = 4, .func = 1 };
    s.bb_counts[0] = 5;
    s.bb_counts[1] = 7;
    s.bb_counts[2] = 100;
    s.n_bb_lines = 4;
    s.bb_lines[0] = .{ .bb = 0, .file = 0, .line = 10, .site = shm.none };
    s.bb_lines[1] = .{ .bb = 0, .file = 0, .line = 11, .site = shm.none };
    s.bb_lines[2] = .{ .bb = 1, .file = 0, .line = 11, .site = shm.none };
    s.bb_lines[3] = .{ .bb = 2, .file = 0, .line = 12, .site = shm.none }; // other function

    var out: std.ArrayList(u64) = .empty;
    defer out.deinit(gpa);
    try lineExecCounts(gpa, s, 0, &out);
    try std.testing.expectEqualSlices(u64, &.{ 5, 7, 0 }, out.items);
    try std.testing.expectEqual(@as(usize, 2), instrumentedBlocks(s, 0));
}

test "line exec counts of inlined code add up across copies" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    s.n_funcs = 2;
    // 0: worker (out of line); 1: heavy, inlined into worker twice
    s.funcs[0] = .{ .start = 0, .end = 100, .samples = 0, .module = 0, .file = 0, .inlined_into = shm.none, .first_line = 40, .last_line = 50, .name = @splat(0) };
    s.funcs[1] = .{ .start = 0, .end = 100, .samples = 0, .module = 0, .file = 0, .inlined_into = 0, .first_line = 10, .last_line = 11, .name = @splat(0) };
    s.n_bbs = 3;
    s.bbs[0] = .{ .start = 1, .end = 2, .func = 0 };
    s.bbs[1] = .{ .start = 2, .end = 3, .func = 0 };
    s.bbs[2] = .{ .start = 3, .end = 4, .func = 0 };
    s.bb_counts[0] = 5; // copy A of line 10
    s.bb_counts[1] = 7; // copy A of line 10 again (e.g. loop header): max
    s.bb_counts[2] = 3; // copy B of line 10: adds
    s.n_bb_lines = 3;
    s.bb_lines[0] = .{ .bb = 0, .file = 0, .line = 10, .site = 1 };
    s.bb_lines[1] = .{ .bb = 1, .file = 0, .line = 10, .site = 1 };
    s.bb_lines[2] = .{ .bb = 2, .file = 0, .line = 10, .site = 2 };

    var out: std.ArrayList(u64) = .empty;
    defer out.deinit(gpa);
    try lineExecCounts(gpa, s, 1, &out);
    try std.testing.expectEqualSlices(u64, &.{ 10, 0 }, out.items);
    try std.testing.expectEqual(@as(usize, 3), instrumentedBlocks(s, 1));
}

test "instruction exec counts sum overlapping blocks" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    s.n_funcs = 1;
    s.funcs[0].inlined_into = shm.none;
    // insns at 10, 12, 14, 16
    for ([_]u64{ 10, 12, 14, 16 }, 0..) |a, i| s.insns[i] = .{ .addr = a, .file = 0, .line = 0, .len = 2, .text = @splat(0) };
    s.n_insns = 4;
    s.funcs[0].insn_first = 0;
    s.funcs[0].insn_count = 4;
    s.n_bbs = 2;
    s.bbs[0] = .{ .start = 10, .end = 18, .func = 0 }; // whole thing
    s.bbs[1] = .{ .start = 14, .end = 18, .func = 0 }; // entered in the middle
    s.bb_counts[0] = 3;
    s.bb_counts[1] = 4;

    var out: std.ArrayList(u64) = .empty;
    defer out.deinit(gpa);
    try insnExecCounts(gpa, s, 0, &out);
    try std.testing.expectEqualSlices(u64, &.{ 3, 3, 7, 7 }, out.items);
}

test "call trees and inclusive samples" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    // funcs: 0 main, 1 worker, 2 heavy, 3 light, 4 other
    s.n_funcs = 5;
    const add = struct {
        fn f(ss: *Session, samples: u64, frames: []const u32) void {
            const st = &ss.stacks[ss.n_stacks];
            st.samples = samples;
            st.depth = @intCast(frames.len);
            @memcpy(st.frames[0..frames.len], frames);
            ss.n_stacks += 1;
        }
    }.f;
    add(s, 80, &.{ 2, 1, 0 }); // heavy <- worker <- main
    add(s, 10, &.{ 3, 1, 0 }); // light <- worker <- main
    add(s, 5, &.{ 2, 4, 0 }); // heavy <- other <- main
    add(s, 5, &.{ 1, 0 }); // worker itself

    var incl: std.ArrayList(u64) = .empty;
    defer incl.deinit(gpa);
    try inclusiveSamples(gpa, s, &incl);
    try std.testing.expectEqualSlices(u64, &.{ 100, 95, 85, 10, 5 }, incl.items);

    var rows: std.ArrayList(TreeRow) = .empty;
    defer rows.deinit(gpa);
    try callTree(gpa, s, 2, .callers, 0, 16, &rows);
    try std.testing.expectEqualSlices(TreeRow, &.{
        .{ .func = 2, .depth = 0, .samples = 85 },
        .{ .func = 1, .depth = 1, .samples = 80 },
        .{ .func = 0, .depth = 2, .samples = 80 },
        .{ .func = 4, .depth = 1, .samples = 5 },
        .{ .func = 0, .depth = 2, .samples = 5 },
    }, rows.items);

    try callTree(gpa, s, 1, .callees, 0.1, 16, &rows);
    try std.testing.expectEqualSlices(TreeRow, &.{
        .{ .func = 1, .depth = 0, .samples = 95 },
        .{ .func = 2, .depth = 1, .samples = 80 },
        .{ .func = 3, .depth = 1, .samples = 10 },
    }, rows.items);
}
