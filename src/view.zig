//! Viewer-side helpers shared by bxtop and bxgui: attaching to a session and
//! turning its raw counters into per-function and per-line statistics.
const std = @import("std");
const shm = @import("shm");
const cfg = @import("cfg");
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

pub const BranchStat = struct {
    /// index into the function's insns
    insn: usize,
    /// times the conditional branch ran, and was taken
    runs: u64,
    taken: u64,

    pub fn takenFraction(b: BranchStat) f64 {
        return if (b.runs == 0) 0 else @as(f64, @floatFromInt(@min(b.taken, b.runs))) / @as(f64, @floatFromInt(b.runs));
    }
};

/// Outcomes of the conditional branches of `func`'s code that have run:
/// counted directly where the client had to, otherwise derived from the
/// instruction counts (see cfg.zig). `insn_exec` is from insnExecCounts.
pub fn branchStats(gpa: std.mem.Allocator, s: *const Session, func: u32, insn_exec: []const u64, out: *std.ArrayList(BranchStat)) !void {
    out.clearRetainingCapacity();
    const owner = blockOwner(s, func);
    const insns = s.funcInsns(owner);
    if (insns.len == 0 or insn_exec.len != insns.len) return;
    const g = try cfg.Cfg.init(gpa, insns);
    defer g.deinit(gpa);
    const counted = s.branches[0..@min(Session.load(&s.n_branches), shm.max_branches)];
    for (insns, 0..) |insn, k| {
        if (insn.kind != .cbr or insn_exec[k] == 0) continue;
        const runs = insn_exec[k];
        const taken: u64 = switch (g.derive(insns, k)) {
            .taken_from => |t| insn_exec[t],
            .not_taken_from => |f| runs -| insn_exec[f],
            .counter => for (counted, 0..) |br, i| {
                if (br.func == owner and br.addr == insn.addr) break Session.load(&s.branch_taken[i]);
            } else continue, // not built with a counter (yet)
        };
        try out.append(gpa, .{ .insn = k, .runs = runs, .taken = taken });
    }
}

pub const Loop = struct {
    /// index into the function's insns of the loop's first instruction (the
    /// target of its backward branches)
    header: usize,
    /// times a backward branch took control back to the header
    back: u64,
    /// times control came into the loop from outside it
    entries: u64,
    /// index of its last instruction (its last backward branch to `header`)
    last: usize = 0,

    pub fn iterationsPerEntry(l: Loop) f64 {
        return if (l.entries == 0) 0 else @as(f64, @floatFromInt(l.back + l.entries)) / @as(f64, @floatFromInt(l.entries));
    }
};

/// (A "loop" of about one iteration per entry is usually a backward jump that
/// merges a path back into a loop rather than a loop; viewers hide those.)
///
/// Loops of `func`'s code: targets of backward jumps and branches, taking
/// the code from the target to the last such branch as the loop. Each time a
/// backward branch is taken is an iteration; entries are the times control
/// came into that range from outside: by falling into its start, or by
/// jumping anywhere into it (compilers often enter a loop at its test, at
/// the bottom).
pub fn loops(gpa: std.mem.Allocator, s: *const Session, func: u32, insn_exec: []const u64, branches: []const BranchStat, out: *std.ArrayList(Loop)) !void {
    out.clearRetainingCapacity();
    const insns = s.funcInsns(blockOwner(s, func));
    if (insns.len == 0 or insn_exec.len != insns.len) return;
    const taken = struct {
        fn f(brs: []const BranchStat, k: usize) ?u64 {
            for (brs) |b| if (b.insn == k) return b.taken;
            return null;
        }
    }.f;

    // headers, their back edges, and where each loop ends
    var ends: std.ArrayList(usize) = .empty;
    defer ends.deinit(gpa);
    for (insns, 0..) |insn, k| {
        if (insn.kind != .jmp and insn.kind != .cbr) continue;
        if (insn.target > insn.addr) continue;
        const h = insnIndex(insns, insn.target) orelse continue;
        const back = if (insn.kind == .jmp) insn_exec[k] else taken(branches, k) orelse continue; // not counted (yet)
        const found: ?usize = for (out.items, 0..) |l, i| {
            if (l.header == h) break i;
        } else null;
        if (found) |i| {
            out.items[i].back += back;
            ends.items[i] = @max(ends.items[i], k);
        } else {
            try out.append(gpa, .{ .header = h, .back = back, .entries = 0 });
            try ends.append(gpa, k);
        }
    }

    for (out.items, ends.items) |*l, e| {
        l.last = e;
        const lo = insns[l.header].addr;
        const hi = insns[e].addr;
        // falling into the start
        if (l.header > 0) {
            const k = l.header - 1;
            switch (insns[k].kind) {
                .jmp, .ret, .indirect_jmp => {},
                .cbr => l.entries += insn_exec[k] -| (taken(branches, k) orelse 0),
                else => l.entries += insn_exec[k],
            }
        }
        // jumping in from outside
        for (insns, 0..) |insn, k| {
            if (k >= l.header and k <= e) continue;
            if (insn.target < lo or insn.target > hi) continue;
            switch (insn.kind) {
                .jmp => l.entries += insn_exec[k],
                .cbr => l.entries += taken(branches, k) orelse 0,
                else => {},
            }
        }
    }
    std.mem.sort(Loop, out.items, {}, struct {
        fn lt(_: void, a: Loop, b: Loop) bool {
            return a.header < b.header;
        }
    }.lt);
}

/// What a conditional branch does, as far as the loops of its function go.
pub const BranchRole = enum {
    /// jumps back to the top of the (innermost) loop it's in
    loop_back,
    /// one way leads out of the loop it's in
    loop_exit,
    /// outside any loop, jumps over a whole loop (e.g. "if n <= 0 skip it")
    skips_loop,
    other,
};

pub const BranchInfo = struct {
    role: BranchRole,
    /// how often it does what `role` says, of the times it ran: goes back,
    /// leaves the loop, skips the loop; for .other, how often it's taken
    fraction: f64,
};

/// Classifies branch `b` of `insns` using `loops_` (those under 1.05
/// iterations per entry don't count as loops, see `loops`).
pub fn branchInfo(insns: []const shm.Insn, loops_: []const Loop, b: BranchStat) BranchInfo {
    const k = b.insn;
    const taken = b.takenFraction();
    const target = insnIndex(insns, insns[k].target);
    const next: ?usize = if (k + 1 < insns.len) k + 1 else null;
    // the innermost loop containing it
    var inner: ?Loop = null;
    for (loops_) |l| {
        if (l.iterationsPerEntry() < 1.05 or k < l.header or k > l.last) continue;
        if (inner == null or l.last - l.header < inner.?.last - inner.?.header) inner = l;
    }
    if (inner) |l| {
        if (k == l.last and target == l.header) return .{ .role = .loop_back, .fraction = taken };
        // A side that can't get back into the loop leaves it. (Code placed
        // outside the loop's range that jumps back in, like a slow path, doesn't
        // count; nor do enclosing loops' next iterations, by not searching
        // past their tops.)
        const stay: Goal = .{ .lo = l.header, .hi = l.last, .avoid = k, .stops = loops_, .self = l.header };
        const target_out = if (target) |t| !reaches(insns, t, stay) else true;
        const next_out = if (next) |n| !reaches(insns, n, stay) else true;
        if (target_out and !next_out) return .{ .role = .loop_exit, .fraction = taken };
        if (next_out and !target_out) return .{ .role = .loop_exit, .fraction = 1 - taken };
        return .{ .role = .other, .fraction = taken };
    }
    // outside its loops: does one way lead into a loop and the other not?
    // (e.g. "n <= 0: skip it", wherever the compiler put the code it skips to)
    for (loops_) |l| {
        if (l.iterationsPerEntry() < 1.05) continue;
        const into: Goal = .{ .lo = l.header, .hi = l.header, .avoid = k };
        const via_target = if (target) |t| reaches(insns, t, into) else false;
        const via_next = if (next) |n| reaches(insns, n, into) else false;
        if (via_target != via_next) return .{ .role = .skips_loop, .fraction = if (via_next) taken else 1 - taken };
    }
    return .{ .role = .other, .fraction = taken };
}

const Goal = struct {
    /// instructions to reach: lo...hi
    lo: usize,
    hi: usize,
    /// don't go through this one (the branch asking)
    avoid: usize,
    /// nor through the tops of these loops (but `self`'s)
    stops: []const Loop = &.{},
    self: usize = std.math.maxInt(usize),
};

/// Whether control can get from instruction `from` to `goal`, following
/// jumps, branches both ways, and calls as returning. Gives up (true, "no
/// idea") on huge functions.
fn reaches(insns: []const shm.Insn, from: usize, goal: Goal) bool {
    const max = 8192;
    if (insns.len > max) return true;
    var seen: std.StaticBitSet(max) = .empty;
    var stack: [max]u16 = undefined;
    stack[0] = @intCast(from);
    var n: usize = 1;
    seen.set(from);
    while (n > 0) {
        n -= 1;
        const i: usize = stack[n];
        if (i >= goal.lo and i <= goal.hi) return true;
        if (i == goal.avoid) continue;
        const stop = for (goal.stops) |l| {
            if (l.header == i and i != goal.self and l.iterationsPerEntry() >= 1.05) break true;
        } else false;
        if (stop) continue;
        var succ: [2]?usize = .{ null, null };
        switch (insns[i].kind) {
            .ret, .indirect_jmp => {},
            .jmp => succ[0] = insnIndex(insns, insns[i].target),
            .cbr => {
                succ[0] = insnIndex(insns, insns[i].target);
                if (i + 1 < insns.len) succ[1] = i + 1;
            },
            else => if (i + 1 < insns.len) {
                succ[0] = i + 1;
            },
        }
        for (succ) |sx| if (sx) |x| if (!seen.isSet(x)) {
            seen.set(x);
            stack[n] = @intCast(x);
            n += 1;
        };
    }
    return false;
}

fn insnIndex(insns: []const shm.Insn, addr: u64) ?usize {
    var lo: usize = 0;
    var hi: usize = insns.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (insns[mid].addr < addr) lo = mid + 1 else hi = mid;
    }
    return if (lo < insns.len and insns[lo].addr == addr) lo else null;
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

test "branches and loops" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    s.n_funcs = 1;
    s.funcs[0].inlined_into = shm.none;
    // 10: entry; 12: loop header; 14: if (jcc to 18); 16: ...; 18: jcc back to 12; 20: ret
    const kinds = [_]shm.InsnKind{ .other, .other, .cbr, .other, .cbr, .ret };
    const targets = [_]u64{ 0, 0, 18, 0, 12, 0 };
    for (kinds, targets, 0..) |kd, t, i| s.insns[i] = .{ .addr = 10 + 2 * i, .target = t, .file = 0, .line = 0, .len = 2, .kind = kd, .text = @splat(0) };
    s.n_insns = 6;
    s.funcs[0].insn_count = 6;
    s.n_branches = 2;
    s.branches[0] = .{ .addr = 14, .func = 0 };
    s.branches[1] = .{ .addr = 18, .func = 0 };
    s.branch_taken[0] = 100; // the if: 100 of 300
    s.branch_taken[1] = 290; // back edge: 3 calls x 100 iterations - 3 exits... 290

    const exec = [_]u64{ 10, 300, 300, 200, 300, 10 };
    var br: std.ArrayList(BranchStat) = .empty;
    defer br.deinit(gpa);
    try branchStats(gpa, s, 0, &exec, &br);
    try std.testing.expectEqual(@as(usize, 2), br.items.len);
    try std.testing.expectApproxEqAbs(@as(f64, 1.0 / 3.0), br.items[0].takenFraction(), 1e-9);

    var lp: std.ArrayList(Loop) = .empty;
    defer lp.deinit(gpa);
    try loops(gpa, s, 0, &exec, br.items, &lp);
    try std.testing.expectEqual(@as(usize, 1), lp.items.len);
    try std.testing.expectEqual(@as(usize, 1), lp.items[0].header);
    try std.testing.expectEqual(@as(u64, 10), lp.items[0].entries);
    try std.testing.expectApproxEqAbs(@as(f64, 30), lp.items[0].iterationsPerEntry(), 1e-9);
}

test "rotated loop entered at its test" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    s.n_funcs = 1;
    s.funcs[0].inlined_into = shm.none;
    // 10: jmp 16 (to the test); 12: body; 14: body; 16: test; 18: jcc back to 12; 20: ret
    const kinds = [_]shm.InsnKind{ .jmp, .other, .other, .other, .cbr, .ret };
    const targets = [_]u64{ 16, 0, 0, 0, 12, 0 };
    for (kinds, targets, 0..) |kd, t, i| s.insns[i] = .{ .addr = 10 + 2 * i, .target = t, .file = 0, .line = 0, .len = 2, .kind = kd, .text = @splat(0) };
    s.n_insns = 6;
    s.funcs[0].insn_count = 6;
    s.n_branches = 1;
    s.branches[0] = .{ .addr = 18, .func = 0 };
    s.branch_taken[0] = 400; // 4 calls x 100 iterations
    const exec = [_]u64{ 4, 400, 400, 404, 404, 4 };
    var br: std.ArrayList(BranchStat) = .empty;
    defer br.deinit(gpa);
    try branchStats(gpa, s, 0, &exec, &br);
    var lp: std.ArrayList(Loop) = .empty;
    defer lp.deinit(gpa);
    try loops(gpa, s, 0, &exec, br.items, &lp);
    try std.testing.expectEqual(@as(usize, 1), lp.items.len);
    try std.testing.expectEqual(@as(u64, 4), lp.items[0].entries);
    try std.testing.expectApproxEqAbs(@as(f64, 101), lp.items[0].iterationsPerEntry(), 1e-9);
}

test "branch roles" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    s.n_funcs = 1;
    s.funcs[0].inlined_into = shm.none;
    // 10: jcc 20 (n <= 0: skip the loop); 12: body; 14: jcc 20 (exit);
    // 16: body; 18: jmp 12; 20: ret
    const kinds = [_]shm.InsnKind{ .cbr, .other, .cbr, .other, .jmp, .ret };
    const targets = [_]u64{ 20, 0, 20, 0, 12, 0 };
    for (kinds, targets, 0..) |kd, t, i| s.insns[i] = .{ .addr = 10 + 2 * i, .target = t, .file = 0, .line = 0, .len = 2, .kind = kd, .text = @splat(0) };
    s.n_insns = 6;
    s.funcs[0].insn_count = 6;
    s.n_branches = 2;
    s.branches[0] = .{ .addr = 10, .func = 0 };
    s.branches[1] = .{ .addr = 14, .func = 0 };
    s.branch_taken[0] = 0;
    s.branch_taken[1] = 4; // 4 calls, 100 iterations each
    const exec = [_]u64{ 4, 400, 400, 396, 396, 4 };
    var br: std.ArrayList(BranchStat) = .empty;
    defer br.deinit(gpa);
    try branchStats(gpa, s, 0, &exec, &br);
    var lp: std.ArrayList(Loop) = .empty;
    defer lp.deinit(gpa);
    try loops(gpa, s, 0, &exec, br.items, &lp);
    try std.testing.expectEqual(@as(usize, 1), lp.items.len);
    try std.testing.expectEqual(@as(usize, 4), lp.items[0].last);
    try std.testing.expectApproxEqAbs(@as(f64, 100), lp.items[0].iterationsPerEntry(), 1e-9);

    const insns = s.funcInsns(0);
    try std.testing.expectEqual(@as(usize, 2), br.items.len);
    const skip = branchInfo(insns, lp.items, br.items[0]);
    try std.testing.expectEqual(BranchRole.skips_loop, skip.role);
    try std.testing.expectEqual(@as(f64, 0), skip.fraction);
    const exit = branchInfo(insns, lp.items, br.items[1]);
    try std.testing.expectEqual(BranchRole.loop_exit, exit.role);
    try std.testing.expectApproxEqAbs(@as(f64, 0.01), exit.fraction, 1e-9);
}

test "a slow path that rejoins the loop isn't an exit" {
    const gpa = std.testing.allocator;
    const s = try gpa.create(Session);
    defer gpa.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    s.n_funcs = 1;
    s.funcs[0].inlined_into = shm.none;
    // 10: jcc 22 (skip); 12: body (top); 14: jcc 24 (rare slow path);
    // 16: jcc 22 (exit); 18: jmp 12; 20: pad; 22: ret; 24: slow; 26: jmp 16
    const kinds = [_]shm.InsnKind{ .cbr, .other, .cbr, .cbr, .jmp, .other, .ret, .other, .jmp };
    const targets = [_]u64{ 22, 0, 24, 22, 12, 0, 0, 0, 16 };
    for (kinds, targets, 0..) |kd, t, i| s.insns[i] = .{ .addr = 10 + 2 * i, .target = t, .file = 0, .line = 0, .len = 2, .kind = kd, .text = @splat(0) };
    s.n_insns = kinds.len;
    s.funcs[0].insn_count = kinds.len;
    s.n_branches = 1;
    s.branches[0] = .{ .addr = 10, .func = 0 };
    s.branch_taken[0] = 0;
    const exec = [_]u64{ 4, 400, 400, 400, 396, 0, 4, 2, 2 };
    var br: std.ArrayList(BranchStat) = .empty;
    defer br.deinit(gpa);
    try branchStats(gpa, s, 0, &exec, &br);
    var lp: std.ArrayList(Loop) = .empty;
    defer lp.deinit(gpa);
    try loops(gpa, s, 0, &exec, br.items, &lp);
    const insns = s.funcInsns(0);
    try std.testing.expectEqual(@as(usize, 3), br.items.len);
    const want = [_]struct { BranchRole, f64 }{ .{ .skips_loop, 0 }, .{ .other, 0.005 }, .{ .loop_exit, 0.01 } };
    for (br.items, want) |b, w| {
        const info = branchInfo(insns, lp.items, b);
        try std.testing.expectEqual(w[0], info.role);
        try std.testing.expectApproxEqAbs(w[1], info.fraction, 1e-9);
    }
}
