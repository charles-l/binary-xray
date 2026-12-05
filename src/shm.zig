//! Shared-memory session published by the DynamoRIO client (libbx.so) and read
//! by the viewers (bxtop, bxgui).
//!
//! One session per instrumented process, at /dev/shm/bx.<pid>. Everything is
//! append-only tables of counters: the client writes, viewers sample whenever
//! they like. The layout uses extern structs and explicit atomics only, since
//! the client (glibc) and viewers (native libc) are separate compilations.
//!
//! Writers:
//!  * client thread: modules, files, funcs, line_samples, pc_samples, stacks, sample totals, focus_current
//!  * client thread, as blocks of the focused function get built: bbs, bb_lines, branches
//!  * client thread, when a function is first focused: insns
//!  * client thread, summing per-thread counters: bb_counts, branch_taken
//!  * client thread, from the data records of focused code: sites
//!  * viewers: focus_request, focus_name/focus_name_seq, dataflow_request, replace_*
//!    (the client writes replace_ack, replace_loaded, replace_error, replace_active,
//!    replace_calls)
const std = @import("std");
const c = @import("c");

pub const magic: u64 = 0x3279_6172_7862; // "bxray2"
pub const version: u32 = 10;

pub const max_modules = 256;
pub const max_files = 4096;
pub const max_funcs = 32768;
pub const max_line_slots = 1 << 16; // power of two (open addressing)
pub const max_bbs = 1 << 16;
pub const max_bb_lines = 1 << 18;
pub const max_pc_slots = 1 << 16; // power of two
pub const max_insns = 1 << 18;
pub const insn_text_len = 80;
pub const max_stacks = 1 << 15;
/// frames kept per sampled call stack (innermost first)
pub const max_depth = 24;
pub const max_branches = 1 << 16;
pub const max_sites = 1 << 13;
/// most common values (or strides) kept per dataflow site
pub const top_k = 6;
pub const path_len = 256;
pub const name_len = 120;

pub const none: u32 = std.math.maxInt(u32);

pub const Module = extern struct {
    base: u64,
    end: u64,
    path: [path_len]u8,
};

pub const File = extern struct {
    path: [path_len]u8,
};

pub const Func = extern struct {
    /// absolute runtime addresses, [start, end)
    start: u64,
    end: u64,
    /// PC samples attributed to this function (atomic)
    samples: u64,
    module: u32,
    /// index into `files`, or `none`
    file: u32,
    /// For code inlined into another function, that function's index (and
    /// `start`/`end` are its range); `none` for an out-of-line function.
    inlined_into: u32,
    /// source line range covered by the function's line table (0 if unknown)
    first_line: u32,
    last_line: u32,
    /// its disassembly: insns[insn_first..][0..insn_count], once
    /// published (insn_count is stored last; 0 = not yet)
    insn_first: u32 = 0,
    insn_count: u32 = 0,
    name: [name_len]u8,
};

pub const SampleSlot = extern struct {
    /// line_samples: (file << 32) | line; pc_samples: address. 0 means empty
    key: u64,
    samples: u64,
};

pub const Bb = extern struct {
    start: u64,
    /// one past its last instruction
    end: u64,
    /// the (out-of-line) function it belongs to
    func: u32,
    _pad: u32 = 0,
};

pub const BbLine = extern struct {
    bb: u32,
    file: u32,
    line: u32,
    /// the inlined call this line's code came from (an id unique within the
    /// function), or `none`: a function inlined twice runs once per copy
    site: u32,
};

pub const SiteKind = enum(u8) {
    /// an argument register at function entry (`arg` = 0..5: rdi, rsi, rdx, rcx, r8, r9)
    arg,
    /// the divisor of a div/idiv
    divisor,
    /// the address of a load or store (`arg` = access size in bytes)
    load,
    store,
};

/// Dataflow profile of one place in focused code, from a sample of its
/// executions (the records the client thread got to; see libbx).
pub const Site = extern struct {
    /// the instruction (for arguments: the function's entry)
    addr: u64,
    /// the (out-of-line) function it belongs to
    func: u32,
    kind: SiteKind,
    arg: u8,
    _pad: [2]u8 = @splat(0),
    /// executions seen
    events: u64,
    /// most common values (arg, divisor) or strides between consecutive
    /// accesses by one thread (load, store; as i64), most common first
    values: [top_k]u64,
    counts: [top_k]u64,
    /// distinct values or strides seen (capped at `distinct_cap`)
    distinct: u32,
    /// whether `lines` hit its cap
    lines_capped: u32,
    /// distinct 64-byte lines touched (load, store)
    lines: u64,
    min_addr: u64,
    max_addr: u64,

    pub const distinct_cap = 256;
    pub const lines_cap = 1 << 16;
};

/// A distinct sampled call stack, as functions (indexes into `funcs`,
/// inlined functions included), innermost first.
pub const Stack = extern struct {
    samples: u64,
    depth: u32,
    /// whether frames beyond `max_depth` were cut off (or the walk stopped
    /// at a function without a frame pointer)
    truncated: u32,
    frames: [max_depth]u32,

    pub fn slice(st: *const Stack) []const u32 {
        return st.frames[0..@min(st.depth, max_depth)];
    }
};

pub const InsnKind = enum(u8) {
    other = 0,
    /// conditional branch (to `target`)
    cbr,
    /// direct jump (to `target`)
    jmp,
    /// direct call (to `target`)
    call,
    ret,
    indirect_jmp,
    indirect_call,
};

/// One instruction of a disassembled function.
pub const Insn = extern struct {
    addr: u64,
    /// for direct branches and calls; 0 otherwise
    target: u64 = 0,
    /// source location (index into `files`, or `none`; line 0 if unknown)
    file: u32,
    line: u32,
    len: u8,
    kind: InsnKind = .other,
    _pad: [6]u8 = @splat(0),
    /// Intel syntax, with call and jump targets named
    text: [insn_text_len]u8,
};

/// A conditional branch of a focused function, counted exactly: how often
/// it's taken is in `branch_taken`, how often it runs is its block's count.
pub const Branch = extern struct {
    addr: u64,
    /// the (out-of-line) function it belongs to
    func: u32,
    _pad: u32 = 0,
};

pub const Session = extern struct {
    magic: u64,
    version: u32,
    pid: u32,
    /// incremented by the client thread while the process is alive
    heartbeat: u64,
    exited: u32,
    /// viewer → client: end the process as if killed by this signal (`bx stop`
    /// asks this when a SIGTERM doesn't take, see bx.zig)
    exit_request: u32,
    /// when the client started: dr_get_milliseconds(), counted from 1601 (see unixStartedMs)
    started_ms: u64,
    sample_period_ms: u32,

    /// all PC samples taken
    total_samples: u64,
    /// samples that landed in application code (the code cache)
    app_samples: u64,
    /// samples in DynamoRIO itself, this client, or code flushed meanwhile
    other_samples: u64,
    /// samples lost because the client thread fell behind
    dropped_samples: u64,

    /// viewer → client: function index + 1 to count exactly, 0 for none
    focus_request: u32,
    /// client → viewer: the focus currently applied
    focus_current: u32,
    /// viewer → client: focus a function by symbol name (bump seq after writing name)
    focus_name_seq: u32,
    /// client → viewer: last name request handled, and whether it resolved
    focus_name_ack: u32,
    focus_name_found: u32,
    focus_name: [name_len]u8,
    /// viewer → client: 1 to also profile the focused code's data (see Site)
    dataflow_request: u32,
    /// client → viewer: whether that's in effect
    dataflow_current: u32,

    /// Live A/B of a replacement for the focused function (see libbx).
    /// viewer → client: load `replace_lib` and look up `replace_symbol` in it
    /// (bump `replace_seq` after writing them)
    replace_seq: u32,
    replace_lib: [path_len]u8,
    replace_symbol: [name_len]u8,
    /// viewer → client: 1 to count only the focused function's calls (its entry),
    /// so timing it isn't skewed by counting every block
    calls_only: u32,
    /// viewer → client: 1 to call the replacement instead of the focused function
    replace_on: u32,
    /// client → viewer: last load handled, whether it worked (else why not)
    replace_ack: u32,
    replace_loaded: u32,
    replace_error: [name_len]u8,
    /// client → viewer: the function currently replaced, + 1 (0 = none)
    replace_active: u32,
    /// calls into the replacement so far
    replace_calls: u64,

    n_modules: u32,
    n_files: u32,
    n_funcs: u32,
    n_bbs: u32,
    n_bb_lines: u32,
    n_insns: u32,
    n_stacks: u32,
    n_branches: u32,
    n_sites: u32,

    modules: [max_modules]Module,
    files: [max_files]File,
    funcs: [max_funcs]Func,
    line_samples: [max_line_slots]SampleSlot,
    /// samples per block start address (where samples land, see libbx)
    pc_samples: [max_pc_slots]SampleSlot,
    bbs: [max_bbs]Bb,
    /// execution counts per basic block, bumped inline by instrumented code
    bb_counts: [max_bbs]u64 align(64),
    bb_lines: [max_bb_lines]BbLine,
    insns: [max_insns]Insn,
    stacks: [max_stacks]Stack,
    branches: [max_branches]Branch,
    /// times each conditional branch was taken (copied out by the client thread)
    branch_taken: [max_branches]u64 align(64),
    sites: [max_sites]Site,

    // ---- atomic helpers ----

    pub fn load(p: anytype) @TypeOf(p.*) {
        return @atomicLoad(@TypeOf(p.*), p, .acquire);
    }

    pub fn store(p: anytype, v: @TypeOf(p.*)) void {
        @atomicStore(@TypeOf(p.*), p, v, .release);
    }

    pub fn add(p: anytype, v: @TypeOf(p.*)) void {
        _ = @atomicRmw(@TypeOf(p.*), p, .Add, v, .monotonic);
    }

    // ---- sample tables (open addressing, single writer: the client thread) ----

    fn slotHash(key: u64, len: usize) usize {
        return @intCast((key *% 0x9E3779B97F4A7C15) >> @intCast(64 - @ctz(@as(u64, len))));
    }

    /// Adds `n` samples to `key` (nonzero). Returns false if the table is full.
    pub fn tableAdd(table: []SampleSlot, key: u64, n: u64) bool {
        var i = slotHash(key, table.len);
        var probes: usize = 0;
        while (probes < table.len) : (probes += 1) {
            const slot = &table[i];
            const k = load(&slot.key);
            if (k == key) {
                add(&slot.samples, n);
                return true;
            }
            if (k == 0) {
                store(&slot.samples, n);
                store(&slot.key, key);
                return true;
            }
            i = (i + 1) & (table.len - 1);
        }
        return false;
    }

    pub fn tableGet(table: []const SampleSlot, key: u64) u64 {
        var i = slotHash(key, table.len);
        var probes: usize = 0;
        while (probes < table.len) : (probes += 1) {
            const slot = &table[i];
            const k = load(&slot.key);
            if (k == key) return load(&slot.samples);
            if (k == 0) return 0;
            i = (i + 1) & (table.len - 1);
        }
        return 0;
    }

    fn lineKey(file: u32, line: u32) u64 {
        return (@as(u64, file) << 32) | line;
    }

    pub fn addLineSamples(s: *Session, file: u32, line: u32, n: u64) bool {
        if (line == 0 or file == none) return false;
        return tableAdd(&s.line_samples, lineKey(file, line), n);
    }

    pub fn lineSamples(s: *const Session, file: u32, line: u32) u64 {
        if (line == 0 or file == none) return 0;
        return tableGet(&s.line_samples, lineKey(file, line));
    }

    pub fn addPcSamples(s: *Session, pc: u64, n: u64) bool {
        return pc != 0 and tableAdd(&s.pc_samples, pc, n);
    }

    pub fn pcSamples(s: *const Session, pc: u64) u64 {
        return if (pc == 0) 0 else tableGet(&s.pc_samples, pc);
    }

    /// The disassembly of an (out-of-line) function, once published.
    pub fn funcInsns(s: *const Session, func: u32) []const Insn {
        const f = &s.funcs[func];
        const n = load(&f.insn_count);
        if (n == 0) return &.{};
        return s.insns[f.insn_first..][0..n];
    }

    // ---- readers ----

    pub fn publishedStacks(s: *const Session) []const Stack {
        return s.stacks[0..@min(load(&s.n_stacks), max_stacks)];
    }

    pub fn publishedFuncs(s: *const Session) []const Func {
        return s.funcs[0..@min(load(&s.n_funcs), max_funcs)];
    }

    pub fn funcName(s: *const Session, i: u32) []const u8 {
        return cstr(&s.funcs[i].name);
    }

    pub fn filePath(s: *const Session, i: u32) []const u8 {
        if (i == none or i >= load(&s.n_files)) return "";
        return cstr(&s.files[i].path);
    }

    pub fn modulePath(s: *const Session, i: u32) []const u8 {
        if (i >= load(&s.n_modules)) return "";
        return cstr(&s.modules[i].path);
    }

    /// Ask the client to count `name` exactly. Returns the request sequence number.
    pub fn requestFocusByName(s: *Session, name: []const u8) u32 {
        const n = @min(name.len, name_len - 1);
        @memcpy(s.focus_name[0..n], name[0..n]);
        s.focus_name[n] = 0;
        const seq = load(&s.focus_name_seq) + 1;
        store(&s.focus_name_seq, seq);
        return seq;
    }

    pub fn requestFocus(s: *Session, func: ?u32) void {
        store(&s.focus_request, if (func) |f| f + 1 else 0);
    }

    /// Ask the client to load `symbol` from the shared library `lib` as a
    /// replacement for the focused function. Returns the request number.
    pub fn requestReplacement(s: *Session, lib: []const u8, symbol: []const u8) u32 {
        setCstr(&s.replace_lib, lib);
        setCstr(&s.replace_symbol, symbol);
        const seq = load(&s.replace_seq) + 1;
        store(&s.replace_seq, seq);
        return seq;
    }

    pub fn requestDataflow(s: *Session, on: bool) void {
        store(&s.dataflow_request, @intFromBool(on));
    }

    /// When the client started, in milliseconds since 1970 (DynamoRIO's clock
    /// counts from 1601, like Windows).
    pub fn unixStartedMs(s: *const Session) u64 {
        return s.started_ms -| 11_644_473_600_000;
    }

    pub fn currentFocus(s: *const Session) ?u32 {
        const f = load(&s.focus_current);
        return if (f == 0) null else f - 1;
    }
};

pub fn cstr(buf: []const u8) []const u8 {
    return std.mem.sliceTo(buf, 0);
}

pub fn setCstr(buf: []u8, s: []const u8) void {
    const n = @min(s.len, buf.len - 1);
    @memcpy(buf[0..n], s[0..n]);
    buf[n] = 0;
}

// ---- mapping ----

fn shmName(buf: []u8, pid: u32) [:0]const u8 {
    return std.fmt.bufPrintSentinel(buf, "/bx.{d}", .{pid}, 0) catch unreachable;
}

pub fn create(pid: u32) !*Session {
    var name_buf: [32]u8 = undefined;
    const name = shmName(&name_buf, pid);
    // a stale session from a previous process with the same pid
    _ = c.shm_unlink(name);
    const fd = c.shm_open(name, c.O_RDWR | c.O_CREAT | c.O_EXCL, @as(c_uint, c.S_IRUSR | c.S_IWUSR));
    if (fd == -1) return error.FailedToCreateSHM;
    defer _ = c.close(fd);
    if (c.ftruncate(fd, @sizeOf(Session)) == -1) return error.FailedToFtruncate;
    const s = try map(fd);
    s.version = version;
    s.pid = pid;
    Session.store(&s.magic, magic);
    return s;
}

pub fn open(pid: u32) !*Session {
    var name_buf: [32]u8 = undefined;
    const fd = c.shm_open(shmName(&name_buf, pid), c.O_RDWR, @as(c_uint, 0));
    if (fd == -1) return error.NoSuchSession;
    defer _ = c.close(fd);
    if (c.lseek(fd, 0, c.SEEK_END) < @sizeOf(Session)) return error.IncompatibleSession;
    const s = try map(fd);
    if (Session.load(&s.magic) != magic or s.version != version) {
        unmap(s);
        return error.IncompatibleSession;
    }
    return s;
}

fn map(fd: c_int) !*Session {
    const ptr = c.mmap(null, @sizeOf(Session), c.PROT_READ | c.PROT_WRITE, c.MAP_SHARED, fd, 0);
    if (ptr == c.MAP_FAILED) return error.FailedToMMAP;
    return @ptrCast(@alignCast(ptr));
}

pub fn unmap(s: *Session) void {
    _ = c.munmap(s, @sizeOf(Session));
}

pub fn unlink(pid: u32) void {
    var name_buf: [32]u8 = undefined;
    _ = c.shm_unlink(shmName(&name_buf, pid));
}

pub fn processAlive(pid: u32) bool {
    return c.kill(@intCast(pid), 0) == 0 or c.__errno_location().* == c.EPERM;
}

/// Finds the most recently started live session, or null.
pub fn findSession() ?u32 {
    const dir = c.opendir("/dev/shm") orelse return null;
    defer _ = c.closedir(dir);
    var best: ?u32 = null;
    var best_started: u64 = 0;
    while (c.readdir(dir)) |ent| {
        const name = cstr(&ent.*.d_name);
        if (!std.mem.startsWith(u8, name, "bx.")) continue;
        const pid = std.fmt.parseInt(u32, name[3..], 10) catch continue;
        if (!processAlive(pid)) continue;
        const s = open(pid) catch continue;
        defer unmap(s);
        if (best == null or s.started_ms >= best_started) {
            best_started = s.started_ms;
            best = pid;
        }
    }
    return best;
}

test "line sample table" {
    const s = try std.testing.allocator.create(Session);
    defer std.testing.allocator.destroy(s);
    @memset(std.mem.asBytes(s), 0);

    try std.testing.expect(s.addLineSamples(3, 10, 5));
    try std.testing.expect(s.addLineSamples(3, 10, 2));
    try std.testing.expect(s.addLineSamples(4, 10, 1));
    try std.testing.expect(!s.addLineSamples(4, 0, 1));
    try std.testing.expectEqual(@as(u64, 7), s.lineSamples(3, 10));
    try std.testing.expectEqual(@as(u64, 1), s.lineSamples(4, 10));
    try std.testing.expectEqual(@as(u64, 0), s.lineSamples(5, 10));
}

test "line sample table fills up gracefully" {
    const s = try std.testing.allocator.create(Session);
    defer std.testing.allocator.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    var i: u32 = 1;
    while (i <= max_line_slots) : (i += 1) try std.testing.expect(s.addLineSamples(1, i, 1));
    try std.testing.expect(!s.addLineSamples(2, 1, 1));
    try std.testing.expectEqual(@as(u64, 1), s.lineSamples(1, max_line_slots));
}

test "focus requests" {
    const s = try std.testing.allocator.create(Session);
    defer std.testing.allocator.destroy(s);
    @memset(std.mem.asBytes(s), 0);
    try std.testing.expectEqual(@as(?u32, null), s.currentFocus());
    s.requestFocus(4);
    try std.testing.expectEqual(@as(u32, 5), s.focus_request);
    const seq = s.requestFocusByName("work");
    try std.testing.expectEqual(@as(u32, 1), seq);
    try std.testing.expectEqualStrings("work", cstr(&s.focus_name));
}
