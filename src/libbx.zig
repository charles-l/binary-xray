//! DynamoRIO client: whole-process PC sampling, plus exact basic-block
//! counting for one "focused" function at a time.
//!
//!   drrun -c libbx.so [-sample_ms N] [function] -- program [args...]
//!
//! Sampling: an ITIMER_PROF timer fires every `sample_ms` of CPU time. The
//! signal handler only records the tag (app start pc) of the code cache
//! fragment it interrupted into a lock-free ring. A client thread drains the
//! ring, symbolizes the tags (per-module symbol and line tables, loaded once)
//! and publishes per-function and per-line sample counts in shared memory.
//! Traces are kept within one function so tags attribute samples correctly.
//!
//! Focus: when a viewer asks for a function, the next app thread to enter any
//! function flushes it from the code cache (see FlushState); its basic blocks
//! are then rebuilt with an inline counter increment into per-thread counter
//! arrays, and the bb → source line mapping is published. The client thread
//! sums the counters into shared memory so viewers can show exact per-line
//! execution counts.
const std = @import("std");
const c = @import("dr");
const shm = @import("shm");

const assert = std.debug.assert;
const Session = shm.Session;
const none = shm.none;

// ---------------------------------------------------------------------------
// runtime plumbing

// DynamoRIO redirects a client's malloc/realloc/free to its own heap, but not
// malloc_usable_size, which std.heap.c_allocator relies on with glibc (calling
// it on a DR-heap pointer crashes). So use plain malloc/realloc/free here.
const gpa: std.mem.Allocator = .{ .ptr = undefined, .vtable = &.{
    .alloc = drAlloc,
    .resize = drResize,
    .remap = drRemap,
    .free = drFree,
} };
const max_malloc_align: std.mem.Alignment = .@"16";

fn drAlloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, _: usize) ?[*]u8 {
    if (alignment.order(max_malloc_align) == .gt) return null;
    return @ptrCast(c.malloc(len));
}

fn drResize(_: *anyopaque, memory: []u8, _: std.mem.Alignment, new_len: usize, _: usize) bool {
    return new_len <= memory.len;
}

fn drRemap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, _: usize) ?[*]u8 {
    if (alignment.order(max_malloc_align) == .gt) return null;
    return @ptrCast(c.realloc(memory.ptr, new_len));
}

fn drFree(_: *anyopaque, memory: []u8, _: std.mem.Alignment, _: usize) void {
    c.free(memory.ptr);
}

// Keep std.debug's printing/panic machinery out of the client: it pulls in a
// 256K thread-local signal stack that DynamoRIO's private loader has no room
// for (the client crashes while being loaded). Use DR's own I/O instead.
pub const panic = std.debug.FullPanic(drPanic);

fn drPanic(msg: []const u8, first_trace_addr: ?usize) noreturn {
    const addr = first_trace_addr orelse @returnAddress();
    const self = c.dr_lookup_module(@ptrFromInt(addr));
    const offs = if (self != null) addr - @intFromPtr(self.*.unnamed_0.start) else addr;
    log("bx: panic: {s} (at libbx.so+0x{x}; addr2line -e libbx.so 0x{x})\n", .{ msg, offs, offs });
    c.dr_abort();
    unreachable;
}

fn log(comptime fmt: []const u8, args: anytype) void {
    var buf: [1024]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, fmt, args) catch blk: {
        const trunc = "...\n";
        @memcpy(buf[buf.len - trunc.len ..], trunc);
        break :blk &buf;
    };
    _ = c.dr_write_file(c.our_stderr, s.ptr, s.len);
}

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    log("bx: error: " ++ fmt ++ "\n", args);
    c.dr_exit_process(1);
    unreachable;
}

/// A DynamoRIO mutex. Never held while app code runs.
const Mutex = struct {
    m: ?*anyopaque = null,
    fn init(self: *Mutex) void {
        self.m = c.dr_mutex_create();
    }
    fn lock(self: *Mutex) void {
        c.dr_mutex_lock(self.m);
    }
    fn unlock(self: *Mutex) void {
        c.dr_mutex_unlock(self.m);
    }
};

// ---------------------------------------------------------------------------
// sample ring: written from the itimer signal handler (any thread), drained by
// the client thread. Multi-producer via fetch-add; each slot carries the
// sequence number it was written for so the reader can tell when it's ready.

const Ring = struct {
    const size = 1 << 14;
    const Slot = struct { seq: u64 = 0, tag: u64 = 0 };

    slots: [size]Slot = @splat(.{}),
    head: u64 = 0,
    tail: u64 = 0, // reader-only

    fn push(r: *Ring, tag: u64) void {
        const i = @atomicRmw(u64, &r.head, .Add, 1, .monotonic);
        const slot = &r.slots[i % size];
        slot.tag = tag;
        @atomicStore(u64, &slot.seq, i + 1, .release);
    }

    /// Returns the next sample, or null if none is ready. Reports overruns via `dropped`.
    fn pop(r: *Ring, dropped: *u64) ?Slot {
        const head = @atomicLoad(u64, &r.head, .acquire);
        if (head -% r.tail > size) {
            dropped.* += head - r.tail - size;
            r.tail = head - size;
        }
        if (r.tail == head) return null;
        const slot = &r.slots[r.tail % size];
        if (@atomicLoad(u64, &slot.seq, .acquire) != r.tail + 1) return null; // still being written
        const s = slot.*;
        r.tail += 1;
        return s;
    }
};

var ring: Ring = .{};

// ---------------------------------------------------------------------------
// symbol tables, per module, loaded lazily by the client thread

const FuncSym = struct {
    start: u64, // absolute
    end: u64,
    name: [:0]const u8,
    /// index in the shared funcs table, or `none` while unpublished
    published: u32 = none,
};

const Row = struct {
    addr: u64, // absolute
    line: u32,
    file: u32, // module-local file index
};

const ModInfo = struct {
    base: u64,
    end: u64,
    path: [:0]const u8,
    index: u32, // in session.modules
    funcs: []FuncSym, // sorted by start
    rows: []Row, // sorted by addr
    files: [][:0]const u8, // module-local file table
    file_published: []u32, // module-local → shared file index
    /// pseudo-function covering code with no symbol
    unknown: FuncSym,

    fn findFunc(m: *ModInfo, pc: u64) *FuncSym {
        var lo: usize = 0;
        var hi: usize = m.funcs.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (m.funcs[mid].start <= pc) lo = mid + 1 else hi = mid;
        }
        if (lo > 0 and pc < m.funcs[lo - 1].end) return &m.funcs[lo - 1];
        return &m.unknown;
    }

    /// index of the line-table row covering `pc`, if any
    fn findRow(m: *const ModInfo, pc: u64) ?*const Row {
        var lo: usize = 0;
        var hi: usize = m.rows.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (m.rows[mid].addr <= pc) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        const row = &m.rows[lo - 1];
        return if (row.line == 0) null else row;
    }
};

var session: *Session = undefined;
var main_module_base: u64 = 0;

/// Protects the symbol tables, `focus` and the block records. Taken by the
/// client thread and by block building (on any app thread); never held
/// while app code runs.
var lock: Mutex = .{};
var modules: std.ArrayList(*ModInfo) = .empty;
/// shared func index → owning module and symbol
var published_funcs: std.ArrayList(struct { mod: *ModInfo, sym: *FuncSym }) = .empty;
var file_index: std.StringHashMapUnmanaged(u32) = .empty;

fn moduleFor(pc: u64) ?*ModInfo {
    for (modules.items) |m| {
        if (pc >= m.base and pc < m.end) return m;
    }
    return null;
}

fn publishFile(path: []const u8) u32 {
    if (file_index.get(path)) |i| return i;
    const n = session.n_files;
    if (n >= shm.max_files) return none;
    shm.setCstr(&session.files[n].path, path);
    Session.store(&session.n_files, n + 1);
    const key = gpa.dupe(u8, path) catch return none;
    file_index.put(gpa, key, n) catch {};
    return n;
}

fn publishModuleFile(m: *ModInfo, local: u32) u32 {
    if (m.file_published[local] == none) m.file_published[local] = publishFile(m.files[local]);
    return m.file_published[local];
}

fn publishFunc(m: *ModInfo, sym: *FuncSym) u32 {
    if (sym.published != none) return sym.published;
    const n = session.n_funcs;
    if (n >= shm.max_funcs) return none;

    const f = &session.funcs[n];
    f.* = std.mem.zeroes(shm.Func);
    f.start = sym.start;
    f.end = sym.end;
    f.module = m.index;
    f.file = none;
    shm.setCstr(&f.name, sym.name);

    // The function's source file is the one its first attributed instruction
    // comes from; its line span covers the rows from that file.
    var first_line: u32 = std.math.maxInt(u32);
    var last_line: u32 = 0;
    var local_file: u32 = none;
    for (m.rows) |row| {
        if (row.addr < sym.start or row.line == 0) continue;
        if (row.addr >= sym.end) break;
        if (local_file == none) local_file = row.file;
        if (row.file != local_file) continue;
        first_line = @min(first_line, row.line);
        last_line = @max(last_line, row.line);
    }
    if (local_file != none) {
        f.file = publishModuleFile(m, local_file);
        f.first_line = first_line;
        f.last_line = last_line;
    }

    published_funcs.append(gpa, .{ .mod = m, .sym = sym }) catch return none;
    sym.published = n;
    Session.store(&session.n_funcs, n + 1);
    return n;
}

// ---- loading symbols ----

const LoadCtx = struct {
    base: u64,
    /// module size: symbols and rows outside it (absolute, TLS, ...) are ignored
    size: u64,
    funcs: std.ArrayList(FuncSym) = .empty,
    rows: std.ArrayList(Row) = .empty,
    files: std.ArrayList([:0]const u8) = .empty,
    file_map: std.StringHashMapUnmanaged(u32) = .empty,
};

fn collectSymbol(info: [*c]c.drsym_info_t, status: c.drsym_error_t, data: ?*anyopaque) callconv(.c) u8 {
    _ = status;
    const ctx: *LoadCtx = @ptrCast(@alignCast(data));
    const i = info.*;
    if (i.end_offs <= i.start_offs or i.end_offs > ctx.size or i.name == null) return 1;
    const name = gpa.dupeSentinel(u8, std.mem.span(i.name), 0) catch return 0;
    ctx.funcs.append(gpa, .{ .start = ctx.base + i.start_offs, .end = ctx.base + i.end_offs, .name = name }) catch return 0;
    return 1;
}

fn collectLine(info: [*c]c.drsym_line_info_t, data: ?*anyopaque) callconv(.c) u8 {
    const ctx: *LoadCtx = @ptrCast(@alignCast(data));
    const li = info.*;
    if (li.line_addr >= ctx.size) return 1;
    var file: u32 = none;
    if (li.file != null) {
        const path = std.mem.span(li.file);
        const gop = ctx.file_map.getOrPut(gpa, path) catch return 0;
        if (!gop.found_existing) {
            const owned = gpa.dupeSentinel(u8, path, 0) catch return 0;
            gop.key_ptr.* = owned;
            gop.value_ptr.* = @intCast(ctx.files.items.len);
            ctx.files.append(gpa, owned) catch return 0;
        }
        file = gop.value_ptr.*;
    }
    ctx.rows.append(gpa, .{
        .addr = ctx.base + li.line_addr,
        .line = if (file == none) 0 else @intCast(@min(li.line, std.math.maxInt(u32))),
        .file = file,
    }) catch return 0;
    return 1;
}

fn lessFunc(_: void, a: FuncSym, b: FuncSym) bool {
    return a.start < b.start or (a.start == b.start and a.end > b.end);
}

fn lessRow(_: void, a: Row, b: Row) bool {
    return a.addr < b.addr;
}

/// Loads the module containing `pc` (caller holds `lock`).
fn loadModule(pc: u64) ?*ModInfo {
    if (moduleFor(pc)) |m| return m;
    if (modules.items.len >= shm.max_modules) return null;

    const data = c.dr_lookup_module(@ptrFromInt(pc)) orelse return null;
    defer c.dr_free_module_data(data);
    const base: u64 = @intFromPtr(data.*.unnamed_0.start);
    const path: [:0]const u8 = if (data.*.full_path != null) std.mem.span(data.*.full_path) else "?";

    var ctx: LoadCtx = .{ .base = base, .size = @intFromPtr(data.*.end) - base };
    defer ctx.file_map.deinit(gpa);
    if (data.*.full_path != null) {
        _ = c.drsym_enumerate_symbols_ex(data.*.full_path, collectSymbol, @sizeOf(c.drsym_info_t), &ctx, c.DRSYM_DEFAULT_FLAGS);
        _ = c.drsym_enumerate_lines(data.*.full_path, collectLine, &ctx);
    }
    std.mem.sort(FuncSym, ctx.funcs.items, {}, lessFunc);
    std.mem.sort(Row, ctx.rows.items, {}, lessRow);
    // drop aliases (several names for one address): keep the first
    var funcs = ctx.funcs.items;
    if (funcs.len > 0) {
        var w: usize = 1;
        for (funcs[1..]) |f| {
            if (f.start == funcs[w - 1].start) {
                gpa.free(f.name);
                continue;
            }
            funcs[w] = f;
            w += 1;
        }
        funcs = funcs[0..w];
    }

    const m = gpa.create(ModInfo) catch return null;
    const basename = std.fs.path.basename(path);
    m.* = .{
        .base = base,
        .end = @intFromPtr(data.*.end),
        .path = gpa.dupeSentinel(u8, path, 0) catch return null,
        .index = @intCast(modules.items.len),
        .funcs = funcs,
        .rows = ctx.rows.items,
        .files = ctx.files.items,
        .file_published = gpa.alloc(u32, ctx.files.items.len) catch return null,
        .unknown = .{
            .start = base,
            .end = @intFromPtr(data.*.end),
            .name = std.fmt.allocPrintSentinel(gpa, "[{s}]", .{basename}, 0) catch return null,
        },
    };
    @memset(m.file_published, none);
    modules.append(gpa, m) catch return null;

    const sm = &session.modules[m.index];
    sm.base = m.base;
    sm.end = m.end;
    shm.setCstr(&sm.path, path);
    Session.store(&session.n_modules, m.index + 1);

    log("bx: loaded {s}: {} functions, {} line rows\n", .{ path, m.funcs.len, m.rows.len });
    return m;
}

fn lookupByName(name: []const u8) ?struct { mod: *ModInfo, sym: *FuncSym } {
    // main module first, then everything already loaded
    const main = moduleFor(main_module_base);
    if (main) |m| for (m.funcs) |*f| if (std.mem.eql(u8, f.name, name)) return .{ .mod = m, .sym = f };
    for (modules.items) |m| {
        if (m == main) continue;
        for (m.funcs) |*f| if (std.mem.eql(u8, f.name, name)) return .{ .mod = m, .sym = f };
    }
    return null;
}

// ---------------------------------------------------------------------------
// sampling

fn onSample(drcontext: ?*anyopaque, mcontext: [*c]c.dr_mcontext_t) callconv(.c) void {
    // Runs in a signal handler: no locks of our own, no allocation.
    //
    // dr_where_am_i is DynamoRIO's API for exactly this. It only looks up the
    // fragment (taking the code cache lock) when the thread was executing
    // app code, where it can't be holding DynamoRIO locks; with
    // dr_track_where_am_i, clean calls (e.g. our flush) don't count as app
    // code. DR's debug build still reports a lock-rank violation here
    // because it holds its itimer lock while calling us, but it only ever
    // try-locks that one, so this can't deadlock.
    const pc = mcontext.*.unnamed_9.pc; // translate-c name of the anonymous xip/pc/rip union
    var tag: ?*anyopaque = null;
    const where = c.dr_where_am_i(drcontext, pc, &tag);
    Session.add(&session.total_samples, 1);
    if (where == c.DR_WHERE_FCACHE and tag != null) {
        Session.add(&session.app_samples, 1);
        ring.push(@intFromPtr(tag));
    } else {
        Session.add(&session.other_samples, 1);
    }
}

fn eventThreadInit(drcontext: ?*anyopaque) callconv(.c) void {
    _ = drcontext;
    const arr = allocCounters();
    const base: [*]u8 = @ptrCast(c.dr_get_dr_segment_base(tls_seg) orelse fail("no TLS segment", .{}));
    @as(*usize, @ptrCast(@alignCast(base + tls_offs))).* = @intFromPtr(arr);
    {
        lock.lock();
        defer lock.unlock();
        thread_counters.append(gpa, arr) catch fail("out of memory", .{});
    }
    // itimers are shared by a thread group; only the first thread installs it
    if (c.dr_get_itimer(c.ITIMER_PROF) == 0) {
        if (c.dr_set_itimer(c.ITIMER_PROF, session.sample_period_ms, onSample) == 0) {
            log("bx: warning: couldn't install the sampling timer\n", .{});
        }
    }
}

/// Keep traces inside one function. A sample is attributed to the tag of the
/// fragment it lands in, which for a trace is the trace head; a trace that
/// continued into a callee would charge the callee's time to the caller.
/// Traces are built from our instrumented blocks; keep their translations too
/// (see eventAppInstruction).
fn eventTrace(drcontext: ?*anyopaque, tag: ?*anyopaque, trace: ?*c.instrlist_t, translating: u8) callconv(.c) c.dr_emit_flags_t {
    _ = .{ drcontext, tag, trace, translating };
    return c.DR_EMIT_STORE_TRANSLATIONS;
}

fn eventEndTrace(drcontext: ?*anyopaque, tag: ?*anyopaque, next_tag: ?*anyopaque) callconv(.c) c.dr_custom_trace_action_t {
    _ = drcontext;
    const a: u64 = @intFromPtr(tag);
    const b: u64 = @intFromPtr(next_tag);
    lock.lock();
    defer lock.unlock();
    const m = moduleFor(a) orelse return c.CUSTOM_TRACE_END_NOW;
    if (b < m.base or b >= m.end) return c.CUSTOM_TRACE_END_NOW;
    return if (m.findFunc(a) == m.findFunc(b)) c.CUSTOM_TRACE_DR_DECIDES else c.CUSTOM_TRACE_END_NOW;
}

fn attributeSample(s: Ring.Slot) void {
    // The block the sample landed in (its fragment tag): translating the
    // exact code cache pc (dr_app_pc_from_cache_pc) from the client thread
    // races with app threads and crashes them.
    const pc = s.tag;

    lock.lock();
    defer lock.unlock();
    const m = loadModule(pc) orelse return;
    const sym = m.findFunc(pc);
    const f = publishFunc(m, sym);
    if (f == none) return;
    Session.add(&session.funcs[f].samples, 1);
    if (m.findRow(pc)) |row| {
        _ = session.addLineSamples(publishModuleFile(m, row.file), row.line, 1);
    }
}

// ---------------------------------------------------------------------------
// focus: exact counting for one function
//
// Blocks of the focused function are built with an inline atomic counter;
// everything else runs uninstrumented. Changing focus means flushing the old
// and new function from the code cache so their blocks get rebuilt.
//
// dr_delay_flush_region alone only acts when some thread next builds new code,
// which a program spinning in hot loops may never do, and dr_flush_region may
// only be called from app-thread contexts (clean calls, syscall events, ...).
// So every function-entry block carries a cheap check of `flush_pending`; the
// first thread to enter a function while a flush is pending claims it and
// performs it from a clean call. dr_flush_region synchronizes with every
// thread, so one thread passing any function entry is enough.
//
// The clean call takes no locks: DynamoRIO's flush relocates threads that are
// suspended inside clean calls, so a thread there must never hold or wait
// for anything.

const FlushState = enum(u32) { idle = 0, published = 1, claimed = 2 };
/// checked inline at function entries (nonzero = not idle)
var flush_pending: u32 = @backingInt(FlushState.idle);
/// region to flush, valid while `flush_pending` is `published`
var flush_lo: u64 = 0;
var flush_hi: u64 = 0;
/// region waiting to be published (client thread only, under `lock`)
var want_lo: u64 = std.math.maxInt(u64);
var want_hi: u64 = 0;

/// Hand the wanted region to the app threads once the previous flush has
/// been claimed. Caller holds `lock`.
fn publishFlush() void {
    if (want_lo >= want_hi) return;
    if (@atomicLoad(u32, &flush_pending, .acquire) != @backingInt(FlushState.idle)) return;
    flush_lo = want_lo;
    flush_hi = want_hi;
    // backup: also fires if some thread builds new code first
    _ = c.dr_delay_flush_region(@ptrFromInt(want_lo), want_hi - want_lo, 0, null);
    want_lo = std.math.maxInt(u64);
    want_hi = 0;
    @atomicStore(u32, &flush_pending, @backingInt(FlushState.published), .release);
}

fn wantFlush(lo: u64, hi: u64) void {
    want_lo = @min(want_lo, lo);
    want_hi = @max(want_hi, hi);
}

/// A block of a focused function.
const BbRec = struct {
    start: u64,
    /// one past its last instruction
    end: u64,
    /// slot in every thread's counter array
    counter: u32,
    /// index in session.bbs, or `none` while unpublished
    published: u32 = none,
};

// Block counters are per thread: each thread bumps its own array with a plain
// `add` through a raw TLS pointer, and the client thread sums them. Shared
// counters bumped with `lock add` from several threads running the same hot
// loop made that loop ~35x slower from cache-line contention alone.

const max_counters = 1 << 16;
const counters_size = max_counters * @sizeOf(u64);
/// raw TLS slot holding the current thread's counter array
var tls_seg: c.reg_id_t = 0;
var tls_offs: c.uint = 0;
/// counter arrays of live threads (under `lock`)
var thread_counters: std.ArrayList([*]u64) = .empty;
/// sums from threads that have exited (under `lock`)
var retired_counters: [*]u64 = undefined;
/// next free counter slot (under `lock`)
var n_counters: u32 = 0;

/// Pages come zeroed from the OS and only touched slots get backed.
fn allocCounters() [*]u64 {
    const p = c.dr_raw_mem_alloc(counters_size, c.DR_MEMPROT_READ | c.DR_MEMPROT_WRITE, null) orelse fail("out of memory for counters", .{});
    return @ptrCast(@alignCast(p));
}

/// Caller holds `lock`.
fn counterTotal(slot: u32) u64 {
    var total = retired_counters[slot];
    for (thread_counters.items) |arr| total += @atomicLoad(u64, &arr[slot], .monotonic);
    return total;
}

fn eventThreadExit(drcontext: ?*anyopaque) callconv(.c) void {
    _ = drcontext;
    const base: [*]u8 = @ptrCast(c.dr_get_dr_segment_base(tls_seg) orelse return);
    const slot: *usize = @ptrCast(@alignCast(base + tls_offs));
    if (slot.* == 0) return;
    const arr: [*]u64 = @ptrFromInt(slot.*);
    slot.* = 0;
    lock.lock();
    defer lock.unlock();
    for (0..n_counters) |i| retired_counters[i] += arr[i];
    for (thread_counters.items, 0..) |a, i| if (a == arr) {
        _ = thread_counters.swapRemove(i);
        break;
    };
    _ = c.dr_raw_mem_free(arr, counters_size);
}

/// How a block was instrumented when built; see eventAppInstruction.
const Decision = struct {
    counted: bool = false,
    entry: bool = false,
    func_start: u64 = 0,
};
/// (block start << 1 | for_trace) → how it was last built
var decisions: std.AutoHashMapUnmanaged(u64, Decision) = .empty;

/// block start → record (blocks are rebuilt for traces, after flushes, ...)
var bb_recs: std.AutoHashMapUnmanaged(u64, *BbRec) = .empty;
/// function start → its blocks
var func_bbs: std.AutoHashMapUnmanaged(u64, std.ArrayList(*BbRec)) = .empty;

const Focus = struct {
    func: u32, // shared index
    mod: *ModInfo,
    sym: *FuncSym,
};
var focus: ?Focus = null;

/// Caller holds `lock`.
fn setFocus(func: ?u32, flush: bool) void {
    if (focus) |old| if (flush) wantFlush(old.sym.start, old.sym.end);
    focus = null;
    if (func) |f| {
        if (f < published_funcs.items.len) {
            const p = published_funcs.items[f];
            if (p.sym != &p.mod.unknown) {
                focus = .{ .func = f, .mod = p.mod, .sym = p.sym };
                if (flush) wantFlush(p.sym.start, p.sym.end);
                log("bx: counting {s} exactly\n", .{p.sym.name});
            }
        }
    }
    publishFlush();
    Session.store(&session.focus_current, if (focus) |fo| fo.func + 1 else 0);
}

/// Publish the focused function's new blocks and copy out its counters.
/// Caller holds `lock`.
fn syncFocus() void {
    const f = focus orelse return;
    const list = func_bbs.get(f.sym.start) orelse return;
    for (list.items) |rec| {
        if (rec.published == none) publishBb(f, rec);
        if (rec.published != none) {
            Session.store(&session.bb_counts[rec.published], counterTotal(rec.counter));
        }
    }
}

/// Map a block to the source lines whose statements *start* in it (line-table
/// rows beginning inside it), plus the line of its first instruction. Viewers
/// take the max over a line's blocks as "times the line ran"; using every line
/// an instruction belongs to would count a `for` line's init, condition and
/// increment blocks separately.
fn publishBb(f: Focus, rec: *BbRec) void {
    const idx = session.n_bbs;
    if (idx >= shm.max_bbs) return;
    session.bbs[idx] = .{ .start = rec.start, .func = f.func };

    const m = f.mod;
    var lines: [64]u64 = undefined; // (file << 32) | line
    var n: usize = 0;
    // the row covering the block's first instruction...
    if (m.findRow(rec.start)) |row| {
        lines[0] = (@as(u64, row.file) << 32) | row.line;
        n = 1;
    }
    // ...and every row starting inside the block
    var lo: usize = 0;
    var hi: usize = m.rows.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (m.rows[mid].addr <= rec.start) lo = mid + 1 else hi = mid;
    }
    for (m.rows[lo..]) |row| {
        if (row.addr >= rec.end or n == lines.len) break;
        if (row.line == 0) continue;
        const key = (@as(u64, row.file) << 32) | row.line;
        if (std.mem.indexOfScalar(u64, lines[0..n], key) == null) {
            lines[n] = key;
            n += 1;
        }
    }

    for (lines[0..n]) |key| {
        const nl = session.n_bb_lines;
        if (nl >= shm.max_bb_lines) break;
        session.bb_lines[nl] = .{
            .bb = idx,
            .file = publishModuleFile(m, @intCast(key >> 32)),
            .line = @truncate(key),
        };
        Session.store(&session.n_bb_lines, nl + 1);
    }
    rec.published = idx;
    Session.store(&session.n_bbs, idx + 1);
}

var last_name_seq: u32 = 0;
var last_request: u32 = 0;

fn pollFocusRequests() void {
    lock.lock();
    defer lock.unlock();

    const name_seq = Session.load(&session.focus_name_seq);
    if (name_seq != last_name_seq) {
        last_name_seq = name_seq;
        const name = shm.cstr(&session.focus_name);
        var found: u32 = 0;
        if (lookupByName(name)) |hit| {
            const f = publishFunc(hit.mod, hit.sym);
            if (f != none) {
                Session.store(&session.focus_request, f + 1);
                found = 1;
            }
        } else {
            log("bx: no function named '{s}'\n", .{name});
        }
        Session.store(&session.focus_name_found, found);
        Session.store(&session.focus_name_ack, name_seq);
    }

    const req = Session.load(&session.focus_request);
    if (req != last_request) {
        last_request = req;
        setFocus(if (req == 0) null else req - 1, true);
    }
    syncFocus();
}

// ---- instrumentation ----

/// Clean call at function entries while a flush is pending.
fn flushCallout(tag: u64) callconv(.c) void {
    // Only the thread that claims the flush does anything; see FlushState.
    if (@cmpxchgStrong(u32, &flush_pending, @backingInt(FlushState.published), @backingInt(FlushState.claimed), .acq_rel, .acquire) != null) return;
    const lo = flush_lo;
    const hi = flush_hi;
    @atomicStore(u32, &flush_pending, @backingInt(FlushState.idle), .release);
    // DynamoRIO flushes whole memory regions (typically all of a module's
    // code), which frees the fragment we're called from, so never return
    // into it: restart the block. None of it has run yet and the check is
    // only placed where no app state is spilled (see eventAppInstruction),
    // so the app state is exactly the current machine state with pc = block start.
    _ = c.dr_flush_region(@ptrFromInt(lo), hi - lo);
    const dc = c.dr_get_current_drcontext();
    var mc: c.dr_mcontext_t = std.mem.zeroes(c.dr_mcontext_t);
    mc.size = @sizeOf(c.dr_mcontext_t);
    mc.flags = c.DR_MC_ALL;
    if (c.dr_get_mcontext(dc, &mc) == 0) fail("dr_get_mcontext failed while flushing", .{});
    mc.unnamed_9.pc = @ptrFromInt(tag);
    _ = c.dr_redirect_execution(&mc);
    fail("dr_redirect_execution returned", .{});
}

fn eventAppInstruction(
    drcontext: ?*anyopaque,
    tag: ?*anyopaque,
    bb: ?*c.instrlist_t,
    inst: ?*c.instr_t,
    for_trace: u8,
    translating: u8,
    user_data: ?*anyopaque,
) callconv(.c) c.dr_emit_flags_t {
    _ = user_data;
    if (c.drmgr_is_first_instr(drcontext, inst) == 0) return c.DR_EMIT_DEFAULT;

    const start: u64 = @intFromPtr(tag);
    var decision: Decision = .{};
    var counter: ?u32 = null;
    {
        lock.lock();
        defer lock.unlock();
        // DynamoRIO rebuilds a block to translate a thread's state (e.g. while
        // flushing) and the rebuilt code must match what's in the code cache,
        // even if the focus changed since: replay the decision made back then.
        const key = (start << 1) | @intFromBool(for_trace != 0);
        if (translating != 0 and decisions.get(key) != null) {
            decision = decisions.get(key).?;
        } else {
            // modules load synchronously here so `entry` never changes for a block
            if (loadModule(start)) |m| {
                const sym = m.findFunc(start);
                decision.entry = sym != &m.unknown and sym.start == start;
            }
            if (focus) |f| decision.counted = start >= f.sym.start and start < f.sym.end;
            if (decision.counted) decision.func_start = focus.?.sym.start;
            decisions.put(gpa, key, decision) catch {};
        }
        if (decision.counted) counter = bbCounter(drcontext, bb, start, decision.func_start);
    }
    const is_entry = decision.entry;
    if (!is_entry and counter == null) return c.DR_EMIT_DEFAULT;

    // Instrumented blocks keep their translation tables (DR_EMIT_STORE_TRANSLATIONS
    // below and in eventTrace), so relocating a thread, e.g. while flushing,
    // doesn't need to rebuild and re-walk them (which trips over drx's spills
    // inside traces). Our inserted code has no translation, which makes
    // DynamoRIO treat it as not-a-safe-spot and wait for the thread to leave it.

    // At function entries: `cmp [flush_pending], 0; je skip; <clean call>; skip:`.
    // Only where the flags are dead, so the check spills nothing (the clean
    // call restarts the block, see flushCallout); other entries will catch it.
    // Inserted first, i.e. before any counter update in the block.
    var flags_dead: u8 = 0;
    if (is_entry and c.drreg_are_aflags_dead(drcontext, inst, &flags_dead) == c.DRREG_SUCCESS and flags_dead != 0 and
        c.drreg_reserve_aflags(drcontext, bb, inst) == c.DRREG_SUCCESS)
    {
        const skip = c.instr_create_0dst_0src(drcontext, c.OP_LABEL);
        c.instrlist_meta_preinsert(bb, inst, c.instr_create_0dst_2src(
            drcontext,
            c.OP_cmp,
            c.opnd_create_abs_addr(&flush_pending, c.OPSZ_4),
            c.opnd_create_immed_int(0, c.OPSZ_4),
        ));
        c.instrlist_meta_preinsert(bb, inst, c.instr_create_0dst_1src(drcontext, c.OP_je, c.opnd_create_instr(skip)));
        c.dr_insert_clean_call(drcontext, bb, inst, @ptrCast(@constCast(&flushCallout)), 0, 1, c.opnd_create_immed_int(@bitCast(start), c.OPSZ_8));
        c.instrlist_meta_preinsert(bb, inst, skip);
        _ = c.drreg_unreserve_aflags(drcontext, bb, inst);
    }

    // `add qword [<this thread's counters> + 8*slot], 1`
    if (counter) |slot| {
        var reg: c.reg_id_t = 0;
        if (c.drreg_reserve_aflags(drcontext, bb, inst) != c.DRREG_SUCCESS or
            c.drreg_reserve_register(drcontext, bb, inst, null, &reg) != c.DRREG_SUCCESS)
        {
            fail("couldn't reserve registers to instrument block at 0x{x}", .{start});
        }
        c.dr_insert_read_raw_tls(drcontext, bb, inst, tls_seg, tls_offs, reg);
        const mem = c.opnd_create_base_disp(reg, c.DR_REG_NULL, 0, @intCast(@as(u64, slot) * 8), c.OPSZ_8);
        c.instrlist_meta_preinsert(bb, inst, c.instr_create_1dst_2src(drcontext, c.OP_add, mem, c.opnd_create_immed_int(1, c.OPSZ_1), mem));
        _ = c.drreg_unreserve_register(drcontext, bb, inst, reg);
        _ = c.drreg_unreserve_aflags(drcontext, bb, inst);
    }
    return c.DR_EMIT_STORE_TRANSLATIONS;
}

/// The counter slot for the block at `start` in the function at `func_start`.
/// Caller holds `lock`.
fn bbCounter(drcontext: ?*anyopaque, bb: ?*c.instrlist_t, start: u64, func_start: u64) ?u32 {
    if (bb_recs.get(start)) |rec| return rec.counter;
    if (n_counters == max_counters) return null;
    var end = start + 1;
    const last = c.instrlist_last_app(bb);
    if (last != null) end = @intFromPtr(c.instr_get_app_pc(last)) + @as(u64, @intCast(c.instr_length(drcontext, last)));
    const rec = gpa.create(BbRec) catch return null;
    rec.* = .{ .start = start, .end = end, .counter = n_counters };
    bb_recs.put(gpa, start, rec) catch return null;
    const gop = func_bbs.getOrPut(gpa, func_start) catch return null;
    if (!gop.found_existing) gop.value_ptr.* = .empty;
    gop.value_ptr.append(gpa, rec) catch return null;
    n_counters += 1;
    return rec.counter;
}

// ---------------------------------------------------------------------------
// client thread

var exiting: u32 = 0;
/// set by the client thread once it has stopped touching shared state
var parked: u32 = 0;

fn clientThread(_: ?*anyopaque) callconv(.c) void {
    var dropped: u64 = 0;
    while (@atomicLoad(u32, &exiting, .acquire) == 0) {
        var n: usize = 0;
        while (ring.pop(&dropped)) |s| : (n += 1) {
            attributeSample(s);
            if (n > 50_000) break; // keep servicing focus requests under load
        }
        Session.store(&session.dropped_samples, dropped);
        pollFocusRequests();
        {
            lock.lock();
            defer lock.unlock();
            publishFlush();
        }
        Session.add(&session.heartbeat, 1);
        c.dr_sleep(20);
    }
    // Client threads keep running through the exit event and are suspended
    // by DynamoRIO afterwards; one that returns on its own then hangs the
    // process exit. So tell eventExit we're done and park.
    @atomicStore(u32, &parked, 1, .release);
    while (true) c.dr_sleep(1000);
}

// ---------------------------------------------------------------------------
// setup / teardown

fn eventExit() callconv(.c) void {
    @atomicStore(u32, &exiting, 1, .release);
    var waited: u32 = 0;
    while (@atomicLoad(u32, &parked, .acquire) == 0 and waited < 5000) : (waited += 5) c.dr_sleep(5);
    // last few samples and counts
    var dropped: u64 = 0;
    while (ring.pop(&dropped)) |s| attributeSample(s);
    {
        lock.lock();
        defer lock.unlock();
        syncFocus();
    }

    Session.store(&session.exited, 1);
    log("bx: {} samples ({} in app code, {} dropped)\n", .{ session.total_samples, session.app_samples, session.dropped_samples });
    shm.unlink(session.pid);
    freeAll();

    _ = c.drsym_exit();
    c.drx_exit();
    _ = c.drreg_exit();
    c.drmgr_exit();
}

/// Release everything (DynamoRIO's debug build reports client leaks).
/// Every allocation comes from malloc, so freeing by pointer is enough even
/// where the original length was trimmed.
fn freeAll() void {
    for (modules.items) |m| {
        for (m.funcs) |f| gpa.free(f.name);
        if (m.funcs.len > 0) c.free(@ptrCast(m.funcs.ptr));
        if (m.rows.len > 0) c.free(@ptrCast(m.rows.ptr));
        for (m.files) |f| gpa.free(f);
        if (m.files.len > 0) c.free(@ptrCast(m.files.ptr));
        gpa.free(m.file_published);
        gpa.free(m.path);
        gpa.free(m.unknown.name);
        gpa.destroy(m);
    }
    modules.deinit(gpa);
    published_funcs.deinit(gpa);
    var keys = file_index.keyIterator();
    while (keys.next()) |k| gpa.free(k.*);
    file_index.deinit(gpa);
    decisions.deinit(gpa);
    var recs = bb_recs.valueIterator();
    while (recs.next()) |r| gpa.destroy(r.*);
    bb_recs.deinit(gpa);
    var lists = func_bbs.valueIterator();
    while (lists.next()) |l| l.deinit(gpa);
    func_bbs.deinit(gpa);
    for (thread_counters.items) |arr| _ = c.dr_raw_mem_free(arr, counters_size);
    thread_counters.deinit(gpa);
    _ = c.dr_raw_mem_free(retired_counters, counters_size);
    _ = c.dr_raw_tls_cfree(tls_offs, 1);
    c.dr_mutex_destroy(lock.m);
}

const usage = "usage: drrun -c libbx.so [-sample_ms N] [function] -- program [args...]";

export fn dr_client_main(id: c.client_id_t, argc: c_int, argv: [*c][*c]const u8) void {
    _ = id;
    _ = c.dr_set_client_name("binary-xray", "https://github.com/charles-l/binary-xray");

    var sample_ms: u32 = 1;
    var initial_focus: ?[]const u8 = null;
    var i: usize = 1;
    while (i < argc) : (i += 1) {
        const arg = std.mem.span(argv[i]);
        if (std.mem.eql(u8, arg, "-sample_ms")) {
            i += 1;
            if (i >= argc) fail("{s}", .{usage});
            sample_ms = std.fmt.parseInt(u32, std.mem.span(argv[i]), 10) catch fail("{s}", .{usage});
            if (sample_ms == 0) fail("-sample_ms must be at least 1", .{});
        } else if (initial_focus == null and arg.len > 0 and arg[0] != '-') {
            initial_focus = arg;
        } else {
            fail("{s}", .{usage});
        }
    }

    var drreg_ops: c.drreg_options_t = std.mem.zeroes(c.drreg_options_t);
    drreg_ops.struct_size = @sizeOf(c.drreg_options_t);
    drreg_ops.num_spill_slots = 2;
    if (c.drmgr_init() == 0) fail("drmgr_init failed", .{});
    if (c.drreg_init(&drreg_ops) != c.DRREG_SUCCESS) fail("drreg_init failed", .{});
    if (c.dr_raw_tls_calloc(&tls_seg, &tls_offs, 1, 0) == 0) fail("couldn't allocate a TLS slot", .{});
    retired_counters = allocCounters();
    if (c.drx_init() == 0) fail("drx_init failed", .{});
    if (c.drsym_init(0) != c.DRSYM_SUCCESS) fail("drsym_init failed", .{});
    c.dr_track_where_am_i();
    lock.init();

    const pid: u32 = @intCast(c.dr_get_process_id());
    session = shm.create(pid) catch fail("couldn't create shared memory /dev/shm/bx.{}", .{pid});
    session.sample_period_ms = sample_ms;
    session.started_ms = c.dr_get_milliseconds();

    const main_module = c.dr_get_main_module() orelse fail("couldn't find the main module", .{});
    main_module_base = @intFromPtr(main_module.*.unnamed_0.start);
    c.dr_free_module_data(main_module);
    {
        lock.lock();
        defer lock.unlock();
        _ = loadModule(main_module_base) orelse fail("couldn't load symbols for the main module", .{});
        if (initial_focus) |name| {
            const hit = lookupByName(name) orelse fail("couldn't find function '{s}'", .{name});
            const f = publishFunc(hit.mod, hit.sym);
            Session.store(&session.focus_request, f + 1);
            last_request = f + 1;
            setFocus(f, false); // nothing has been built yet
        }
    }

    c.dr_register_exit_event(eventExit);
    c.dr_register_end_trace_event(eventEndTrace);
    c.dr_register_trace_event(eventTrace);
    if (c.drmgr_register_thread_init_event(eventThreadInit) == 0) fail("failed to register thread init event", .{});
    if (c.drmgr_register_thread_exit_event(eventThreadExit) == 0) fail("failed to register thread exit event", .{});
    if (c.drmgr_register_bb_instrumentation_event(null, eventAppInstruction, null) == 0) fail("failed to register bb instrumentation event", .{});
    if (c.dr_create_client_thread(clientThread, null) == 0) fail("couldn't create the client thread", .{});

    log("bx: sampling every {}ms of CPU time; session /dev/shm/bx.{} (view with bxtop)\n", .{ sample_ms, pid });
}
