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
//! Code inlined from other functions (per the binary's DWARF, see dwarf.zig)
//! is attributed to the inlined function.
//!
//! Focus: when a viewer asks for a function, the next app thread to start a
//! trace (any hot loop) flushes it from the code cache (see FlushState); its basic blocks
//! are then rebuilt with an inline counter increment into per-thread counter
//! arrays, and the bb → source line mapping is published. The client thread
//! sums the counters into shared memory so viewers can show exact per-line
//! execution counts.
const std = @import("std");
const c = @import("dr");
const shm = @import("shm");
const dwarf = @import("dwarf");
const cfg = @import("cfg");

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
    const size = 1 << 13;
    /// return addresses kept per sample
    const max_frames = 20;
    const Slot = struct {
        seq: u64 = 0,
        tag: u64 = 0,
        n_frames: u32 = 0,
        /// whether the frame-pointer walk stopped before the outermost frame
        truncated: bool = false,
        frames: [max_frames]u64 = undefined,
    };

    slots: [size]Slot = @splat(.{}),
    head: u64 = 0,
    tail: u64 = 0, // reader-only

    fn push(r: *Ring, tag: u64, frames: []const u64, truncated: bool) void {
        const i = @atomicRmw(u64, &r.head, .Add, 1, .monotonic);
        const slot = &r.slots[i % size];
        slot.tag = tag;
        slot.n_frames = @intCast(frames.len);
        slot.truncated = truncated;
        @memcpy(slot.frames[0..frames.len], frames);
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
    /// For code inlined into another function: that (out-of-line) function,
    /// whose range `start`/`end` repeat, and the inlined function's name
    /// (index into the module's dwarf strings).
    real: ?*FuncSym = null,
    inline_name: u32 = none,
    /// A stretch of code no symbol covers, named after its module and offset
    /// (see ModInfo.gapFor).
    gap: bool = false,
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
    /// pseudo-function covering code with no symbol, where there's no gap
    /// for it (see gapFor)
    unknown: FuncSym,
    /// inlined calls, from the module's DWARF (link-time addresses)
    inl: dwarf.Inlines = .{},
    /// runtime address - link-time address
    bias: u64 = 0,
    /// its executable segments, [start, end)
    exec: [4][2]u64 = undefined,
    n_exec: usize = 0,
    /// pseudo-functions for code between symbols, by start
    gaps: std.AutoHashMapUnmanaged(u64, *FuncSym) = .empty,

    /// innermost inlined call covering `pc`
    fn inlineAt(m: *const ModInfo, pc: u64) ?u32 {
        return m.inl.lookup(pc -% m.bias);
    }

    /// The symbol covering `pc`, or `unknown`.
    fn findFunc(m: *ModInfo, pc: u64) *FuncSym {
        const lo = m.funcsUpTo(pc);
        if (lo > 0 and pc < m.funcs[lo - 1].end) return &m.funcs[lo - 1];
        return &m.unknown;
    }

    /// How many symbols start at or before `pc`.
    fn funcsUpTo(m: *const ModInfo, pc: u64) usize {
        var lo: usize = 0;
        var hi: usize = m.funcs.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (m.funcs[mid].start <= pc) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// Where no symbol covers `pc` (a stripped library's internal functions,
    /// say), a pseudo-function for the stretch of its executable segment
    /// between the symbols before and after it, in pieces of at most
    /// `gap_max` bytes, named "module+0xoffset": something to count and
    /// disassemble. Null if `pc` isn't in an executable segment.
    fn gapFor(m: *ModInfo, pc: u64) ?*FuncSym {
        const gap_max = 16 << 10;
        const seg = for (m.exec[0..m.n_exec]) |s| {
            if (pc >= s[0] and pc < s[1]) break s;
        } else return null;
        const lo = m.funcsUpTo(pc);
        var start = seg[0];
        var end = seg[1];
        if (lo > 0) start = @max(start, m.funcs[lo - 1].end);
        if (lo < m.funcs.len) end = @min(end, m.funcs[lo].start);
        if (pc < start or pc >= end) return null;
        if (end - start > gap_max) {
            start += (pc - start) / gap_max * gap_max;
            end = @min(end, start + gap_max);
        }
        const gop = m.gaps.getOrPut(gpa, start) catch return null;
        if (gop.found_existing) return gop.value_ptr.*;
        const sym = gpa.create(FuncSym) catch {
            _ = m.gaps.remove(start);
            return null;
        };
        const name = std.fmt.allocPrintSentinel(gpa, "{s}+0x{x}", .{ std.fs.path.basename(m.path), start - m.base }, 0) catch {
            gpa.destroy(sym);
            _ = m.gaps.remove(start);
            return null;
        };
        sym.* = .{ .start = start, .end = end, .name = name, .gap = true };
        gop.value_ptr.* = sym;
        return sym;
    }

    /// The function `pc` is in, to attribute code to: its symbol, or else
    /// its gap.
    fn codeSym(m: *ModInfo, pc: u64) *FuncSym {
        const f = m.findFunc(pc);
        if (f != &m.unknown) return f;
        return m.gapFor(pc) orelse f;
    }

    fn firstRowAtOrAfter(m: *const ModInfo, addr: u64) usize {
        var lo: usize = 0;
        var hi: usize = m.rows.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (m.rows[mid].addr < addr) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// index of the line-table row covering `pc`, if any
    /// The line row covering `pc`, in the function starting at `func_start`: a
    /// row from before it is the end of some other code's line table (as when
    /// the function has no line info of its own), not this code's line.
    fn findRow(m: *const ModInfo, pc: u64, func_start: u64) ?*const Row {
        var lo: usize = 0;
        var hi: usize = m.rows.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (m.rows[mid].addr <= pc) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        const row = &m.rows[lo - 1];
        return if (row.line == 0 or row.addr < func_start) null else row;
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

/// (out-of-line function start, inlined function name) → its inlined code there
var inline_syms: std.AutoHashMapUnmanaged(struct { u64, u32 }, *FuncSym) = .empty;

/// The function `pc` belongs to: the innermost function inlined there, or
/// the out-of-line function. Caller holds `lock`.
fn symFor(m: *ModInfo, pc: u64) *FuncSym {
    const real = m.findFunc(pc);
    if (real == &m.unknown) return m.gapFor(pc) orelse real;
    const node = m.inlineAt(pc) orelse return real;
    return inlineSym(m, real, m.inl.nodes[node].name) orelse real;
}

fn inlineSym(m: *ModInfo, real: *FuncSym, name: u32) ?*FuncSym {
    const gop = inline_syms.getOrPut(gpa, .{ real.start, name }) catch return null;
    if (gop.found_existing) return gop.value_ptr.*;
    const sym = gpa.create(FuncSym) catch {
        _ = inline_syms.remove(.{ real.start, name });
        return null;
    };
    const owned = gpa.dupeSentinel(u8, m.inl.strings[name], 0) catch {
        gpa.destroy(sym);
        _ = inline_syms.remove(.{ real.start, name });
        return null;
    };
    sym.* = .{
        .start = real.start,
        .end = real.end,
        .name = owned,
        .real = real,
        .inline_name = name,
    };
    gop.value_ptr.* = sym;
    return sym;
}

/// Whether `row` is code of `sym` itself (for inlined code: innermost inlined
/// call is `sym`'s; for an out-of-line function: not inlined code).
fn rowIsOwn(m: *const ModInfo, sym: *const FuncSym, addr: u64) bool {
    const node = m.inlineAt(addr);
    if (sym.real == null) return node == null;
    return node != null and m.inl.nodes[node.?].name == sym.inline_name;
}

fn publishFunc(m: *ModInfo, sym: *FuncSym) u32 {
    if (sym.published != none) return sym.published;
    // inlined code is counted as part of the function it was inlined into
    const inlined_into = if (sym.real) |r| publishFunc(m, r) else none;
    if (sym.real != null and inlined_into == none) return none;
    const n = session.n_funcs;
    if (n >= shm.max_funcs) return none;

    const f = &session.funcs[n];
    f.* = std.mem.zeroes(shm.Func);
    f.start = sym.start;
    f.end = sym.end;
    f.module = m.index;
    f.file = none;
    f.inlined_into = inlined_into;
    shm.setCstr(&f.name, sym.name);

    // The function's source file is the one its first attributed instruction
    // comes from; its line span covers the rows from that file. Code inlined
    // into it doesn't count (it comes from elsewhere), and for inlined code
    // only the inlined function's own rows do.
    var first_line: u32 = std.math.maxInt(u32);
    var last_line: u32 = 0;
    var local_file: u32 = none;
    // (a function made only of inlined code: fall back to all of its rows)
    for ([_]bool{ true, false }) |own_only| {
        for (m.rows[m.firstRowAtOrAfter(sym.start)..]) |row| {
            if (row.addr >= sym.end) break;
            if (row.line == 0) continue;
            if (own_only and !rowIsOwn(m, sym, row.addr)) continue;
            if (local_file == none) local_file = row.file;
            if (row.file != local_file) continue;
            first_line = @min(first_line, row.line);
            last_line = @max(last_line, row.line);
        }
        if (local_file != none or sym.real != null) break;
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
    const segs: []const c.module_segment_data_t = if (data.*.segments != null) data.*.segments[0..data.*.num_segments] else &.{};
    // No symbols from the file: there may be none (the vDSO has no file), but
    // the image in memory may still carry a symbol table, as the vDSO's does
    // where its code is, when the image says (see below)
    var text: ?[2]u64 = null;
    if (ctx.funcs.items.len == 0) {
        const image_end: u64 = if (segs.len > 0) @intFromPtr(segs[0].end) else base + ctx.size;
        const image: []const u8 = @as([*]const u8, @ptrFromInt(base))[0..@intCast(image_end - base)];
        if (dwarf.Elf.parse(image)) |elf| {
            const Collect = struct {
                ctx: *LoadCtx,
                load_base: u64,
                fn add(self: @This(), sym: dwarf.Elf.Symbol) void {
                    const off = sym.addr -% self.load_base;
                    if (sym.size == 0 or off >= self.ctx.size) return;
                    const name = gpa.dupeSentinel(u8, sym.name, 0) catch return;
                    self.ctx.funcs.append(gpa, .{ .start = self.ctx.base + off, .end = self.ctx.base + off + sym.size, .name = name }) catch gpa.free(name);
                }
            };
            elf.funcSymbols(Collect{ .ctx = &ctx, .load_base = elf.load_base }, Collect.add);
            // its one segment starts with headers: code to disassemble is .text
            if (elf.section(".text")) |t| text = .{ @intFromPtr(t.ptr), @intFromPtr(t.ptr) + t.len };
        } else |_| {}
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
    for (segs) |s| {
        if (s.prot & c.DR_MEMPROT_EXEC == 0 or m.n_exec == m.exec.len) continue;
        m.exec[m.n_exec] = .{ @intFromPtr(s.start), @intFromPtr(s.end) };
        m.n_exec += 1;
    }
    if (segs.len == 0) {
        m.exec[0] = .{ m.base, m.end };
        m.n_exec = 1;
    }
    if (text) |t| {
        m.exec[0] = t;
        m.n_exec = 1;
    }
    if (data.*.full_path != null) loadInlines(m, data.*.full_path);
    modules.append(gpa, m) catch return null;

    const sm = &session.modules[m.index];
    sm.base = m.base;
    sm.end = m.end;
    shm.setCstr(&sm.path, path);
    Session.store(&session.n_modules, m.index + 1);

    log("bx: loaded {s}: {} functions, {} line rows, {} inlined calls\n", .{ path, m.funcs.len, m.rows.len, m.inl.nodes.len });
    return m;
}

/// Reads the module's inlined calls from its DWARF, if it has any.
fn loadInlines(m: *ModInfo, path: [*c]const u8) void {
    const f = c.dr_open_file(path, c.DR_FILE_READ);
    if (f == -1) return;
    defer c.dr_close_file(f);
    var size64: u64 = 0;
    if (c.dr_file_size(f, &size64) == 0 or size64 == 0) return;
    var size: usize = @intCast(size64);
    const map = c.dr_map_file(f, &size, 0, null, c.DR_MEMPROT_READ, c.DR_MAP_PRIVATE) orelse return;
    defer _ = c.dr_unmap_file(map, size);
    const bytes = @as([*]const u8, @ptrCast(map))[0..@intCast(size64)];
    const e = dwarf.Elf.parse(bytes) catch return;
    m.inl = dwarf.readInlines(gpa, e) catch |err| {
        log("bx: warning: couldn't read inlined functions of {s}: {s}\n", .{ m.path, @errorName(err) });
        return;
    };
    m.bias = m.base -% e.load_base;
}

const Hit = struct { mod: *ModInfo, sym: *FuncSym };

/// The function called `name`. A name can have several copies: an
/// out-of-line one and copies inlined into various callers; prefer the one
/// with the most samples so far, then the out-of-line one, main module first.
fn lookupByName(name: []const u8) ?Hit {
    var best: ?Hit = null;
    var best_samples: u64 = 0;
    const consider = struct {
        fn f(b: *?Hit, bs: *u64, hit: Hit) void {
            const n = if (hit.sym.published != none) Session.load(&session.funcs[hit.sym.published].samples) else 0;
            if (b.* == null or n > bs.*) {
                b.* = hit;
                bs.* = n;
            }
        }
    }.f;

    const main = moduleFor(main_module_base);
    var order: std.ArrayList(*ModInfo) = .empty;
    defer order.deinit(gpa);
    if (main) |m| order.append(gpa, m) catch {};
    for (modules.items) |m| if (m != main) order.append(gpa, m) catch {};

    for (order.items) |m| {
        for (m.funcs) |*f| if (std.mem.eql(u8, f.name, name)) consider(&best, &best_samples, .{ .mod = m, .sym = f });
        // code between symbols, as "module+0xoffset"
        var gaps = m.gaps.valueIterator();
        while (gaps.next()) |g| if (std.mem.eql(u8, g.*.name, name)) consider(&best, &best_samples, .{ .mod = m, .sym = g.* });
    }
    var it = inline_syms.valueIterator();
    while (it.next()) |s| {
        if (!std.mem.eql(u8, s.*.name, name)) continue;
        const m = moduleFor(s.*.start) orelse continue;
        consider(&best, &best_samples, .{ .mod = m, .sym = s.* });
    }
    if (best != null) return best;
    // only ever inlined, and not sampled yet: its first inlined copy
    for (order.items) |m| if (lookupInlined(m, name)) |s| return .{ .mod = m, .sym = s };
    return null;
}

fn lookupInlined(m: *ModInfo, name: []const u8) ?*FuncSym {
    for (m.inl.segments) |seg| {
        const node = m.inl.nodes[seg.node];
        if (!std.mem.eql(u8, m.inl.strings[node.name], name)) continue;
        const real = m.findFunc(seg.lo +% m.bias);
        if (real == &m.unknown) continue;
        return inlineSym(m, real, node.name);
    }
    return null;
}

// ---------------------------------------------------------------------------
// sampling

/// Per app thread, for the sampler's stack walk (pointer in a raw TLS slot).
const ThreadInfo = struct {
    /// top of the thread's stack, once known (0 = not yet)
    stack_top: u64 = 0,
    /// a stack pointer seen by the sampler, for the client thread to look up
    /// the stack's bounds from (the sampler can't query memory itself)
    pending_sp: u64 = 0,
};
/// all live threads' infos (under `lock`)
var thread_infos: std.ArrayList(*ThreadInfo) = .empty;

fn threadInfo() ?*ThreadInfo {
    const base: [*]u8 = @ptrCast(c.dr_get_dr_segment_base(tls_seg) orelse return null);
    const p = @as(*usize, @ptrCast(@alignCast(base + tls_offs + tls_thread_info))).*;
    return if (p == 0) null else @ptrFromInt(p);
}

/// Client thread: find the stacks of threads the sampler has seen.
fn resolveStackTops() void {
    lock.lock();
    defer lock.unlock();
    for (thread_infos.items) |info| {
        if (@atomicLoad(u64, &info.stack_top, .monotonic) != 0) continue;
        const sp = @atomicLoad(u64, &info.pending_sp, .monotonic);
        if (sp == 0) continue;
        var mi: c.dr_mem_info_t = undefined;
        if (c.dr_query_memory_ex(@ptrFromInt(sp), &mi) == 0) continue;
        @atomicStore(u64, &info.stack_top, @intFromPtr(mi.base_pc) + mi.size, .monotonic);
    }
}

/// Walk the frame-pointer chain from `bp`, keeping to [sp, top): return
/// addresses, innermost first. Stops at a frame that doesn't look like one
/// (e.g. code built without frame pointers); returns whether it ran out of
/// room rather than reaching the end.
fn walkFrames(sp: u64, bp_in: u64, top: u64, out: []u64, n: *usize) bool {
    var bp = bp_in;
    n.* = 0;
    while (bp >= sp and bp % 8 == 0 and bp + 16 <= top) {
        if (n.* == out.len) return true;
        const frame: *const [2]u64 = @ptrFromInt(bp);
        const ret = frame[1];
        if (ret < 4096) break;
        out[n.*] = ret;
        n.* += 1;
        if (frame[0] <= bp) break;
        bp = frame[0];
    }
    return false;
}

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
    if (where != c.DR_WHERE_FCACHE or tag == null) {
        Session.add(&session.other_samples, 1);
        return;
    }
    Session.add(&session.app_samples, 1);

    // Callers, from the frame-pointer chain. In the code cache, rsp and rbp
    // hold the app's values, and return addresses on the stack are app pcs.
    var frames: [Ring.max_frames]u64 = undefined;
    var n: usize = 0;
    var truncated = false;
    if (threadInfo()) |info| {
        const sp: u64 = mcontext.*.unnamed_3.rsp;
        const top = @atomicLoad(u64, &info.stack_top, .monotonic);
        if (top == 0) {
            @atomicStore(u64, &info.pending_sp, sp, .monotonic);
        } else {
            truncated = walkFrames(sp, mcontext.*.unnamed_2.rbp, top, &frames, &n);
        }
    }
    ring.push(@intFromPtr(tag), frames[0..n], truncated);
}

// ---------------------------------------------------------------------------
// SIGPROF: ours, unless the app wants it
//
// Now and then DynamoRIO hands one of our sampling timer's SIGPROFs to the
// app (it seems when the timer fires while a thread is being relocated for a
// flush), and an app without a handler dies of it. So drop SIGPROFs unless
// the app has installed a handler, which we learn by watching rt_sigaction.

/// whether the app has a SIGPROF handler (other than default or ignore)
var app_handles_sigprof: u32 = 0;
const sigprof = 27;
const sys_rt_sigaction = 13;

fn eventFilterSyscall(drcontext: ?*anyopaque, sysnum: c_int) callconv(.c) u8 {
    _ = drcontext;
    return @intFromBool(sysnum == sys_rt_sigaction);
}

fn eventPreSyscall(drcontext: ?*anyopaque, sysnum: c_int) callconv(.c) u8 {
    if (sysnum != sys_rt_sigaction) return 1;
    if (c.dr_syscall_get_param(drcontext, 0) != sigprof) return 1;
    const act = c.dr_syscall_get_param(drcontext, 1);
    if (act == 0) return 1;
    var handler: usize = 0;
    if (c.dr_safe_read(@ptrFromInt(act), @sizeOf(usize), &handler, null) == 0) return 1;
    // SIG_DFL = 0, SIG_IGN = 1
    @atomicStore(u32, &app_handles_sigprof, @intFromBool(handler > 1), .monotonic);
    return 1;
}

fn eventSignal(drcontext: ?*anyopaque, info: [*c]c.dr_siginfo_t) callconv(.c) c.dr_signal_action_t {
    _ = drcontext;
    if (info.*.sig == sigprof and @atomicLoad(u32, &app_handles_sigprof, .monotonic) == 0) return c.DR_SIGNAL_SUPPRESS;
    return c.DR_SIGNAL_DELIVER;
}

fn eventThreadInit(drcontext: ?*anyopaque) callconv(.c) void {
    _ = drcontext;
    const arr = allocCounters();
    const info = gpa.create(ThreadInfo) catch fail("out of memory", .{});
    info.* = .{};
    var drings: [ring_slots.len]*DataRing = undefined;
    for (&drings) |*r| {
        r.* = gpa.create(DataRing) catch fail("out of memory", .{});
        r.*.* = .{ .mem = @ptrCast(c.dr_raw_mem_alloc(ring_bytes, c.DR_MEMPROT_READ | c.DR_MEMPROT_WRITE, null) orelse fail("out of memory for a data ring", .{})) };
    }
    const base: [*]u8 = @ptrCast(c.dr_get_dr_segment_base(tls_seg) orelse fail("no TLS segment", .{}));
    @as(*usize, @ptrCast(@alignCast(base + tls_offs))).* = @intFromPtr(arr);
    {
        lock.lock();
        defer lock.unlock();
        thread_counters.append(gpa, arr) catch fail("out of memory", .{});
        thread_infos.append(gpa, info) catch fail("out of memory", .{});
        for (drings) |r| data_rings.append(gpa, r) catch fail("out of memory", .{});
    }
    @as(*usize, @ptrCast(@alignCast(base + tls_offs + tls_thread_info))).* = @intFromPtr(info);
    for (ring_slots, drings) |offs, r| @as(*usize, @ptrCast(@alignCast(base + tls_offs + offs))).* = @intFromPtr(r.mem);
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
///
/// Every trace starts with the flush check (see insertFlushCheck). Traces are
/// built from our instrumented blocks; keep their translations too (see
/// eventAppInstruction).
fn eventTrace(drcontext: ?*anyopaque, tag: ?*anyopaque, trace: ?*c.instrlist_t, translating: u8) callconv(.c) c.dr_emit_flags_t {
    _ = translating; // the check is always inserted, so rebuilding reproduces it
    insertFlushCheck(drcontext, trace, c.instrlist_first(trace), @intFromPtr(tag), flagsDeadAtStart(trace));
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
    return if (m.codeSym(a) == m.codeSym(b)) c.CUSTOM_TRACE_DR_DECIDES else c.CUSTOM_TRACE_END_NOW;
}

fn attributeSample(s: *const Ring.Slot) void {
    // The block the sample landed in (its fragment tag): translating the
    // exact code cache pc (dr_app_pc_from_cache_pc) from the client thread
    // races with app threads and crashes them.
    const pc = s.tag;

    lock.lock();
    defer lock.unlock();
    const m = loadModule(pc) orelse return;
    const sym = symFor(m, pc);
    const f = publishFunc(m, sym);
    if (f == none) return;
    Session.add(&session.funcs[f].samples, 1);
    _ = session.addPcSamples(pc, 1);
    if (m.findRow(pc, sym.start)) |row| {
        _ = session.addLineSamples(publishModuleFile(m, row.file), row.line, 1);
    }

    // the call stack, as functions, inlined ones included
    var frames: [shm.max_depth]u32 = undefined;
    var n: usize = 0;
    var truncated = s.truncated;
    for (0..s.n_frames + 1) |i| {
        // a return address is just after its call: look up the call itself
        const a = if (i == 0) pc else s.frames[i - 1] - 1;
        if (!appendFrames(a, &frames, &n)) {
            truncated = true;
            break;
        }
    }
    if (n > 0) addStack(frames[0..n], truncated);
}

/// Append the functions at `pc`, innermost (inlined) first. Returns false if
/// `frames` is full.
fn appendFrames(pc: u64, frames: *[shm.max_depth]u32, n: *usize) bool {
    const m = loadModule(pc) orelse return true;
    const real = m.codeSym(pc);
    if (real != &m.unknown and !real.gap) {
        var node = m.inlineAt(pc);
        while (node) |nd| {
            if (n.* == frames.len) return false;
            const sym = inlineSym(m, real, m.inl.nodes[nd].name) orelse break;
            const f = publishFunc(m, sym);
            if (f != none) {
                frames[n.*] = f;
                n.* += 1;
            }
            const parent = m.inl.nodes[nd].parent;
            node = if (parent == dwarf.none) null else parent;
        }
    }
    if (n.* == frames.len) return false;
    const f = publishFunc(m, real);
    if (f != none) {
        frames[n.*] = f;
        n.* += 1;
    }
    return true;
}

/// frames (as bytes, owned) → index in session.stacks; under `lock`
var stack_index: std.StringHashMapUnmanaged(u32) = .empty;

fn addStack(frames: []const u32, truncated: bool) void {
    const key = std.mem.sliceAsBytes(frames);
    if (stack_index.get(key)) |i| {
        Session.add(&session.stacks[i].samples, 1);
        return;
    }
    const i = session.n_stacks;
    if (i >= shm.max_stacks) return;
    const owned = gpa.dupe(u8, key) catch return;
    stack_index.put(gpa, owned, i) catch {
        gpa.free(owned);
        return;
    };
    const st = &session.stacks[i];
    st.* = .{ .samples = 1, .depth = @intCast(frames.len), .truncated = @intFromBool(truncated), .frames = undefined };
    @memcpy(st.frames[0..frames.len], frames);
    Session.store(&session.n_stacks, i + 1);
}

// ---------------------------------------------------------------------------
// focus: exact counting for one function
//
// Blocks of the focused function are built with an inline counter increment;
// everything else runs uninstrumented. Changing focus means flushing the old
// and new function from the code cache so their blocks get rebuilt.
//
// dr_flush_region may only be called from an app thread in a clean call (or
// a syscall or nudge event), and dr_delay_flush_region only acts when some
// thread next builds new code, which a program spinning in a hot loop may
// never do. (In DynamoRIO 11.3 the signal event may not flush, and a nudge
// is handled by whichever thread the kernel picks, maybe one blocked
// forever.) So the start of every trace (DynamoRIO's hot paths: a program
// spinning in a loop is running one) checks `flush_state`; the first thread
// to get there while a flush is published claims it and performs it from a
// clean call. dr_flush_region synchronizes with every thread, so one is enough.
//
// Where the flags are dead the check is a `cmp` and a `je`; elsewhere it
// leaves them alone (`mov ecx, [flush_state]; jrcxz`, with
// rcx pushed below the stack's red zone), so it fits anywhere and spills nothing. The clean
// call takes no locks: DynamoRIO's flush relocates threads that are suspended
// inside clean calls, so a thread there must never hold or wait for anything.

const FlushState = enum(u32) { idle = 0, published = 1, claimed = 2 };
/// checked inline at trace starts (nonzero = not idle)
var flush_state: u32 = @backingInt(FlushState.idle);
/// region to flush, valid while `flush_state` is `published`
var flush_lo: u64 = 0;
var flush_hi: u64 = 0;
/// region waiting to be published (client thread only, under `lock`)
var want_lo: u64 = std.math.maxInt(u64);
var want_hi: u64 = 0;

/// Hand the wanted region to the app threads once the previous flush has
/// been claimed. Caller holds `lock`.
fn publishFlush() void {
    if (want_lo >= want_hi) return;
    if (@atomicLoad(u32, &flush_state, .acquire) != @backingInt(FlushState.idle)) return;
    flush_lo = want_lo;
    flush_hi = want_hi;
    want_lo = std.math.maxInt(u64);
    want_hi = 0;
    @atomicStore(u32, &flush_state, @backingInt(FlushState.published), .release);
}

fn wantFlush(lo: u64, hi: u64) void {
    want_lo = @min(want_lo, lo);
    want_hi = @max(want_hi, hi);
}

/// Clean call at trace starts while a flush is pending.
fn flushCallout(tag: u64) callconv(.c) void {
    // Only the thread that claims the flush performs it; see FlushState.
    if (@cmpxchgStrong(u32, &flush_state, @backingInt(FlushState.published), @backingInt(FlushState.claimed), .acq_rel, .acquire) == null) {
        const lo = flush_lo;
        const hi = flush_hi;
        @atomicStore(u32, &flush_state, @backingInt(FlushState.idle), .release);
        _ = c.dr_flush_region(@ptrFromInt(lo), hi - lo);
    }
    // DynamoRIO flushes whole memory regions (typically all of a module's
    // code), which can free the fragment we're called from, whether we
    // flushed or another thread that claimed the flush is doing it right
    // now. So never return into it: restart the trace. None of it has run
    // yet and the check restores what it used before calling us, so the app
    // state is exactly the current machine state with pc = the trace's start.
    const dc = c.dr_get_current_drcontext();
    var mc: c.dr_mcontext_t = std.mem.zeroes(c.dr_mcontext_t);
    mc.size = @sizeOf(c.dr_mcontext_t);
    mc.flags = c.DR_MC_ALL;
    if (c.dr_get_mcontext(dc, &mc) == 0) fail("dr_get_mcontext failed while flushing", .{});
    mc.unnamed_9.pc = @ptrFromInt(tag);
    _ = c.dr_redirect_execution(&mc);
    fail("dr_redirect_execution returned", .{});
}

/// Whether the arithmetic flags are dead at the start of `ilist`: written by
/// its app instructions before any of them reads one (until the first branch).
fn flagsDeadAtStart(ilist: ?*c.instrlist_t) bool {
    const read6: u32 = c.EFLAGS_READ_6;
    var written: u32 = 0; // as read bits
    var i = c.instrlist_first(ilist);
    while (i != null) : (i = c.instr_get_next(i)) {
        if (c.instr_is_app(i) == 0) continue;
        const f: u32 = c.instr_get_arith_flags(i, c.DR_QUERY_DEFAULT);
        if (f & read6 & ~written != 0) return false;
        written |= (f >> 11) & read6; // EFLAGS_WRITE_x == EFLAGS_READ_x << 11
        if (written == read6) return true;
        if (c.instr_is_cti(i) != 0) return false;
    }
    return false;
}

/// Insert the flush check before `where` (see the top of this section).
/// Where the flags are dead it's just
///
///       cmp dword [flush_state], 0
///       je done
///       <clean call flushCallout(tag)>   (never returns)
///   done:
///
/// and otherwise, leaving the flags alone:
///
///       lea rsp, [rsp - 128]; push rcx      (below the red zone)
///       mov ecx, [flush_state]
///       jrcxz idle
///       jmp pending
///   idle:
///       pop rcx; lea rsp, [rsp + 128]
///       jmp done
///   pending:
///       pop rcx; lea rsp, [rsp + 128]
///
/// (Not a TLS slot for rcx: a gs-relative store at the start of a trace
/// occasionally crashed DynamoRIO's encoder while it emitted the trace.)
///       <clean call flushCallout(tag)>
///   done:
fn insertFlushCheck(dc: ?*anyopaque, ilist: ?*c.instrlist_t, where: ?*c.instr_t, tag: u64, flags_dead: bool) void {
    const ins = struct {
        fn f(l: ?*c.instrlist_t, w: ?*c.instr_t, i: ?*c.instr_t) void {
            c.instrlist_meta_preinsert(l, w, i);
        }
    }.f;
    const state = c.opnd_create_abs_addr(&flush_state, c.OPSZ_4);
    const done = c.instr_create_0dst_0src(dc, c.OP_LABEL);
    if (flags_dead) {
        ins(ilist, where, c.instr_create_0dst_2src(dc, c.OP_cmp, state, c.opnd_create_immed_int(0, c.OPSZ_4)));
        ins(ilist, where, c.instr_create_0dst_1src(dc, c.OP_je, c.opnd_create_instr(done)));
    } else {
        // rcx goes on the stack, below the red zone (lea leaves the flags alone)
        const rsp = c.DR_REG_RSP;
        const rcx = c.opnd_create_reg(c.DR_REG_RCX);
        const idle = c.instr_create_0dst_0src(dc, c.OP_LABEL);
        const pending = c.instr_create_0dst_0src(dc, c.OP_LABEL);
        const below = c.instr_create_1dst_1src(dc, c.OP_lea, c.opnd_create_reg(rsp), c.opnd_create_base_disp(rsp, c.DR_REG_NULL, 0, -128, c.OPSZ_lea));
        const back = struct {
            fn f(d: ?*anyopaque) ?*c.instr_t {
                return c.instr_create_1dst_1src(d, c.OP_lea, c.opnd_create_reg(c.DR_REG_RSP), c.opnd_create_base_disp(c.DR_REG_RSP, c.DR_REG_NULL, 0, 128, c.OPSZ_lea));
            }
        }.f;
        const pop = struct {
            fn f(d: ?*anyopaque) ?*c.instr_t {
                return c.instr_create_2dst_2src(d, c.OP_pop, c.opnd_create_reg(c.DR_REG_RCX), c.opnd_create_reg(c.DR_REG_RSP), c.opnd_create_reg(c.DR_REG_RSP), c.opnd_create_base_disp(c.DR_REG_RSP, c.DR_REG_NULL, 0, 0, c.OPSZ_8));
            }
        }.f;
        ins(ilist, where, below);
        ins(ilist, where, c.instr_create_2dst_2src(dc, c.OP_push, c.opnd_create_reg(rsp), c.opnd_create_base_disp(rsp, c.DR_REG_NULL, 0, -8, c.OPSZ_8), rcx, c.opnd_create_reg(rsp)));
        ins(ilist, where, c.instr_create_1dst_1src(dc, c.OP_mov_ld, c.opnd_create_reg(c.DR_REG_ECX), state));
        ins(ilist, where, c.instr_create_0dst_2src(dc, c.OP_jecxz, c.opnd_create_instr(idle), rcx));
        ins(ilist, where, c.instr_create_0dst_1src(dc, c.OP_jmp, c.opnd_create_instr(pending)));
        ins(ilist, where, idle);
        ins(ilist, where, pop(dc));
        ins(ilist, where, back(dc));
        ins(ilist, where, c.instr_create_0dst_1src(dc, c.OP_jmp, c.opnd_create_instr(done)));
        ins(ilist, where, pending);
        ins(ilist, where, pop(dc));
        ins(ilist, where, back(dc));
    }
    c.dr_insert_clean_call(dc, ilist, where, @ptrCast(@constCast(&flushCallout)), 0, 1, c.opnd_create_immed_int(@bitCast(tag), c.OPSZ_8));
    ins(ilist, where, done);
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
/// raw TLS slots: the current thread's counter array, scratch space
/// for the flush check (see insertFlushCheck), its ThreadInfo, and scratch
/// space for branch counters (see insertTakenCounter)
var tls_seg: c.reg_id_t = 0;
var tls_offs: c.uint = 0;
const tls_thread_info = 2 * @sizeOf(usize);
const tls_branch_a = 3 * @sizeOf(usize);
const tls_branch_b = 4 * @sizeOf(usize);
const tls_ring = 5 * @sizeOf(usize);
/// a separate ring for argument records: rare ones, read in full rather than
/// drowned out by a loop's loads and stores
const tls_arg_ring = 6 * @sizeOf(usize);
const ring_slots = [_]c.uint{ tls_ring, tls_arg_ring };
const n_tls_slots = 7;
/// counter arrays of live threads (under `lock`)
var thread_counters: std.ArrayList([*]u64) = .empty;
/// sums from threads that have exited (under `lock`)
var retired_counters: [*]u64 = undefined;
/// next free counter slot (under `lock`)
/// counter slot 0 counts calls into a replacement (see bxReplacementEnter)
const replacement_slot = 0;
var n_counters: u32 = 1;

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
    lock.lock();
    defer lock.unlock();
    const info_slot: *usize = @ptrCast(@alignCast(base + tls_offs + tls_thread_info));
    if (info_slot.* != 0) {
        const info: *ThreadInfo = @ptrFromInt(info_slot.*);
        info_slot.* = 0; // (a sample on this thread now finds no info)
        for (thread_infos.items, 0..) |t, i| if (t == info) {
            _ = thread_infos.swapRemove(i);
            break;
        };
        gpa.destroy(info);
    }
    for (ring_slots) |offs| {
        const ring_slot: *usize = @ptrCast(@alignCast(base + tls_offs + offs));
        if (ring_slot.* == 0) continue;
        const mem: [*]u8 = @ptrFromInt(ring_slot.*);
        ring_slot.* = 0;
        for (data_rings.items, 0..) |r, i| if (r.mem == mem) {
            _ = data_rings.swapRemove(i);
            freeRing(r);
            break;
        };
    }
    const slot: *usize = @ptrCast(@alignCast(base + tls_offs));
    if (slot.* == 0) return;
    const arr: [*]u64 = @ptrFromInt(slot.*);
    slot.* = 0;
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
    /// whether it records data (see insertDataRecords), and starts the function
    dataflow: bool = false,
    entry: bool = false,
    /// whether its closing conditional branch gets a counter (see cfg.zig)
    count_branch: bool = false,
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
                const owner = if (p.sym.real) |r| publishFunc(p.mod, r) else f;
                if (owner != none) {
                    publishInsns(p.mod, p.sym.real orelse p.sym, owner);
                    planBranches(owner);
                }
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
    const owner = if (f.sym.real) |r| publishFunc(f.mod, r) else f.func;
    if (owner == none) return;
    // (the disassembler needs the client thread's drcontext)

    if (func_bbs.get(f.sym.start)) |list| for (list.items) |rec| {
        if (rec.published == none) publishBb(f, rec);
        if (rec.published != none) {
            Session.store(&session.bb_counts[rec.published], counterTotal(rec.counter));
        }
    };
    if (func_brs.get(f.sym.start)) |list| for (list.items) |rec| {
        if (rec.published == none) {
            const i = session.n_branches;
            if (i >= shm.max_branches) continue;
            session.branches[i] = .{ .addr = rec.addr, .func = owner };
            rec.published = i;
            Session.store(&session.n_branches, i + 1);
        }
        Session.store(&session.branch_taken[rec.published], counterTotal(rec.counter));
    };
}

/// Map a block to the source lines whose statements *start* in it (line-table
/// rows beginning inside it), plus the line of its first instruction. Viewers
/// take the max over a line's blocks as "times the line ran"; using every line
/// an instruction belongs to would count a `for` line's init, condition and
/// increment blocks separately. Each line is tagged with its inlined call
/// (`site`), as a function inlined twice runs its lines once per copy.
fn publishBb(f: Focus, rec: *BbRec) void {
    const idx = session.n_bbs;
    if (idx >= shm.max_bbs) return;
    const m = f.mod;
    // blocks belong to the out-of-line function they're in
    const owner = if (f.sym.real) |r| publishFunc(m, r) else f.func;
    if (owner == none) return;
    session.bbs[idx] = .{ .start = rec.start, .end = rec.end, .func = owner };

    const Key = struct { file: u32, line: u32, site: u32 };
    var lines: [64]Key = undefined;
    var n: usize = 0;
    // the row covering the block's first instruction...
    if (m.findRow(rec.start, f.sym.start)) |row| {
        lines[0] = .{ .file = row.file, .line = row.line, .site = m.inlineAt(rec.start) orelse none };
        n = 1;
    }
    // ...and every row starting inside the block
    for (m.rows[m.firstRowAtOrAfter(rec.start + 1)..]) |row| {
        if (row.addr >= rec.end or n == lines.len) break;
        if (row.line == 0) continue;
        const key: Key = .{ .file = row.file, .line = row.line, .site = m.inlineAt(row.addr) orelse none };
        for (lines[0..n]) |l| {
            if (std.meta.eql(l, key)) break;
        } else {
            lines[n] = key;
            n += 1;
        }
    }

    for (lines[0..n]) |key| {
        const nl = session.n_bb_lines;
        if (nl >= shm.max_bb_lines) break;
        session.bb_lines[nl] = .{
            .bb = idx,
            .file = publishModuleFile(m, key.file),
            .line = key.line,
            .site = key.site,
        };
        Session.store(&session.n_bb_lines, nl + 1);
    }
    rec.published = idx;
    Session.store(&session.n_bbs, idx + 1);
}

// ---------------------------------------------------------------------------
// disassembly of focused functions

/// For a PLT stub (`jmp [rip+GOT slot]`), the function its GOT slot points
/// to, if that's resolved already and in a loaded module.
fn pltTarget(dc: ?*anyopaque, stub: u64) ?*FuncSym {
    const instr = c.instr_create(dc) orelse return null;
    defer c.instr_destroy(dc, instr);
    var pc = stub;
    // skip an endbr64 (or anything else before the jump)
    for (0..2) |_| {
        c.instr_reset(dc, instr);
        const next = c.decode(dc, @ptrFromInt(pc), instr) orelse return null;
        if (c.instr_is_cti(instr) == 0) {
            pc = @intFromPtr(next);
            continue;
        }
        break;
    }
    if (c.instr_is_mbr(instr) == 0 or c.instr_is_return(instr) != 0) return null;
    const src = c.instr_get_src(instr, 0);
    if (c.opnd_is_rel_addr(src) == 0 and c.opnd_is_abs_addr(src) == 0) return null;
    var slot: u64 = 0;
    if (c.dr_safe_read(c.opnd_get_addr(src), 8, &slot, null) == 0) return null;
    const m = moduleFor(slot) orelse return null;
    const f = m.findFunc(slot);
    return if (f == &m.unknown or f.start != slot) null else f;
}

/// DynamoRIO's GLOBAL_DCONTEXT, for decoding with no thread's context
const global_dcontext: *anyopaque = @ptrFromInt(std.math.maxInt(usize));

/// Addresses of the focused code's conditional branches whose outcomes can't
/// be derived from block counts, so get a counter (see cfg.zig). Under `lock`.
var counted_branches: std.AutoHashMapUnmanaged(u64, void) = .empty;

/// Decide which of the (out-of-line) function `fidx`'s branches to count.
/// Caller holds `lock`.
fn planBranches(fidx: u32) void {
    counted_branches.clearRetainingCapacity();
    const insns = session.funcInsns(fidx);
    const g = cfg.Cfg.init(gpa, insns) catch return;
    defer g.deinit(gpa);
    var n: usize = 0;
    for (insns, 0..) |insn, k| {
        if (insn.kind != .cbr) continue;
        if (g.derive(insns, k) != .counter) continue;
        counted_branches.put(gpa, insn.addr, {}) catch {};
        n += 1;
    }
    log("bx: {} of its conditional branches need counters\n", .{n});
}

/// Publish the disassembly of the out-of-line function `sym` (shared index
/// `fidx`), once. Caller holds `lock`; client thread only.
fn publishInsns(m: *ModInfo, sym: *FuncSym, fidx: u32) void {
    const f = &session.funcs[fidx];
    if (Session.load(&f.insn_count) != 0) return;
    // (setFocus runs on the client thread, or at startup before there are threads)
    const dc = c.dr_get_current_drcontext() orelse global_dcontext;
    const instr = c.instr_create(dc) orelse return;
    defer c.instr_destroy(dc, instr);

    const first = session.n_insns;
    var n: u32 = 0;
    var pc = sym.start;
    while (pc < sym.end and first + n < shm.max_insns) {
        var text: [shm.insn_text_len]u8 = undefined;
        var printed: c_int = 0;
        const next = c.disassemble_to_buffer(dc, @ptrFromInt(pc), @ptrFromInt(pc), 0, 0, &text, text.len, &printed) orelse break;
        var len: usize = @intCast(@max(printed, 0));
        while (len > 0 and (text[len - 1] == ' ' or text[len - 1] == '\n')) len -= 1;
        var start: usize = 0;
        while (start < len and text[start] == ' ') start += 1;

        // name direct call and jump targets
        c.instr_reset(dc, instr);
        var kind: shm.InsnKind = .other;
        var direct_target: u64 = 0;
        const decoded = c.decode(dc, @ptrFromInt(pc), instr) != null;
        if (decoded) {
            kind = if (c.instr_is_cbr(instr) != 0)
                .cbr
            else if (c.instr_is_ubr(instr) != 0)
                .jmp
            else if (c.instr_is_call_direct(instr) != 0)
                .call
            else if (c.instr_is_return(instr) != 0)
                .ret
            else if (c.instr_is_call_indirect(instr) != 0)
                .indirect_call
            else if (c.instr_is_mbr(instr) != 0)
                .indirect_jmp
            else
                .other;
        }
        if (decoded and (kind == .call or kind == .jmp or kind == .cbr)) {
            const target = c.instr_get_target(instr);
            if (c.opnd_is_pc(target) != 0) {
                const t: u64 = @intFromPtr(c.opnd_get_pc(target));
                direct_target = t;
                var name_buf: [shm.insn_text_len]u8 = undefined;
                const name = if (t >= sym.start and t < sym.end)
                    std.fmt.bufPrint(&name_buf, " <+0x{x}>", .{t - sym.start}) catch ""
                else if (moduleFor(t)) |tm| blk: {
                    const ts = tm.findFunc(t);
                    if (ts == &tm.unknown) if (pltTarget(dc, t)) |real| {
                        break :blk std.fmt.bufPrint(&name_buf, " <{s}@plt>", .{real.name}) catch "";
                    };
                    break :blk if (ts.start == t)
                        std.fmt.bufPrint(&name_buf, " <{s}>", .{ts.name}) catch ""
                    else
                        std.fmt.bufPrint(&name_buf, " <{s}+0x{x}>", .{ ts.name, t - ts.start }) catch "";
                } else "";
                const room = @min(name.len, text.len - len);
                @memcpy(text[len..][0..room], name[0..room]);
                len += room;
            }
        }

        const insn = &session.insns[first + n];
        insn.* = .{ .addr = pc, .target = direct_target, .file = none, .line = 0, .len = @intCast(@intFromPtr(next) - pc), .kind = kind, .text = @splat(0) };
        shm.setCstr(&insn.text, text[start..len]);
        if (m.findRow(pc, sym.start)) |row| {
            insn.file = publishModuleFile(m, row.file);
            insn.line = row.line;
        }
        n += 1;
        pc = @intFromPtr(next);
    }
    if (n == 0) return;
    Session.store(&session.n_insns, first + n);
    f.insn_first = first;
    Session.store(&f.insn_count, n);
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

    const want_dataflow = Session.load(&session.dataflow_request) != 0;
    if (want_dataflow != dataflow) {
        dataflow = want_dataflow;
        // rebuild the focused code with or without data records
        if (focus) |f| wantFlush(f.sym.start, f.sym.end);
        publishFlush();
        Session.store(&session.dataflow_current, @intFromBool(dataflow));
        log("bx: dataflow profiling {s}\n", .{if (dataflow) "on" else "off"});
    }
    const want_calls_only = Session.load(&session.calls_only) != 0;
    if (want_calls_only != calls_only) {
        calls_only = want_calls_only;
        if (focus) |f| wantFlush(f.sym.start, f.sym.end);
        publishFlush();
    }
    pollReplacement();
    Session.store(&session.replace_calls, counterTotal(replacement_slot));
    syncFocus();
}

// ---- instrumentation ----

/// What a block gets, decided by eventAnalysis and handed to
/// eventAppInstruction through drmgr's user data (as an integer).
const Plan = packed struct(u64) {
    counted: bool = false,
    /// with dataflow on: record data (see insertDataRecords); `entry`: it starts the function
    dataflow: bool = false,
    entry: bool = false,
    /// counter slot of the block
    bb_slot: u29 = 0,
    /// counter slot + 1 of its closing conditional branch's taken count, or 0
    branch_slot: u32 = 0,
};

fn eventAnalysis(drcontext: ?*anyopaque, tag: ?*anyopaque, bb: ?*c.instrlist_t, for_trace: u8, translating: u8, user_data: [*c]?*anyopaque) callconv(.c) c.dr_emit_flags_t {
    const start: u64 = @intFromPtr(tag);
    var plan: Plan = .{};
    {
        lock.lock();
        defer lock.unlock();
        // DynamoRIO rebuilds a block to translate a thread's state (e.g. while
        // flushing) and the rebuilt code must match what's in the code cache,
        // even if the focus changed since: replay the decision made back then.
        var decision: Decision = .{};
        const key = (start << 1) | @intFromBool(for_trace != 0);
        if (translating != 0 and decisions.get(key) != null) {
            decision = decisions.get(key).?;
        } else {
            // (calls_only: just the entry, which counts calls)
            if (focus) |f| decision.counted = start >= f.sym.start and start < f.sym.end and (!calls_only or start == f.sym.start);
            if (decision.counted) {
                decision.func_start = focus.?.sym.start;
                const last = c.instrlist_last_app(bb);
                decision.dataflow = dataflow;
                decision.entry = start == decision.func_start;
                // (data records use drreg, which a branch counter's jump around its increment upsets)
                decision.count_branch = !dataflow and last != null and countableBranch(last) and
                    counted_branches.contains(@intFromPtr(c.instr_get_app_pc(last)));
            }
            decisions.put(gpa, key, decision) catch {};
        }
        if (decision.counted) {
            if (bbCounter(drcontext, bb, start, decision.func_start)) |slot| {
                plan = .{ .counted = true, .dataflow = decision.dataflow, .entry = decision.entry, .bb_slot = @intCast(slot) };
                if (decision.count_branch) {
                    const last = c.instrlist_last_app(bb);
                    if (branchCounter(@intFromPtr(c.instr_get_app_pc(last)), decision.func_start)) |bs| plan.branch_slot = bs + 1;
                }
            }
        }
    }
    user_data.* = @ptrFromInt(@as(u64, @bitCast(plan)));
    return c.DR_EMIT_DEFAULT;
}

/// A jcc (not jecxz/loop, which test rcx, not flags).
fn countableBranch(instr: ?*c.instr_t) bool {
    const op = c.instr_get_opcode(instr);
    return (op >= c.OP_jo and op <= c.OP_jnle) or (op >= c.OP_jo_short and op <= c.OP_jnle_short);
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
    _ = .{ tag, for_trace, translating };
    const plan: Plan = @bitCast(@as(u64, @intFromPtr(user_data)));
    if (!plan.counted) return c.DR_EMIT_DEFAULT;

    // Instrumented blocks keep their translation tables (DR_EMIT_STORE_TRANSLATIONS
    // below and in eventTrace), so relocating a thread, e.g. while flushing,
    // doesn't need to rebuild and re-walk them (which trips over drreg's spills
    // inside traces). Our inserted code has no translation, which makes
    // DynamoRIO treat it as not-a-safe-spot and wait for the thread to leave it.

    if (c.drmgr_is_first_instr(drcontext, inst) != 0) {
        if (plan.branch_slot != 0) {
            // keep drreg out of blocks with a branch counter (see insertTakenCounter)
            insertSavedRegs(drcontext, bb, inst, .save);
            insertIncrement(drcontext, bb, inst, plan.bb_slot);
            insertSavedRegs(drcontext, bb, inst, .restore);
        } else {
            // `add qword [<this thread's counters> + 8*slot], 1`
            var reg: c.reg_id_t = 0;
            if (c.drreg_reserve_aflags(drcontext, bb, inst) != c.DRREG_SUCCESS or
                c.drreg_reserve_register(drcontext, bb, inst, null, &reg) != c.DRREG_SUCCESS)
            {
                fail("couldn't reserve registers to instrument block at 0x{x}", .{@intFromPtr(tag)});
            }
            c.dr_insert_read_raw_tls(drcontext, bb, inst, tls_seg, tls_offs, reg);
            const mem = c.opnd_create_base_disp(reg, c.DR_REG_NULL, 0, @intCast(@as(u64, plan.bb_slot) * 8), c.OPSZ_8);
            c.instrlist_meta_preinsert(bb, inst, c.instr_create_1dst_2src(drcontext, c.OP_add, mem, c.opnd_create_immed_int(1, c.OPSZ_1), mem));
            _ = c.drreg_unreserve_register(drcontext, bb, inst, reg);
            _ = c.drreg_unreserve_aflags(drcontext, bb, inst);
        }
    }

    if (plan.dataflow and c.instr_is_app(inst) != 0) insertDataRecords(drcontext, bb, inst, plan.entry and c.drmgr_is_first_instr(drcontext, inst) != 0);
    if (plan.branch_slot != 0 and inst == c.instrlist_last_app(bb)) insertTakenCounter(drcontext, bb, inst, plan.branch_slot - 1);
    return c.DR_EMIT_STORE_TRANSLATIONS;
}

/// Count how often the jcc `where` is taken: a meta copy of it jumps to a
/// flags-free increment (load, lea +1, store), so it sees the same flags as
/// the app's jcc and leaves them alone. (In a trace DynamoRIO may invert the
/// app's jcc afterwards; the copy keeps counting the original direction.)
///
/// Blocks with a branch counter don't use drreg at all (their block counter
/// is the same flags-free increment): drreg restores registers and flags
/// lazily and assumes linear control flow, and the jump around the increment
/// broke that (an app register kept a counter pointer, and a loop ran
/// forever). The two registers used are saved and restored by hand instead,
/// in TLS slots of our own, so every register and the flags are left exactly
/// as they were.
///
///       mov [tls a], r10; mov [tls b], r11
///       jcc taken
///       jmp done
///   taken:
///       r10 = this thread's counters
///       mov r11, [r10 + 8*slot]; lea r11, [r11 + 1]; mov [r10 + 8*slot], r11
///   done:
///       mov r10, [tls a]; mov r11, [tls b]
///       jcc <app target>
fn insertTakenCounter(dc: ?*anyopaque, bb: ?*c.instrlist_t, where: ?*c.instr_t, slot: u32) void {
    var op = c.instr_get_opcode(where);
    if (op >= c.OP_jo_short and op <= c.OP_jnle_short) op = op - c.OP_jo_short + c.OP_jo;
    const taken = c.instr_create_0dst_0src(dc, c.OP_LABEL);
    const done = c.instr_create_0dst_0src(dc, c.OP_LABEL);
    insertSavedRegs(dc, bb, where, .save);
    c.instrlist_meta_preinsert(bb, where, c.instr_create_0dst_1src(dc, op, c.opnd_create_instr(taken)));
    c.instrlist_meta_preinsert(bb, where, c.instr_create_0dst_1src(dc, c.OP_jmp, c.opnd_create_instr(done)));
    c.instrlist_meta_preinsert(bb, where, taken);
    insertIncrement(dc, bb, where, slot);
    c.instrlist_meta_preinsert(bb, where, done);
    insertSavedRegs(dc, bb, where, .restore);
}

/// Save or restore r10 and r11 in our own TLS slots.
fn insertSavedRegs(dc: ?*anyopaque, bb: ?*c.instrlist_t, where: ?*c.instr_t, what: enum { save, restore }) void {
    for ([_]c.reg_id_t{ c.DR_REG_R10, c.DR_REG_R11 }, [_]c.uint{ tls_branch_a, tls_branch_b }) |reg, offs| {
        const slot = c.opnd_create_far_base_disp(tls_seg, c.DR_REG_NULL, c.DR_REG_NULL, 0, @intCast(tls_offs + offs), c.OPSZ_8);
        const r = c.opnd_create_reg(reg);
        c.instrlist_meta_preinsert(bb, where, switch (what) {
            .save => c.instr_create_1dst_1src(dc, c.OP_mov_st, slot, r),
            .restore => c.instr_create_1dst_1src(dc, c.OP_mov_ld, r, slot),
        });
    }
}

/// counters[slot] += 1, without touching the flags; clobbers r10 and r11.
fn insertIncrement(dc: ?*anyopaque, bb: ?*c.instrlist_t, where: ?*c.instr_t, slot: u32) void {
    const r11 = c.opnd_create_reg(c.DR_REG_R11);
    const mem = c.opnd_create_base_disp(c.DR_REG_R10, c.DR_REG_NULL, 0, @intCast(@as(u64, slot) * 8), c.OPSZ_8);
    c.dr_insert_read_raw_tls(dc, bb, where, tls_seg, tls_offs, c.DR_REG_R10);
    c.instrlist_meta_preinsert(bb, where, c.instr_create_1dst_1src(dc, c.OP_mov_ld, r11, mem));
    c.instrlist_meta_preinsert(bb, where, c.instr_create_1dst_1src(dc, c.OP_lea, r11, c.opnd_create_base_disp(c.DR_REG_R11, c.DR_REG_NULL, 0, 1, c.OPSZ_lea)));
    c.instrlist_meta_preinsert(bb, where, c.instr_create_1dst_1src(dc, c.OP_mov_st, mem, r11));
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

/// A conditional branch of a focused function.
const BrRec = struct {
    addr: u64,
    counter: u32,
    published: u32 = none,
};
/// branch address → record
var br_recs: std.AutoHashMapUnmanaged(u64, *BrRec) = .empty;
/// function start → its branches
var func_brs: std.AutoHashMapUnmanaged(u64, std.ArrayList(*BrRec)) = .empty;

/// The counter slot for the taken count of the jcc at `addr`. Caller holds `lock`.
fn branchCounter(addr: u64, func_start: u64) ?u32 {
    if (br_recs.get(addr)) |rec| return rec.counter;
    if (n_counters == max_counters) return null;
    const rec = gpa.create(BrRec) catch return null;
    rec.* = .{ .addr = addr, .counter = n_counters };
    br_recs.put(gpa, addr, rec) catch return null;
    const gop = func_brs.getOrPut(gpa, func_start) catch return null;
    if (!gop.found_existing) gop.value_ptr.* = .empty;
    gop.value_ptr.append(gpa, rec) catch return null;
    n_counters += 1;
    return rec.counter;
}

// ---------------------------------------------------------------------------
// dataflow: the values and addresses focused code works on (opt-in)
//
// With dataflow on, focused blocks also record, inline, (site, value) pairs
// into a per-thread ring: argument registers at function entry, divisors, and
// the addresses of loads and stores (not stack ones). The client thread reads
// the newest records of each ring every round, so it sees a sample of them,
// and keeps per site a histogram of values, or of the strides between one
// thread's consecutive accesses, and the cache lines touched.

const ring_entries = 1 << 15; // power of two
const ring_header = 64; // the write cursor (a record count), then padding
const ring_bytes = ring_header + ring_entries * 16;

const DataRing = struct {
    mem: [*]u8,
    /// records consumed so far
    read: u64 = 0,
    /// site → the last address this thread accessed there
    prev: std.AutoHashMapUnmanaged(u32, u64) = .empty,

    fn cursor(r: *const DataRing) u64 {
        return @atomicLoad(u64, @as(*const u64, @ptrCast(@alignCast(r.mem))), .monotonic);
    }

    fn entry(r: *const DataRing, i: u64) struct { site: u32, value: u64 } {
        const p = r.mem + ring_header + (i & (ring_entries - 1)) * 16;
        return .{ .site = @as(*const u32, @ptrCast(@alignCast(p))).*, .value = @as(*const u64, @ptrCast(@alignCast(p + 8))).* };
    }
};
/// rings of live threads (under `lock`)
var data_rings: std.ArrayList(*DataRing) = .empty;
/// whether only the focused function's entry is counted (see Session.calls_only; under `lock`)
var calls_only: bool = false;
/// whether focused code records data (under `lock`)
var dataflow: bool = false;

const SiteRec = struct {
    id: u32,
    kind: shm.SiteKind,
    /// access size, or argument number
    arg: u8,
    events: u64 = 0,
    /// value or stride → times seen
    values: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    lines: std.AutoHashMapUnmanaged(u64, void) = .empty,
    lines_capped: bool = false,
    min_addr: u64 = std.math.maxInt(u64),
    max_addr: u64 = 0,
    dirty: bool = false,
};
/// (addr, kind, arg) → site; by id (under `lock`)
var site_index: std.AutoHashMapUnmanaged(struct { u64, shm.SiteKind, u8 }, *SiteRec) = .empty;
var site_recs: std.ArrayList(*SiteRec) = .empty;

/// The site for a record of `kind` at `addr`, published. Takes `lock`.
fn siteFor(addr: u64, kind: shm.SiteKind, arg: u8) ?u32 {
    lock.lock();
    defer lock.unlock();
    if (site_index.get(.{ addr, kind, arg })) |r| return r.id;
    const id = session.n_sites;
    if (id >= shm.max_sites) return null;
    const m = moduleFor(addr) orelse return null;
    const func = publishFunc(m, m.codeSym(addr));
    if (func == none) return null;
    const rec = gpa.create(SiteRec) catch return null;
    rec.* = .{ .id = id, .kind = kind, .arg = arg };
    site_index.put(gpa, .{ addr, kind, arg }, rec) catch {
        gpa.destroy(rec);
        return null;
    };
    site_recs.append(gpa, rec) catch {};
    session.sites[id] = std.mem.zeroInit(shm.Site, .{ .addr = addr, .func = func, .kind = kind, .arg = arg });
    Session.store(&session.n_sites, id + 1);
    return id;
}

/// Client thread: take in the newest records of every thread. Caller holds `lock`.
fn consumeDataRings() void {
    for (data_rings.items) |dring| {
        const end = dring.cursor();
        var start = dring.read;
        // only the newer half: the oldest slots may be getting overwritten
        if (end -% start > ring_entries / 2) {
            start = end - ring_entries / 2;
            dring.prev.clearRetainingCapacity(); // strides across the gap would be wrong
        }
        var i = start;
        while (i < end) : (i += 1) {
            const e = dring.entry(i);
            if (e.site >= site_recs.items.len) continue;
            const rec = site_recs.items[e.site];
            rec.events += 1;
            rec.dirty = true;
            switch (rec.kind) {
                .arg, .divisor => {
                    const v = if (rec.kind == .divisor and rec.arg < 8) e.value & ((@as(u64, 1) << @intCast(rec.arg * 8)) - 1) else e.value;
                    countValue(rec, v);
                },
                .load, .store => {
                    const gop = dring.prev.getOrPut(gpa, e.site) catch continue;
                    if (gop.found_existing) countValue(rec, e.value -% gop.value_ptr.*);
                    gop.value_ptr.* = e.value;
                    rec.min_addr = @min(rec.min_addr, e.value);
                    rec.max_addr = @max(rec.max_addr, e.value);
                    if (rec.lines.count() < shm.Site.lines_cap) {
                        rec.lines.put(gpa, e.value >> 6, {}) catch {};
                    } else if (!rec.lines.contains(e.value >> 6)) {
                        rec.lines_capped = true;
                    }
                },
            }
        }
        dring.read = end;
    }
}

fn freeRing(r: *DataRing) void {
    r.prev.deinit(gpa);
    _ = c.dr_raw_mem_free(r.mem, ring_bytes);
    gpa.destroy(r);
}

fn countValue(rec: *SiteRec, v: u64) void {
    if (rec.values.getPtr(v)) |n| {
        n.* += 1;
    } else if (rec.values.count() < shm.Site.distinct_cap) {
        rec.values.put(gpa, v, 1) catch {};
    }
}

/// Copy changed sites out to the session. Caller holds `lock`.
fn publishSites() void {
    for (site_recs.items) |rec| {
        if (!rec.dirty) continue;
        rec.dirty = false;
        const s = &session.sites[rec.id];
        var top: [shm.top_k]struct { v: u64, n: u64 } = @splat(.{ .v = 0, .n = 0 });
        var it = rec.values.iterator();
        while (it.next()) |kv| {
            const n = kv.value_ptr.*;
            if (n <= top[top.len - 1].n) continue;
            var j = top.len - 1;
            while (j > 0 and top[j - 1].n < n) : (j -= 1) top[j] = top[j - 1];
            top[j] = .{ .v = kv.key_ptr.*, .n = n };
        }
        for (top, 0..) |t, j| {
            Session.store(&s.values[j], t.v);
            Session.store(&s.counts[j], t.n);
        }
        Session.store(&s.distinct, @intCast(rec.values.count()));
        Session.store(&s.lines, rec.lines.count());
        Session.store(&s.lines_capped, @intFromBool(rec.lines_capped));
        Session.store(&s.min_addr, if (rec.max_addr == 0) 0 else rec.min_addr);
        Session.store(&s.max_addr, rec.max_addr);
        Session.store(&s.events, rec.events);
    }
}

const gprs = [_]c.reg_id_t{
    c.DR_REG_RAX, c.DR_REG_RBX, c.DR_REG_RCX, c.DR_REG_RDX, c.DR_REG_RSI, c.DR_REG_RDI, c.DR_REG_RBP, c.DR_REG_RSP,
    c.DR_REG_R8,  c.DR_REG_R9,  c.DR_REG_R10, c.DR_REG_R11, c.DR_REG_R12, c.DR_REG_R13, c.DR_REG_R14, c.DR_REG_R15,
};
const arg_regs = [_]c.reg_id_t{ c.DR_REG_RDI, c.DR_REG_RSI, c.DR_REG_RDX, c.DR_REG_RCX, c.DR_REG_R8, c.DR_REG_R9 };

/// Insert the data records of the app instruction `inst` (see the top of this
/// section); `entry`: it starts a function.
fn insertDataRecords(dc: ?*anyopaque, bb: ?*c.instrlist_t, inst: ?*c.instr_t, entry: bool) void {
    const pc: u64 = @intFromPtr(c.instr_get_app_pc(inst));
    if (entry) for (arg_regs, 0..) |r, i| {
        if (!readsBeforeWrite(pc, r)) continue; // probably not an argument
        if (siteFor(pc, .arg, @intCast(i))) |site| insertRecord(dc, bb, inst, site, .{ .reg = r }, tls_arg_ring);
    };
    const op = c.instr_get_opcode(inst);
    if (op == c.OP_lea or c.instr_is_nop(inst) != 0 or (op >= c.OP_prefetchnta and op <= c.OP_prefetcht2)) return;
    if (op == c.OP_div or op == c.OP_idiv) {
        const d = c.instr_get_src(inst, 0);
        const size: u8 = @intCast(c.opnd_size_in_bytes(c.opnd_get_size(d)));
        if (siteFor(pc, .divisor, size)) |site| {
            if (c.opnd_is_reg(d) != 0) {
                insertRecord(dc, bb, inst, site, .{ .reg = c.reg_to_pointer_sized(c.opnd_get_reg(d)) }, tls_ring);
            } else if (c.opnd_is_memory_reference(d) != 0) {
                insertRecord(dc, bb, inst, site, .{ .load = d }, tls_ring);
            }
        }
    }
    for (0..2) |dir| {
        const n: usize = @intCast(if (dir == 0) c.instr_num_srcs(inst) else c.instr_num_dsts(inst));
        for (0..n) |i| {
            const o = if (dir == 0) c.instr_get_src(inst, @intCast(i)) else c.instr_get_dst(inst, @intCast(i));
            if (c.opnd_is_memory_reference(o) == 0) continue;
            if (c.opnd_is_base_disp(o) != 0) {
                const base = c.opnd_get_base(o);
                if (base == c.DR_REG_RSP or base == c.DR_REG_RBP or base == c.DR_REG_ESP or base == c.DR_REG_EBP) continue; // the stack
            }
            const size: u8 = @intCast(@min(c.opnd_size_in_bytes(c.opnd_get_size(o)), 255));
            if (siteFor(pc, if (dir == 0) .load else .store, size)) |site| insertRecord(dc, bb, inst, site, .{ .addr = o }, tls_ring);
        }
    }
}

/// Whether the function starting at `start` reads `reg` before writing it:
/// whether it takes that argument. A linear scan of its first instructions
/// (branches aren't followed), counting `xor r, r` and the like as writes.
fn readsBeforeWrite(start: u64, reg: c.reg_id_t) bool {
    const dc = global_dcontext;
    const instr = c.instr_create(dc) orelse return true;
    defer c.instr_destroy(dc, instr);
    var pc = start;
    for (0..64) |_| {
        c.instr_reset(dc, instr);
        const next = c.decode(dc, @ptrFromInt(pc), instr) orelse return false;
        const op = c.instr_get_opcode(instr);
        const zeroing = (op == c.OP_xor or op == c.OP_sub or op == c.OP_pxor or op == c.OP_xorps) and
            c.instr_num_srcs(instr) >= 2 and c.opnd_same(c.instr_get_src(instr, 0), c.instr_get_src(instr, 1)) != 0;
        if (!zeroing and c.instr_reads_from_reg(instr, reg, c.DR_QUERY_DEFAULT) != 0) return true;
        if (c.instr_writes_to_reg(instr, reg, c.DR_QUERY_DEFAULT) != 0) return false;
        if (c.instr_is_return(instr) != 0) return false;
        pc = @intFromPtr(next);
    }
    return false;
}

const RecordValue = union(enum) {
    /// an app register's value
    reg: c.reg_id_t,
    /// the address of a memory operand
    addr: c.opnd_t,
    /// the value at a memory operand
    load: c.opnd_t,
};

/// Append (site, value) to this thread's ring, before `where`:
///
///       rv = value
///       rp = this thread's ring; rc = [rp] & (entries - 1); rc <<= 4
///       mov [rp + rc + header + 8], rv; mov dword [rp + rc + header], site
///       add qword [rp], 1
///
/// Straight-line code, so drreg manages the registers and flags; none of the
/// registers `where` uses are taken, so they keep their app values.
/// `ring_offs`: which ring (see tls_arg_ring).
fn insertRecord(dc: ?*anyopaque, bb: ?*c.instrlist_t, where: ?*c.instr_t, site: u32, value: RecordValue, ring_offs: c.uint) void {
    // Registers an earlier record in this block borrowed may still hold scratch
    // values (drreg restores lazily): put the app's values back first.
    _ = c.drreg_restore_all(dc, bb, where);
    var allowed: c.drvector_t = undefined;
    if (c.drreg_init_and_fill_vector(&allowed, 1) != c.DRREG_SUCCESS) return;
    defer _ = c.drvector_delete(&allowed);
    for (gprs) |r| if (c.instr_uses_reg(where, r) != 0) {
        _ = c.drreg_set_vector_entry(&allowed, r, 0);
    };
    if (value == .reg) _ = c.drreg_set_vector_entry(&allowed, value.reg, 0);

    var rv: c.reg_id_t = 0;
    var rp: c.reg_id_t = 0;
    var rc: c.reg_id_t = 0;
    if (c.drreg_reserve_register(dc, bb, where, &allowed, &rv) != c.DRREG_SUCCESS or
        c.drreg_reserve_register(dc, bb, where, &allowed, &rp) != c.DRREG_SUCCESS or
        c.drreg_reserve_register(dc, bb, where, &allowed, &rc) != c.DRREG_SUCCESS or
        c.drreg_reserve_aflags(dc, bb, where) != c.DRREG_SUCCESS)
    {
        fail("couldn't reserve registers for a data record", .{});
    }
    const ins = struct {
        fn f(l: ?*c.instrlist_t, w: ?*c.instr_t, i: ?*c.instr_t) void {
            c.instrlist_meta_preinsert(l, w, i);
        }
    }.f;
    switch (value) {
        .reg => |r| _ = c.drreg_get_app_value(dc, bb, where, r, rv),
        .addr, .load => |m| {
            var swap: c.reg_id_t = c.DR_REG_NULL;
            _ = c.drreg_restore_app_values(dc, bb, where, m, &swap);
            _ = c.drutil_insert_get_mem_addr(dc, bb, where, m, rv, rc);
            if (value == .load) {
                const size = c.opnd_size_in_bytes(c.opnd_get_size(m));
                const at = c.opnd_create_base_disp(rv, c.DR_REG_NULL, 0, 0, c.opnd_get_size(m));
                ins(bb, where, switch (size) {
                    8 => c.instr_create_1dst_1src(dc, c.OP_mov_ld, c.opnd_create_reg(rv), at),
                    4 => c.instr_create_1dst_1src(dc, c.OP_mov_ld, c.opnd_create_reg(c.reg_resize_to_opsz(rv, c.OPSZ_4)), at),
                    else => c.instr_create_1dst_1src(dc, c.OP_movzx, c.opnd_create_reg(c.reg_resize_to_opsz(rv, c.OPSZ_4)), at),
                });
            }
        },
    }
    c.dr_insert_read_raw_tls(dc, bb, where, tls_seg, tls_offs + ring_offs, rp);
    ins(bb, where, c.instr_create_1dst_1src(dc, c.OP_mov_ld, c.opnd_create_reg(rc), c.opnd_create_base_disp(rp, c.DR_REG_NULL, 0, 0, c.OPSZ_8)));
    ins(bb, where, c.instr_create_1dst_2src(dc, c.OP_and, c.opnd_create_reg(rc), c.opnd_create_immed_int(ring_entries - 1, c.OPSZ_4), c.opnd_create_reg(rc)));
    ins(bb, where, c.instr_create_1dst_2src(dc, c.OP_shl, c.opnd_create_reg(rc), c.opnd_create_immed_int(4, c.OPSZ_1), c.opnd_create_reg(rc)));
    ins(bb, where, c.instr_create_1dst_1src(dc, c.OP_mov_st, c.opnd_create_base_disp(rp, rc, 1, ring_header + 8, c.OPSZ_8), c.opnd_create_reg(rv)));
    ins(bb, where, c.instr_create_1dst_1src(dc, c.OP_mov_st, c.opnd_create_base_disp(rp, rc, 1, ring_header, c.OPSZ_4), c.opnd_create_immed_int(@intCast(site), c.OPSZ_4)));
    const cur = c.opnd_create_base_disp(rp, c.DR_REG_NULL, 0, 0, c.OPSZ_8);
    ins(bb, where, c.instr_create_1dst_2src(dc, c.OP_add, cur, c.opnd_create_immed_int(1, c.OPSZ_1), cur));
    _ = c.drreg_unreserve_aflags(dc, bb, where);
    _ = c.drreg_unreserve_register(dc, bb, where, rc);
    _ = c.drreg_unreserve_register(dc, bb, where, rp);
    _ = c.drreg_unreserve_register(dc, bb, where, rv);
}

// ---------------------------------------------------------------------------
// replacement: live A/B of a new version of the focused function
//
// A viewer names a shared library and a function in it; with the
// replacement on, calls of the focused function go to that instead
// (drwrap_replace_native: the library is loaded by DynamoRIO's private
// loader and runs natively, as client code), so the viewer can compare
// calls per second either way while the program keeps running.
//
// drwrap requires a native replacement to call drwrap_replace_native_fini()
// before it returns, so calls go through bx_replacement_shim (src/c/shim.S), which also counts
// them. The shim forwards register arguments only: the replacement must not
// take arguments on the stack (more than 6 integer or 8 float ones).

var aux_lib: ?*anyopaque = null; // client thread only
/// the replacement function, once loaded
var replacement_fn: usize = 0;
/// the function replaced (absolute start), or 0
var replaced_start: u64 = 0;
var last_replace_seq: u32 = 0;

/// Called by bx_replacement_shim before the replacement: counts the call and
/// returns the function to call.
export fn bxReplacementEnter() callconv(.c) usize {
    // this thread's counter array (see eventThreadInit), no atomics: hot functions get swapped
    const base: [*]u8 = @ptrCast(c.dr_get_dr_segment_base(tls_seg) orelse return @atomicLoad(usize, &replacement_fn, .acquire));
    const arr: [*]u64 = @ptrFromInt(@as(*const usize, @ptrCast(@alignCast(base + tls_offs))).*);
    arr[replacement_slot] += 1;
    return @atomicLoad(usize, &replacement_fn, .acquire);
}

/// Called by bx_replacement_shim after the replacement.
export fn bxReplacementExit() callconv(.c) void {
    _ = c.drwrap_replace_native_fini(c.dr_get_current_drcontext());
}

/// Entered instead of the replaced function (src/c/shim.S)
extern fn bx_replacement_shim() callconv(.c) void;

fn replaceError(comptime fmt: []const u8, args: anytype) void {
    var buf: [shm.name_len]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, fmt, args) catch &buf;
    shm.setCstr(&session.replace_error, msg);
    Session.store(&session.replace_loaded, 0);
    log("bx: replacement: {s}\n", .{msg});
}

/// Client thread, caller holds `lock`: handle replacement requests.
fn pollReplacement() void {
    const seq = Session.load(&session.replace_seq);
    if (seq != last_replace_seq) {
        last_replace_seq = seq;
        setReplacement(false);
        @atomicStore(usize, &replacement_fn, 0, .release);
        if (aux_lib) |lib| _ = c.dr_unload_aux_library(lib);
        aux_lib = null;
        const path = shm.cstr(&session.replace_lib);
        const name = shm.cstr(&session.replace_symbol);
        var path_z: [shm.path_len + 1]u8 = undefined;
        var name_z: [shm.name_len + 1]u8 = undefined;
        @memcpy(path_z[0..path.len], path);
        path_z[path.len] = 0;
        @memcpy(name_z[0..name.len], name);
        name_z[name.len] = 0;
        if (c.dr_load_aux_library(&path_z, null, null)) |lib| {
            aux_lib = lib;
            if (c.dr_lookup_aux_library_routine(lib, &name_z)) |f| {
                @atomicStore(usize, &replacement_fn, @intFromPtr(f), .release);
                Session.store(&session.replace_loaded, 1);
                session.replace_error[0] = 0;
                log("bx: replacement {s} from {s} loaded\n", .{ name, path });
            } else replaceError("no function '{s}' in {s}", .{ name, path });
        } else replaceError("couldn't load {s}", .{path});
        Session.store(&session.replace_ack, seq);
    }
    setReplacement(Session.load(&session.replace_on) != 0);
}

/// Route the focused function's calls to the replacement, or back.
/// Client thread, caller holds `lock`.
fn setReplacement(on: bool) void {
    const want: u64 = if (on and @atomicLoad(usize, &replacement_fn, .acquire) != 0) blk: {
        const f = focus orelse break :blk 0;
        if (f.sym.real != null) break :blk 0; // inlined code has no entry to replace
        break :blk f.sym.start;
    } else 0;
    if (want == replaced_start) return;
    if (replaced_start != 0) {
        _ = c.drwrap_replace_native(@ptrFromInt(replaced_start), null, 1, 0, null, 1);
        wantFlush(replaced_start, replaced_start + 1);
    }
    replaced_start = 0;
    Session.store(&session.replace_active, 0);
    if (want != 0) {
        if (c.drwrap_replace_native(@ptrFromInt(want), @ptrCast(@constCast(&bx_replacement_shim)), 1, 0, null, 1) != 0) {
            replaced_start = want;
            wantFlush(want, want + 1);
            Session.store(&session.replace_active, focus.?.func + 1);
        } else replaceError("drwrap couldn't replace it", .{});
    }
    publishFlush();
}

// ---------------------------------------------------------------------------
// client thread

var exiting: u32 = 0;
/// set by the client thread once it has stopped touching shared state
var parked: u32 = 0;

fn clientThread(_: ?*anyopaque) callconv(.c) void {
    var dropped: u64 = 0;
    while (@atomicLoad(u32, &exiting, .acquire) == 0) {
        // `bx stop`, when its SIGTERM didn't take: DynamoRIO 11.3 can leave a
        // signal pending forever on a thread that was blocked in a syscall
        // (e.g. pthread_join) while a flush suspended it
        const exit_sig = Session.load(&session.exit_request);
        if (exit_sig != 0) {
            log("bx: exiting on request (signal {d})\n", .{exit_sig});
            // eventExit runs on this thread now: don't make it wait for us
            @atomicStore(u32, &parked, 1, .release);
            // bits 8-15 name a signal to die of, as if killed by it
            c.dr_exit_process(@intCast((exit_sig & 0xff) << 8));
        }
        var n: usize = 0;
        while (ring.pop(&dropped)) |s| : (n += 1) {
            attributeSample(&s);
            if (n > 50_000) break; // keep servicing focus requests under load
        }
        Session.store(&session.dropped_samples, dropped);
        resolveStackTops();
        {
            lock.lock();
            defer lock.unlock();
            consumeDataRings();
            publishSites();
        }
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
    // Stop sampling first: a SIGPROF arriving once DynamoRIO stops handling
    // signals would kill the process (exit status 155).
    _ = c.dr_set_itimer(c.ITIMER_PROF, 0, null);
    @atomicStore(u32, &exiting, 1, .release);
    var waited: u32 = 0;
    while (@atomicLoad(u32, &parked, .acquire) == 0 and waited < 5000) : (waited += 5) c.dr_sleep(5);
    // last few samples and counts
    var dropped: u64 = 0;
    while (ring.pop(&dropped)) |s| attributeSample(&s);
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
    c.drutil_exit();
    c.drwrap_exit();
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
        var gaps = m.gaps.valueIterator();
        while (gaps.next()) |g| {
            gpa.free(g.*.name);
            gpa.destroy(g.*);
        }
        m.gaps.deinit(gpa);
        m.inl.deinit(gpa);
        gpa.destroy(m);
    }
    modules.deinit(gpa);
    published_funcs.deinit(gpa);
    var isyms = inline_syms.valueIterator();
    while (isyms.next()) |s| {
        gpa.free(s.*.name);
        gpa.destroy(s.*);
    }
    inline_syms.deinit(gpa);
    var skeys = stack_index.keyIterator();
    while (skeys.next()) |k| gpa.free(k.*);
    stack_index.deinit(gpa);
    var keys = file_index.keyIterator();
    while (keys.next()) |k| gpa.free(k.*);
    file_index.deinit(gpa);
    decisions.deinit(gpa);
    counted_branches.deinit(gpa);
    var recs = bb_recs.valueIterator();
    while (recs.next()) |r| gpa.destroy(r.*);
    bb_recs.deinit(gpa);
    var brs = br_recs.valueIterator();
    while (brs.next()) |r| gpa.destroy(r.*);
    br_recs.deinit(gpa);
    var blists = func_brs.valueIterator();
    while (blists.next()) |l| l.deinit(gpa);
    func_brs.deinit(gpa);
    var lists = func_bbs.valueIterator();
    while (lists.next()) |l| l.deinit(gpa);
    func_bbs.deinit(gpa);
    for (thread_counters.items) |arr| _ = c.dr_raw_mem_free(arr, counters_size);
    thread_counters.deinit(gpa);
    for (thread_infos.items) |t| gpa.destroy(t);
    thread_infos.deinit(gpa);
    for (data_rings.items) |r| freeRing(r);
    data_rings.deinit(gpa);
    for (site_recs.items) |r| {
        r.values.deinit(gpa);
        r.lines.deinit(gpa);
        gpa.destroy(r);
    }
    site_recs.deinit(gpa);
    site_index.deinit(gpa);
    _ = c.dr_raw_mem_free(retired_counters, counters_size);
    _ = c.dr_raw_tls_cfree(tls_offs, n_tls_slots);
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
    if (c.dr_raw_tls_calloc(&tls_seg, &tls_offs, n_tls_slots, 0) == 0) fail("couldn't allocate a TLS slot", .{});
    retired_counters = allocCounters();
    if (c.drx_init() == 0) fail("drx_init failed", .{});
    if (c.drsym_init(0) != c.DRSYM_SUCCESS) fail("drsym_init failed", .{});
    if (c.drutil_init() == 0) fail("drutil_init failed", .{});
    if (c.drwrap_init() == 0) fail("drwrap_init failed", .{});
    c.dr_track_where_am_i();
    c.disassemble_set_syntax(c.DR_DISASM_INTEL);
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
    c.dr_register_signal_event(eventSignal);
    c.dr_register_filter_syscall_event(eventFilterSyscall);
    if (c.drmgr_register_pre_syscall_event(eventPreSyscall) == 0) fail("failed to register pre-syscall event", .{});
    if (c.drmgr_register_thread_init_event(eventThreadInit) == 0) fail("failed to register thread init event", .{});
    if (c.drmgr_register_thread_exit_event(eventThreadExit) == 0) fail("failed to register thread exit event", .{});
    if (c.drmgr_register_bb_instrumentation_event(eventAnalysis, eventAppInstruction, null) == 0) fail("failed to register bb instrumentation event", .{});
    if (c.dr_create_client_thread(clientThread, null) == 0) fail("couldn't create the client thread", .{});

    log("bx: sampling every {}ms of CPU time; session /dev/shm/bx.{} (view with bxtop)\n", .{ sample_ms, pid });
}
