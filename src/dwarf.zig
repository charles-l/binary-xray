//! Just enough ELF and DWARF (versions 2 to 5) to find inlined functions:
//! which address ranges of a binary are code inlined from which function,
//! how inlined calls nest, and where each was called from.
//!
//! Symbol tables and line tables come from DynamoRIO's drsyms; it has no
//! notion of inlining, so optimized code would otherwise be charged entirely
//! to the function it was inlined into.
const std = @import("std");
const Allocator = std.mem.Allocator;

pub const none: u32 = std.math.maxInt(u32);

pub const Error = error{ InvalidDebugInfo, OutOfMemory };

fn bad() error{InvalidDebugInfo} {
    return error.InvalidDebugInfo;
}

// ---------------------------------------------------------------------------
// ELF

pub const Elf = struct {
    bytes: []const u8,
    /// lowest PT_LOAD address, page aligned: runtime address = link address - load_base + module base
    load_base: u64,
    shoff: u64,
    shnum: u16,
    shstr: []const u8,

    pub fn parse(bytes: []const u8) error{InvalidDebugInfo}!Elf {
        if (bytes.len < 64 or !std.mem.eql(u8, bytes[0..4], "\x7fELF")) return bad();
        if (bytes[4] != 2 or bytes[5] != 1) return bad(); // 64-bit little endian only
        const phoff = try rd(u64, bytes, 0x20);
        const shoff = try rd(u64, bytes, 0x28);
        const phentsize = try rd(u16, bytes, 0x36);
        const phnum = try rd(u16, bytes, 0x38);
        const shentsize = try rd(u16, bytes, 0x3a);
        const shnum = try rd(u16, bytes, 0x3c);
        const shstrndx = try rd(u16, bytes, 0x3e);
        if (shnum > 0 and shentsize != 64) return bad();

        var load_base: u64 = std.math.maxInt(u64);
        for (0..phnum) |i| {
            const ph = phoff + i * phentsize;
            if (try rd(u32, bytes, ph) != 1) continue; // PT_LOAD
            load_base = @min(load_base, try rd(u64, bytes, ph + 16));
        }
        if (load_base == std.math.maxInt(u64)) load_base = 0;

        var e: Elf = .{ .bytes = bytes, .load_base = load_base & ~@as(u64, 0xfff), .shoff = shoff, .shnum = shnum, .shstr = "" };
        if (shstrndx < shnum) e.shstr = e.sectionData(shstrndx) orelse "";
        return e;
    }

    fn sectionData(e: Elf, i: usize) ?[]const u8 {
        const sh = e.shoff + i * 64;
        const typ = rd(u32, e.bytes, sh + 4) catch return null;
        const flags = rd(u64, e.bytes, sh + 8) catch return null;
        const off = rd(u64, e.bytes, sh + 24) catch return null;
        const size = rd(u64, e.bytes, sh + 32) catch return null;
        if (typ == 8) return null; // SHT_NOBITS: stripped into a separate debug file
        if (flags & 0x800 != 0) return null; // SHF_COMPRESSED: not supported
        if (off > e.bytes.len or size > e.bytes.len - off) return null;
        return e.bytes[off..][0..size];
    }

    pub fn section(e: Elf, name: []const u8) ?[]const u8 {
        for (0..e.shnum) |i| {
            const name_off = rd(u32, e.bytes, e.shoff + i * 64) catch return null;
            if (name_off >= e.shstr.len) continue;
            if (std.mem.eql(u8, std.mem.sliceTo(e.shstr[name_off..], 0), name)) return e.sectionData(i);
        }
        return null;
    }

    pub const Symbol = struct {
        /// into the ELF's bytes
        name: []const u8,
        /// link-time address
        addr: u64,
        size: u64,
    };

    /// Calls `f(ctx, symbol)` for each defined function symbol in .symtab,
    /// or if there's none, .dynsym (all a vDSO or a stripped library has).
    pub fn funcSymbols(e: Elf, ctx: anytype, comptime f: fn (@TypeOf(ctx), Symbol) void) void {
        const tabs = [_][2][]const u8{ .{ ".symtab", ".strtab" }, .{ ".dynsym", ".dynstr" } };
        for (tabs) |t| {
            const syms = e.section(t[0]) orelse continue;
            const strs = e.section(t[1]) orelse continue;
            var off: usize = 0;
            while (off + 24 <= syms.len) : (off += 24) {
                const name_off = rd(u32, syms, off) catch break;
                const info = syms[off + 4];
                const shndx = rd(u16, syms, off + 6) catch break;
                const addr = rd(u64, syms, off + 8) catch break;
                const size = rd(u64, syms, off + 16) catch break;
                if (info & 0xf != 2 or shndx == 0 or addr == 0 or name_off >= strs.len) continue; // STT_FUNC, defined
                f(ctx, .{ .name = std.mem.sliceTo(strs[name_off..], 0), .addr = addr, .size = size });
            }
            return;
        }
    }
};

fn rd(comptime T: type, b: []const u8, off: u64) error{InvalidDebugInfo}!T {
    if (off > b.len or b.len - off < @sizeOf(T)) return bad();
    return std.mem.readInt(T, b[@intCast(off)..][0..@sizeOf(T)], .little);
}

// ---------------------------------------------------------------------------
// result

pub const Node = struct {
    /// the inlined function's name (index into `strings`)
    name: u32,
    /// the inlined call this one is nested in, or `none` if inlined directly
    /// into an out-of-line function
    parent: u32,
    /// call site: file (index into `strings`, or `none`) and line
    call_file: u32,
    call_line: u32,
};

/// Addresses are link-time addresses (see Elf.load_base).
pub const Segment = struct { lo: u64, hi: u64, node: u32 };

pub const Inlines = struct {
    strings: [][]const u8 = &.{},
    nodes: []Node = &.{},
    /// sorted, disjoint; each maps to the innermost inlined call covering it
    segments: []Segment = &.{},

    /// Innermost inlined call covering `addr`, if any.
    pub fn lookup(self: *const Inlines, addr: u64) ?u32 {
        var lo: usize = 0;
        var hi: usize = self.segments.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.segments[mid].lo <= addr) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        const s = self.segments[lo - 1];
        return if (addr < s.hi) s.node else null;
    }

    pub fn name(self: *const Inlines, node: u32) []const u8 {
        return self.strings[self.nodes[node].name];
    }

    /// Index of the first segment at or after `addr`.
    pub fn firstSegmentAtOrAfter(self: *const Inlines, addr: u64) usize {
        var lo: usize = 0;
        var hi: usize = self.segments.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (self.segments[mid].hi <= addr) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    pub fn deinit(self: *Inlines, gpa: Allocator) void {
        for (self.strings) |s| gpa.free(s);
        gpa.free(self.strings);
        gpa.free(self.nodes);
        gpa.free(self.segments);
        self.* = .{};
    }
};

// ---------------------------------------------------------------------------
// parsing

const Reader = struct {
    b: []const u8,
    pos: u64 = 0,

    fn byte(r: *Reader) !u8 {
        if (r.pos >= r.b.len) return bad();
        r.pos += 1;
        return r.b[@intCast(r.pos - 1)];
    }

    fn int(r: *Reader, comptime T: type) !T {
        const v = try rd(T, r.b, r.pos);
        r.pos += @sizeOf(T);
        return v;
    }

    fn uintN(r: *Reader, n: u8) !u64 {
        return switch (n) {
            1 => try r.int(u8),
            2 => try r.int(u16),
            3 => blk: {
                const lo = try r.int(u16);
                break :blk lo | @as(u64, try r.int(u8)) << 16;
            },
            4 => try r.int(u32),
            8 => try r.int(u64),
            else => bad(),
        };
    }

    fn uleb(r: *Reader) !u64 {
        var v: u64 = 0;
        var shift: u32 = 0;
        while (true) {
            const b = try r.byte();
            if (shift < 64) v |= @as(u64, b & 0x7f) << @intCast(shift);
            shift += 7;
            if (b & 0x80 == 0) return v;
        }
    }

    fn sleb(r: *Reader) !i64 {
        var v: i64 = 0;
        var shift: u32 = 0;
        var b: u8 = 0x80;
        while (b & 0x80 != 0) {
            b = try r.byte();
            if (shift < 64) v |= @as(i64, b & 0x7f) << @intCast(shift);
            shift += 7;
        }
        if (shift < 64 and b & 0x40 != 0) v |= @as(i64, -1) << @intCast(shift);
        return v;
    }

    fn cstr(r: *Reader) ![]const u8 {
        if (r.pos >= r.b.len) return bad();
        const rest = r.b[@intCast(r.pos)..];
        const n = std.mem.indexOfScalar(u8, rest, 0) orelse return bad();
        r.pos += n + 1;
        return rest[0..n];
    }

    fn skip(r: *Reader, n: u64) !void {
        if (n > r.b.len - @min(r.pos, r.b.len)) return bad();
        r.pos += n;
    }

    fn offset(r: *Reader, is64: bool) !u64 {
        return if (is64) try r.int(u64) else try r.int(u32);
    }

    /// Initial length field: returns (length, is64).
    fn unitLength(r: *Reader) !struct { u64, bool } {
        const l = try r.int(u32);
        if (l == 0xffff_ffff) return .{ try r.int(u64), true };
        if (l >= 0xffff_fff0) return bad();
        return .{ l, false };
    }
};

const DW = struct {
    const TAG_compile_unit = 0x11;
    const TAG_partial_unit = 0x3c;
    const TAG_skeleton_unit = 0x4a;
    const TAG_subprogram = 0x2e;
    const TAG_inlined_subroutine = 0x1d;

    const AT_name = 0x03;
    const AT_stmt_list = 0x10;
    const AT_low_pc = 0x11;
    const AT_high_pc = 0x12;
    const AT_comp_dir = 0x1b;
    const AT_abstract_origin = 0x31;
    const AT_specification = 0x47;
    const AT_ranges = 0x55;
    const AT_call_file = 0x58;
    const AT_call_line = 0x59;
    const AT_linkage_name = 0x6e;
    const AT_str_offsets_base = 0x72;
    const AT_addr_base = 0x73;
    const AT_rnglists_base = 0x74;
    const AT_MIPS_linkage_name = 0x2007;
};

const Value = union(enum) {
    skipped,
    uint: u64,
    sint: i64,
    addr: u64,
    addrx: u64,
    str: []const u8,
    strp: u64,
    line_strp: u64,
    strx: u64,
    /// absolute .debug_info offset
    ref: u64,
    sec_offset: u64,
    rnglistx: u64,
    flag: bool,
};

const AbbrevAttr = struct { at: u64, form: u64, implicit: i64 };
const Abbrev = struct { tag: u64, children: bool, attrs: []const AbbrevAttr };
const AbbrevTable = std.AutoHashMapUnmanaged(u64, Abbrev);

const Unit = struct {
    offset: u64,
    end: u64,
    version: u16,
    is64: bool,
    addr_size: u8,
    abbrevs: *const AbbrevTable,
    die_start: u64,
    is_code: bool,
    // from the unit DIE
    str_offsets_base: u64 = 0,
    addr_base: u64 = 0,
    rnglists_base: u64 = 0,
    low_pc: u64 = 0,
    files: []const u32 = &.{},
};

/// The attributes we care about, of one DIE.
const Die = struct {
    tag: u64 = 0,
    children: bool = false,
    name: ?Value = null,
    linkage_name: ?Value = null,
    low_pc: ?Value = null,
    high_pc: ?Value = null,
    ranges: ?Value = null,
    abstract_origin: ?Value = null,
    specification: ?Value = null,
    call_file: ?Value = null,
    call_line: ?Value = null,
    stmt_list: ?Value = null,
    comp_dir: ?Value = null,
    str_offsets_base: ?Value = null,
    addr_base: ?Value = null,
    rnglists_base: ?Value = null,
};

const RawRange = struct { lo: u64, hi: u64, node: u32, depth: u32 };

const Parser = struct {
    gpa: Allocator,
    arena: Allocator,
    info: []const u8,
    abbrev: []const u8,
    str: []const u8,
    line_str: []const u8,
    str_offsets: []const u8,
    addr: []const u8,
    ranges_v4: []const u8,
    rnglists: []const u8,
    line: []const u8,

    units: std.ArrayList(Unit) = .empty,
    abbrev_tables: std.AutoHashMapUnmanaged(u64, *AbbrevTable) = .empty,
    strings: std.ArrayList([]const u8) = .empty,
    string_index: std.StringHashMapUnmanaged(u32) = .empty,
    name_cache: std.AutoHashMapUnmanaged(u64, u32) = .empty,
    nodes: std.ArrayList(Node) = .empty,
    raw: std.ArrayList(RawRange) = .empty,

    fn intern(p: *Parser, s: []const u8) !u32 {
        if (p.string_index.get(s)) |i| return i;
        const owned = try p.gpa.dupe(u8, s);
        errdefer p.gpa.free(owned);
        const i: u32 = @intCast(p.strings.items.len);
        try p.strings.append(p.gpa, owned);
        try p.string_index.put(p.arena, owned, i);
        return i;
    }

    fn abbrevTable(p: *Parser, off: u64) !*const AbbrevTable {
        if (p.abbrev_tables.get(off)) |t| return t;
        const t = try p.arena.create(AbbrevTable);
        t.* = .empty;
        var r: Reader = .{ .b = p.abbrev, .pos = off };
        while (true) {
            const code = try r.uleb();
            if (code == 0) break;
            const tag = try r.uleb();
            const children = (try r.byte()) != 0;
            var attrs: std.ArrayList(AbbrevAttr) = .empty;
            while (true) {
                const at = try r.uleb();
                const form = try r.uleb();
                if (at == 0 and form == 0) break;
                const implicit: i64 = if (form == 0x21) try r.sleb() else 0;
                try attrs.append(p.arena, .{ .at = at, .form = form, .implicit = implicit });
            }
            try t.put(p.arena, code, .{ .tag = tag, .children = children, .attrs = attrs.items });
        }
        try p.abbrev_tables.put(p.arena, off, t);
        return t;
    }

    fn readForm(r: *Reader, u: *const Unit, form: u64, implicit: i64) Error!Value {
        return switch (form) {
            0x01 => .{ .addr = try r.uintN(u.addr_size) },
            0x03 => blk: {
                try r.skip(try r.int(u16));
                break :blk .skipped;
            },
            0x04 => blk: {
                try r.skip(try r.int(u32));
                break :blk .skipped;
            },
            0x09, 0x18 => blk: {
                try r.skip(try r.uleb());
                break :blk .skipped;
            },
            0x0a => blk: {
                try r.skip(try r.int(u8));
                break :blk .skipped;
            },
            0x0b => .{ .uint = try r.int(u8) },
            0x05 => .{ .uint = try r.int(u16) },
            0x06 => .{ .uint = try r.int(u32) },
            0x07 => .{ .uint = try r.int(u64) },
            0x0f => .{ .uint = try r.uleb() },
            0x0d => .{ .sint = try r.sleb() },
            0x1e => blk: {
                try r.skip(16);
                break :blk .skipped;
            },
            0x08 => .{ .str = try r.cstr() },
            0x0c => .{ .flag = (try r.byte()) != 0 },
            0x19 => .{ .flag = true },
            0x0e => .{ .strp = try r.offset(u.is64) },
            0x1f => .{ .line_strp = try r.offset(u.is64) },
            0x10 => .{ .ref = if (u.version <= 2) try r.uintN(u.addr_size) else try r.offset(u.is64) },
            0x11 => .{ .ref = u.offset + try r.int(u8) },
            0x12 => .{ .ref = u.offset + try r.int(u16) },
            0x13 => .{ .ref = u.offset + try r.int(u32) },
            0x14 => .{ .ref = u.offset + try r.int(u64) },
            0x15 => .{ .ref = u.offset + try r.uleb() },
            0x16 => blk: {
                const f = try r.uleb();
                if (f == 0x16 or f == 0x21) return bad();
                break :blk try readForm(r, u, f, 0);
            },
            0x17 => .{ .sec_offset = try r.offset(u.is64) },
            0x1a, 0x1f02 => .{ .strx = try r.uleb() },
            0x25 => .{ .strx = try r.uintN(1) },
            0x26 => .{ .strx = try r.uintN(2) },
            0x27 => .{ .strx = try r.uintN(3) },
            0x28 => .{ .strx = try r.uintN(4) },
            0x1b, 0x1f01 => .{ .addrx = try r.uleb() },
            0x29 => .{ .addrx = try r.uintN(1) },
            0x2a => .{ .addrx = try r.uintN(2) },
            0x2b => .{ .addrx = try r.uintN(3) },
            0x2c => .{ .addrx = try r.uintN(4) },
            0x1c => blk: {
                _ = try r.int(u32);
                break :blk .skipped;
            },
            0x24, 0x20 => blk: {
                _ = try r.int(u64);
                break :blk .skipped;
            },
            0x1d, 0x1f20, 0x1f21 => blk: {
                _ = try r.offset(u.is64);
                break :blk .skipped;
            },
            0x21 => .{ .sint = implicit },
            0x22 => blk: {
                _ = try r.uleb();
                break :blk .skipped;
            },
            0x23 => .{ .rnglistx = try r.uleb() },
            else => bad(),
        };
    }

    fn readDie(p: *Parser, u: *const Unit, r: *Reader) Error!?Die {
        _ = p;
        const code = try r.uleb();
        if (code == 0) return null;
        const ab = u.abbrevs.get(code) orelse return bad();
        var d: Die = .{ .tag = ab.tag, .children = ab.children };
        for (ab.attrs) |a| {
            const v = try readForm(r, u, a.form, a.implicit);
            switch (a.at) {
                DW.AT_name => d.name = v,
                DW.AT_linkage_name, DW.AT_MIPS_linkage_name => d.linkage_name = v,
                DW.AT_low_pc => d.low_pc = v,
                DW.AT_high_pc => d.high_pc = v,
                DW.AT_ranges => d.ranges = v,
                DW.AT_abstract_origin => d.abstract_origin = v,
                DW.AT_specification => d.specification = v,
                DW.AT_call_file => d.call_file = v,
                DW.AT_call_line => d.call_line = v,
                DW.AT_stmt_list => d.stmt_list = v,
                DW.AT_comp_dir => d.comp_dir = v,
                DW.AT_str_offsets_base => d.str_offsets_base = v,
                DW.AT_addr_base => d.addr_base = v,
                DW.AT_rnglists_base => d.rnglists_base = v,
                else => {},
            }
        }
        return d;
    }

    fn cstrAt(sec: []const u8, off: u64) ![]const u8 {
        if (off >= sec.len) return bad();
        const rest = sec[@intCast(off)..];
        return rest[0 .. std.mem.indexOfScalar(u8, rest, 0) orelse return bad()];
    }

    fn string(p: *Parser, u: *const Unit, v: Value) ![]const u8 {
        return switch (v) {
            .str => |s| s,
            .strp => |off| cstrAt(p.str, off),
            .line_strp => |off| cstrAt(p.line_str, off),
            .strx => |i| blk: {
                const size: u64 = if (u.is64) 8 else 4;
                const base = if (u.str_offsets_base != 0) u.str_offsets_base else if (u.version >= 5) @as(u64, if (u.is64) 16 else 8) else 0;
                const off = if (u.is64) try rd(u64, p.str_offsets, base + i * size) else try rd(u32, p.str_offsets, base + i * size);
                break :blk cstrAt(p.str, off);
            },
            else => bad(),
        };
    }

    fn address(p: *Parser, u: *const Unit, v: Value) !u64 {
        return switch (v) {
            .addr => |a| a,
            .addrx => |i| if (u.addr_size == 8) try rd(u64, p.addr, u.addr_base + i * 8) else try rd(u32, p.addr, u.addr_base + i * 4),
            else => bad(),
        };
    }

    fn uint(v: Value) !u64 {
        return switch (v) {
            .uint, .sec_offset => |x| x,
            .sint => |x| std.math.cast(u64, x) orelse bad(),
            else => bad(),
        };
    }

    /// Appends the address ranges of a DIE to `out`.
    fn dieRanges(p: *Parser, u: *const Unit, d: Die, out: *std.ArrayList([2]u64)) !void {
        if (d.low_pc) |lv| if (d.high_pc) |hv| {
            const lo = try p.address(u, lv);
            const hi = switch (hv) {
                .addr, .addrx => try p.address(u, hv),
                else => lo + try uint(hv),
            };
            if (hi > lo) try out.append(p.arena, .{ lo, hi });
            return;
        };
        const rv = d.ranges orelse return;
        var base = u.low_pc;
        if (u.version >= 5) {
            const off = switch (rv) {
                .rnglistx => |i| blk: {
                    const size: u64 = if (u.is64) 8 else 4;
                    const rel = if (u.is64) try rd(u64, p.rnglists, u.rnglists_base + i * size) else try rd(u32, p.rnglists, u.rnglists_base + i * size);
                    break :blk u.rnglists_base + rel;
                },
                else => try uint(rv),
            };
            var r: Reader = .{ .b = p.rnglists, .pos = off };
            while (true) {
                switch (try r.byte()) {
                    0 => break,
                    1 => base = try p.address(u, .{ .addrx = try r.uleb() }),
                    2 => {
                        const lo = try p.address(u, .{ .addrx = try r.uleb() });
                        const hi = try p.address(u, .{ .addrx = try r.uleb() });
                        if (hi > lo) try out.append(p.arena, .{ lo, hi });
                    },
                    3 => {
                        const lo = try p.address(u, .{ .addrx = try r.uleb() });
                        const len = try r.uleb();
                        if (len > 0) try out.append(p.arena, .{ lo, lo + len });
                    },
                    4 => {
                        const a = try r.uleb();
                        const b = try r.uleb();
                        if (b > a) try out.append(p.arena, .{ base + a, base + b });
                    },
                    5 => base = try r.uintN(u.addr_size),
                    6 => {
                        const lo = try r.uintN(u.addr_size);
                        const hi = try r.uintN(u.addr_size);
                        if (hi > lo) try out.append(p.arena, .{ lo, hi });
                    },
                    7 => {
                        const lo = try r.uintN(u.addr_size);
                        const len = try r.uleb();
                        if (len > 0) try out.append(p.arena, .{ lo, lo + len });
                    },
                    else => return bad(),
                }
            }
        } else {
            const max: u64 = if (u.addr_size == 8) std.math.maxInt(u64) else std.math.maxInt(u32);
            var r: Reader = .{ .b = p.ranges_v4, .pos = try uint(rv) };
            while (true) {
                const a = try r.uintN(u.addr_size);
                const b = try r.uintN(u.addr_size);
                if (a == 0 and b == 0) break;
                if (a == max) {
                    base = b;
                } else if (b > a) {
                    try out.append(p.arena, .{ base + a, base + b });
                }
            }
        }
    }

    fn unitAt(p: *Parser, off: u64) ?*const Unit {
        var lo: usize = 0;
        var hi: usize = p.units.items.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            if (p.units.items[mid].offset <= off) lo = mid + 1 else hi = mid;
        }
        if (lo == 0) return null;
        const u = &p.units.items[lo - 1];
        return if (off < u.end) u else null;
    }

    /// Name of the function a DIE refers to (following abstract origins and
    /// specifications), interned.
    fn refName(p: *Parser, ref: u64) Error!u32 {
        if (p.name_cache.get(ref)) |n| return n;
        var off = ref;
        var result: u32 = none;
        for (0..8) |_| {
            const u = p.unitAt(off) orelse break;
            var r: Reader = .{ .b = p.info, .pos = off };
            const d = (try p.readDie(u, &r)) orelse break;
            if (d.name) |v| {
                result = try p.intern(try p.string(u, v));
                break;
            }
            if (d.linkage_name) |v| {
                result = try p.intern(try p.string(u, v));
                break;
            }
            const next = d.abstract_origin orelse d.specification orelse break;
            off = switch (next) {
                .ref => |x| x,
                else => break,
            };
        }
        if (result == none) result = try p.intern("?");
        try p.name_cache.put(p.arena, ref, result);
        return result;
    }

    /// File names of a line program, interned; index as DW_AT_call_file does.
    fn fileTable(p: *Parser, u: *const Unit, stmt_list: u64, comp_dir: []const u8) ![]const u32 {
        var r: Reader = .{ .b = p.line, .pos = stmt_list };
        const len, const is64 = try r.unitLength();
        const end = r.pos + len;
        const version = try r.int(u16);
        var lu = u.*; // forms in the header use the line program's own format
        lu.is64 = is64;
        if (version >= 5) {
            lu.addr_size = try r.byte();
            _ = try r.byte(); // segment selector size
        }
        _ = try r.offset(is64); // header_length
        _ = try r.byte(); // minimum_instruction_length
        if (version >= 4) _ = try r.byte(); // maximum_operations_per_instruction
        _ = try r.byte(); // default_is_stmt
        _ = try r.byte(); // line_base
        _ = try r.byte(); // line_range
        const opcode_base = try r.byte();
        try r.skip(opcode_base -| 1);

        var dirs: std.ArrayList([]const u8) = .empty;
        var files: std.ArrayList(u32) = .empty;
        if (version >= 5) {
            for (0..2) |table| {
                const nfmt = try r.byte();
                var fmts: [16][2]u64 = undefined;
                if (nfmt > fmts.len) return bad();
                for (fmts[0..nfmt]) |*f| f.* = .{ try r.uleb(), try r.uleb() };
                const count = try r.uleb();
                for (0..count) |_| {
                    var path: []const u8 = "";
                    var dir: u64 = 0;
                    for (fmts[0..nfmt]) |f| {
                        const v = try readForm(&r, &lu, f[1], 0);
                        switch (f[0]) {
                            1 => path = p.string(u, v) catch "", // DW_LNCT_path
                            2 => dir = uint(v) catch 0, // DW_LNCT_directory_index
                            else => {},
                        }
                    }
                    if (table == 0) {
                        try dirs.append(p.arena, path);
                    } else {
                        try files.append(p.arena, try p.intern(try p.joinPath(if (dir < dirs.items.len) dirs.items[dir] else "", path)));
                    }
                }
            }
        } else {
            try dirs.append(p.arena, comp_dir);
            while (true) {
                const d = try r.cstr();
                if (d.len == 0) break;
                try dirs.append(p.arena, d);
            }
            try files.append(p.arena, none); // file indexes start at 1
            while (r.pos < end) {
                const name = try r.cstr();
                if (name.len == 0) break;
                const dir = try r.uleb();
                _ = try r.uleb();
                _ = try r.uleb();
                try files.append(p.arena, try p.intern(try p.joinPath(if (dir < dirs.items.len) dirs.items[dir] else "", name)));
            }
        }
        return files.items;
    }

    fn joinPath(p: *Parser, dir: []const u8, name: []const u8) ![]const u8 {
        if (name.len > 0 and name[0] == '/' or dir.len == 0) return name;
        return std.fmt.allocPrint(p.arena, "{s}/{s}", .{ dir, name });
    }

    fn scanUnits(p: *Parser) !void {
        var r: Reader = .{ .b = p.info };
        while (r.pos < p.info.len) {
            const start = r.pos;
            const len, const is64 = try r.unitLength();
            const end = r.pos + len;
            if (end > p.info.len) return bad();
            const version = try r.int(u16);
            var u: Unit = undefined;
            u = .{ .offset = start, .end = end, .version = version, .is64 = is64, .addr_size = 8, .abbrevs = undefined, .die_start = 0, .is_code = false };
            if (version >= 5) {
                const unit_type = try r.byte();
                u.addr_size = try r.byte();
                const abbrev_off = try r.offset(is64);
                switch (unit_type) {
                    2, 6 => { // type units
                        _ = try r.int(u64);
                        _ = try r.offset(is64);
                    },
                    4, 5 => _ = try r.int(u64), // skeleton / split: dwo id
                    else => {},
                }
                u.is_code = unit_type == 1 or unit_type == 3;
                u.abbrevs = try p.abbrevTable(abbrev_off);
            } else if (version >= 2) {
                const abbrev_off = try r.offset(is64);
                u.addr_size = try r.byte();
                u.is_code = true;
                u.abbrevs = try p.abbrevTable(abbrev_off);
            } else {
                r.pos = end;
                continue;
            }
            if (u.addr_size != 4 and u.addr_size != 8) return bad();
            u.die_start = r.pos;
            try p.units.append(p.arena, u);
            r.pos = end;
        }
    }

    /// Units must be scanned first: the unit DIE sets bases other DIEs need.
    fn initUnit(p: *Parser, u: *Unit) !void {
        var r: Reader = .{ .b = p.info, .pos = u.die_start };
        const d = (try p.readDie(u, &r)) orelse return;
        if (d.tag != DW.TAG_compile_unit and d.tag != DW.TAG_partial_unit and d.tag != DW.TAG_skeleton_unit) {
            u.is_code = false;
            return;
        }
        if (d.str_offsets_base) |v| u.str_offsets_base = try uint(v);
        if (d.addr_base) |v| u.addr_base = try uint(v);
        if (d.rnglists_base) |v| u.rnglists_base = try uint(v);
        if (d.low_pc) |v| u.low_pc = p.address(u, v) catch 0;
        if (d.stmt_list) |v| {
            const comp_dir = if (d.comp_dir) |cd| p.string(u, cd) catch "" else "";
            u.files = p.fileTable(u, try uint(v), comp_dir) catch &.{};
        }
    }

    const opaque_parent = none - 1; // a non-inline function: inlined calls below it have no inline parent

    fn walkUnit(p: *Parser, u: *const Unit) !void {
        var r: Reader = .{ .b = p.info, .pos = u.die_start };
        // innermost-first context for each open DIE with children
        var stack: std.ArrayList(u32) = .empty;
        defer stack.deinit(p.gpa);
        var ranges: std.ArrayList([2]u64) = .empty;
        while (r.pos < u.end) {
            const d = (try p.readDie(u, &r)) orelse {
                _ = stack.pop();
                if (stack.items.len == 0) break;
                continue;
            };
            var ctx: u32 = none; // what children of this DIE see as their parent
            if (stack.items.len > 0) ctx = stack.items[stack.items.len - 1];
            switch (d.tag) {
                DW.TAG_subprogram => ctx = opaque_parent,
                DW.TAG_inlined_subroutine => {
                    ranges.clearRetainingCapacity();
                    p.dieRanges(u, d, &ranges) catch {};
                    if (ranges.items.len > 0) {
                        const origin: u32 = if (d.abstract_origin) |v| switch (v) {
                            .ref => |off| try p.refName(off),
                            else => try p.intern("?"),
                        } else if (d.name) |v| try p.intern(p.string(u, v) catch "?") else try p.intern("?");
                        const call_file: u32 = if (d.call_file) |v| blk: {
                            const i = uint(v) catch break :blk none;
                            break :blk if (i < u.files.len) u.files[i] else none;
                        } else none;
                        const node: u32 = @intCast(p.nodes.items.len);
                        try p.nodes.append(p.gpa, .{
                            .name = origin,
                            .parent = if (ctx == opaque_parent) none else ctx,
                            .call_file = call_file,
                            .call_line = if (d.call_line) |v| @intCast(@min(uint(v) catch 0, std.math.maxInt(u32))) else 0,
                        });
                        for (ranges.items) |rg| try p.raw.append(p.gpa, .{ .lo = rg[0], .hi = rg[1], .node = node, .depth = @intCast(stack.items.len) });
                        ctx = node;
                    }
                },
                else => {},
            }
            if (d.children) try stack.append(p.gpa, ctx);
            if (stack.items.len == 0) break; // a unit DIE without children
        }
    }
};

fn lessRaw(_: void, a: RawRange, b: RawRange) bool {
    if (a.lo != b.lo) return a.lo < b.lo;
    if (a.depth != b.depth) return a.depth < b.depth;
    return a.hi > b.hi;
}

/// Flatten nested ranges into disjoint segments owned by the innermost range.
fn flatten(gpa: Allocator, raw: []RawRange) ![]Segment {
    std.mem.sort(RawRange, raw, {}, lessRaw);
    var out: std.ArrayList(Segment) = .empty;
    errdefer out.deinit(gpa);
    var stack: std.ArrayList(RawRange) = .empty;
    defer stack.deinit(gpa);
    var pos: u64 = 0;

    const emit = struct {
        fn f(o: *std.ArrayList(Segment), g: Allocator, lo: u64, hi: u64, node: u32) !void {
            if (hi <= lo) return;
            if (o.items.len > 0) {
                const last = &o.items[o.items.len - 1];
                if (last.node == node and last.hi == lo) {
                    last.hi = hi;
                    return;
                }
            }
            try o.append(g, .{ .lo = lo, .hi = hi, .node = node });
        }
    }.f;

    for (raw) |rg| {
        // close ranges ending before this one starts
        while (stack.items.len > 0 and stack.items[stack.items.len - 1].hi <= rg.lo) {
            const t = stack.pop().?;
            if (pos < t.hi) {
                try emit(&out, gpa, pos, t.hi, t.node);
                pos = t.hi;
            }
        }
        if (stack.items.len > 0 and pos < rg.lo) try emit(&out, gpa, pos, rg.lo, stack.items[stack.items.len - 1].node);
        pos = @max(pos, rg.lo);
        try stack.append(gpa, rg);
    }
    while (stack.pop()) |t| {
        if (pos < t.hi) {
            try emit(&out, gpa, pos, t.hi, t.node);
            pos = t.hi;
        }
    }
    return out.toOwnedSlice(gpa);
}

/// Reads the inlined calls of an ELF file. Returns empty tables if it has no
/// DWARF (e.g. stripped, or debug info in a separate file).
pub fn readInlines(gpa: Allocator, e: Elf) Error!Inlines {
    const info = e.section(".debug_info") orelse return .{};
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    var p: Parser = .{
        .gpa = gpa,
        .arena = arena_state.allocator(),
        .info = info,
        .abbrev = e.section(".debug_abbrev") orelse return .{},
        .str = e.section(".debug_str") orelse "",
        .line_str = e.section(".debug_line_str") orelse "",
        .str_offsets = e.section(".debug_str_offsets") orelse "",
        .addr = e.section(".debug_addr") orelse "",
        .ranges_v4 = e.section(".debug_ranges") orelse "",
        .rnglists = e.section(".debug_rnglists") orelse "",
        .line = e.section(".debug_line") orelse "",
    };
    errdefer {
        for (p.strings.items) |s| gpa.free(s);
        p.strings.deinit(gpa);
        p.nodes.deinit(gpa);
    }
    defer p.raw.deinit(gpa);

    try p.scanUnits();
    for (p.units.items) |*u| if (u.is_code) p.initUnit(u) catch {
        u.is_code = false;
    };
    for (p.units.items) |*u| {
        if (!u.is_code) continue;
        // one broken unit shouldn't lose the rest; keep what it produced
        p.walkUnit(u) catch |err| if (err == error.OutOfMemory) return err;
    }

    const segments = try flatten(gpa, p.raw.items);
    return .{
        .strings = try p.strings.toOwnedSlice(gpa),
        .nodes = try p.nodes.toOwnedSlice(gpa),
        .segments = segments,
    };
}

test "flatten nested ranges" {
    const gpa = std.testing.allocator;
    var raw = [_]RawRange{
        .{ .lo = 10, .hi = 50, .node = 0, .depth = 1 },
        .{ .lo = 20, .hi = 30, .node = 1, .depth = 2 },
        .{ .lo = 22, .hi = 24, .node = 2, .depth = 3 },
        .{ .lo = 60, .hi = 70, .node = 3, .depth = 1 },
    };
    const segs = try flatten(gpa, &raw);
    defer gpa.free(segs);
    const want = [_]Segment{
        .{ .lo = 10, .hi = 20, .node = 0 },
        .{ .lo = 20, .hi = 22, .node = 1 },
        .{ .lo = 22, .hi = 24, .node = 2 },
        .{ .lo = 24, .hi = 30, .node = 1 },
        .{ .lo = 30, .hi = 50, .node = 0 },
        .{ .lo = 60, .hi = 70, .node = 3 },
    };
    try std.testing.expectEqualSlices(Segment, &want, segs);

    var inl: Inlines = .{ .segments = segs };
    try std.testing.expectEqual(@as(?u32, 2), inl.lookup(23));
    try std.testing.expectEqual(@as(?u32, 0), inl.lookup(49));
    try std.testing.expectEqual(@as(?u32, null), inl.lookup(55));
    try std.testing.expectEqual(@as(?u32, null), inl.lookup(5));
    try std.testing.expectEqual(@as(usize, 5), inl.firstSegmentAtOrAfter(55));
    inl.segments = &.{};
}

test "leb128" {
    var r: Reader = .{ .b = &.{ 0xe5, 0x8e, 0x26, 0x7f, 0x80, 0x7f } };
    try std.testing.expectEqual(@as(u64, 624485), try r.uleb());
    try std.testing.expectEqual(@as(i64, -1), try r.sleb());
    try std.testing.expectEqual(@as(i64, -128), try r.sleb());
}

test "read own debug info" {
    // The test binary has DWARF; this mostly checks the parser copes with a
    // real, large input without errors.
    const gpa = std.testing.allocator;
    const bytes = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "/proc/self/exe", gpa, .limited(1 << 30));
    defer gpa.free(bytes);
    const e = try Elf.parse(bytes);
    var inl = try readInlines(gpa, e);
    defer inl.deinit(gpa);
    for (inl.segments, 0..) |s, i| {
        try std.testing.expect(s.lo < s.hi);
        if (i > 0) try std.testing.expect(inl.segments[i - 1].hi <= s.lo);
        try std.testing.expect(s.node < inl.nodes.len);
    }
}
