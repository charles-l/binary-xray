//! Which conditional branches of a function need a counter of their own.
//!
//! Exact block counts already give most branch outcomes: if nothing but a
//! branch's taken edge reaches its target, it was taken as often as the
//! target ran; if nothing but its fall-through reaches the next instruction,
//! it fell through as often as that ran. Only branches where neither side is
//! exclusive need counting (which costs, in a hot loop). Shared by the client,
//! which decides what to instrument, and the viewers, which derive the rest.
const std = @import("std");
const shm = @import("shm");

pub const Derive = union(enum) {
    /// counted directly
    counter,
    /// taken = runs of this instruction (the branch's target)
    taken_from: usize,
    /// not taken = runs of this instruction (the one after the branch)
    not_taken_from: usize,
};

pub const Cfg = struct {
    /// per instruction: explicit edges into it (jumps and branches)
    refs: []u32,
    /// whether an instruction can be entered by falling through
    fallthrough_in: []bool,
    /// an indirect jump (e.g. a switch table) could go anywhere
    has_indirect: bool,

    pub fn init(gpa: std.mem.Allocator, insns: []const shm.Insn) !Cfg {
        const refs = try gpa.alloc(u32, insns.len);
        errdefer gpa.free(refs);
        const fall = try gpa.alloc(bool, insns.len);
        @memset(refs, 0);
        var has_indirect = false;
        for (insns, 0..) |insn, k| {
            fall[k] = k > 0 and switch (insns[k - 1].kind) {
                .jmp, .ret, .indirect_jmp => false,
                else => insns[k - 1].addr + insns[k - 1].len == insn.addr,
            };
            switch (insn.kind) {
                .jmp, .cbr => if (index(insns, insn.target)) |t| {
                    refs[t] += 1;
                },
                .indirect_jmp => has_indirect = true,
                else => {},
            }
        }
        return .{ .refs = refs, .fallthrough_in = fall, .has_indirect = has_indirect };
    }

    pub fn deinit(cfg: Cfg, gpa: std.mem.Allocator) void {
        gpa.free(cfg.refs);
        gpa.free(cfg.fallthrough_in);
    }

    /// How to know the conditional branch `k`'s outcomes.
    pub fn derive(cfg: Cfg, insns: []const shm.Insn, k: usize) Derive {
        if (cfg.has_indirect or k == 0) return .counter; // (the entry is reached by calls)
        const t = index(insns, insns[k].target) orelse return .counter;
        if (t != 0 and cfg.refs[t] == 1 and !cfg.fallthrough_in[t] and t != k + 1) return .{ .taken_from = t };
        const f = k + 1;
        if (f < insns.len and cfg.refs[f] == 0 and cfg.fallthrough_in[f]) return .{ .not_taken_from = f };
        return .counter;
    }
};

pub fn index(insns: []const shm.Insn, addr: u64) ?usize {
    var lo: usize = 0;
    var hi: usize = insns.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (insns[mid].addr < addr) lo = mid + 1 else hi = mid;
    }
    return if (lo < insns.len and insns[lo].addr == addr) lo else null;
}

test "derivable branches" {
    const gpa = std.testing.allocator;
    // 10: x; 12: jcc 18; 14: y; 16: jmp 12; 18: z; 20: jcc 12; 22: ret
    const kinds = [_]shm.InsnKind{ .other, .cbr, .other, .jmp, .other, .cbr, .ret };
    const targets = [_]u64{ 0, 18, 0, 12, 0, 12, 0 };
    var insns: [7]shm.Insn = undefined;
    for (kinds, targets, 0..) |kd, t, i| insns[i] = .{ .addr = 10 + 2 * i, .target = t, .file = 0, .line = 0, .len = 2, .kind = kd, .text = @splat(0) };
    const cfg = try Cfg.init(gpa, &insns);
    defer cfg.deinit(gpa);
    // 12 -> 18: 18 is only reached by this branch (16 is a jmp)
    try std.testing.expectEqual(Derive{ .taken_from = 4 }, cfg.derive(&insns, 1));
    // 20 -> 12: 12 is reached by two branches and fallthrough; 22 only by fallthrough
    try std.testing.expectEqual(Derive{ .not_taken_from = 6 }, cfg.derive(&insns, 5));
}
