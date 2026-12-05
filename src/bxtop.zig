//! bxtop: terminal viewer for a running binary-xray session (see tui.zig).
const std = @import("std");
const tui = @import("tui");

pub fn main(init: std.process.Init) !void {
    var it = init.minimal.args.iterate();
    _ = it.next();
    try tui.run(init.arena.allocator(), init.io, tui.parseArgs(&it));
}
