//! bxgui: shows the source of the focused function with lines lit up by how
//! often they are executing right now.
//!
//!   bxgui [-p PID] [function]
//!
//! With a function name, asks the client to count that function exactly;
//! otherwise follows whatever bxtop has focused.
const std = @import("std");
const shm = @import("shm");
const view = @import("view");
const rl = @import("raylib");

const Session = shm.Session;

fn die(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("bxgui: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    // everything lives as long as the process
    const gpa = init.arena.allocator();
    const io = init.io;

    var pid: ?u32 = null;
    var func_name: ?[]const u8 = null;
    var it = init.minimal.args.iterate();
    _ = it.next();
    while (it.next()) |arg| {
        if (std.mem.eql(u8, arg, "-p")) {
            const v = it.next() orelse die("-p needs a pid", .{});
            pid = std.fmt.parseInt(u32, v, 10) catch die("bad pid: {s}", .{v});
        } else if (func_name == null and arg.len > 0 and arg[0] != '-') {
            func_name = arg;
        } else {
            die("usage: bxgui [-p PID] [function]", .{});
        }
    }

    const s = view.attach(pid) catch |err| die("{s}", .{view.attachErrorMessage(err)});
    defer shm.unmap(s);

    if (func_name) |name| {
        _ = view.focusByName(s, io, name, 2000) catch |err| switch (err) {
            error.NotFound => die("no function named '{s}' in the target", .{name}),
            else => die("the client didn't answer (is the process still running?)", .{}),
        };
    }

    rl.SetConfigFlags(rl.FLAG_WINDOW_RESIZABLE);
    rl.InitWindow(800, 800, "bxgui");
    defer rl.CloseWindow();
    rl.SetTargetFPS(60);

    const font_size = 14;
    const font = rl.LoadFontEx("font/iAWriterMonoS-Regular.ttf", font_size, null, 256);
    const char_width = rl.MeasureTextEx(font, "AAAAAAAAAA", font_size, 1).x / 10;
    const line_height: f32 = @floor(font_size * 1.5);

    var src: ?view.Source = null;
    var src_file: u32 = shm.none;
    var src_z: [:0]const u8 = "";
    var text_size: rl.Vector2 = .{ .x = 0, .y = 0 };
    var shown_func: ?u32 = null;

    var exec: std.ArrayList(u64) = .empty;
    var rates: view.Rates = .{};
    var brightness: std.ArrayList(f32) = .empty;
    var panel_scroll: rl.Vector2 = .{ .x = 0, .y = 0 };

    while (!rl.WindowShouldClose()) {
        const focus = s.currentFocus();
        if (focus != shown_func) {
            shown_func = focus;
            rates.reset();
            panel_scroll = .{ .x = 0, .y = 0 };
        }
        if (focus) |fi| {
            const f = &s.funcs[fi];
            if (f.file != src_file) {
                if (src) |old| {
                    old.deinit(gpa);
                    gpa.free(src_z);
                }
                src = view.Source.load(gpa, io, s.filePath(f.file)) catch null;
                src_file = f.file;
                if (src) |sr| {
                    src_z = try gpa.dupeSentinel(u8, sr.text, 0);
                    text_size = rl.MeasureTextEx(font, src_z.ptr, font_size, 1);
                    try brightness.resize(gpa, sr.lineCount());
                    @memset(brightness.items, 0);
                } else {
                    src_z = "";
                }
            }
            try view.lineExecCounts(gpa, s, fi, &exec);
            try rates.update(gpa, exec.items, rl.GetFrameTime(), 0.1);
            var max_rate: f64 = 0;
            for (rates.rate.items) |r| max_rate = @max(max_rate, r);
            for (rates.rate.items, 0..) |r, k| {
                const line = f.first_line + k;
                if (line == 0 or line > brightness.items.len) continue;
                const target: f32 = if (max_rate > 0) @floatCast(r / max_rate) else 0;
                const b = &brightness.items[line - 1];
                // light up immediately, fade out gently
                b.* = if (target > b.*) target else b.* * 0.95 + target * 0.05;
            }
        }

        rl.BeginDrawing();
        defer rl.EndDrawing();
        rl.ClearBackground(rl.BLACK);

        const panel_rec: rl.Rectangle = .{
            .x = 0,
            .y = 0,
            .width = @floatFromInt(rl.GetScreenWidth()),
            .height = @floatFromInt(rl.GetScreenHeight()),
        };

        if (focus == null or src == null) {
            const msg: [:0]const u8 = if (focus == null)
                "no function focused: run `bxgui <function>` or pick one in bxtop"
            else
                "couldn't read the source file";
            rl.DrawTextEx(font, msg.ptr, .{ .x = 10, .y = 10 }, font_size, 1, rl.RAYWHITE);
            continue;
        }

        const content: rl.Rectangle = .{ .x = 0, .y = 0, .width = text_size.x + 10, .height = text_size.y + 10 };
        const v = rl.GuiScrollPanel(panel_rec, null, content, &panel_scroll);
        rl.BeginScissorMode(@intFromFloat(v.x), @intFromFloat(v.y), @intFromFloat(v.width), @intFromFloat(v.height));
        const bx = panel_rec.x + panel_scroll.x + 5;
        const by = panel_rec.y + panel_scroll.y + 5;

        for (brightness.items, 0..) |b, i| {
            if (b <= 0.01) continue;
            const chars: f32 = @floatFromInt(@max(src.?.line(i + 1).len, 1));
            rl.DrawRectangle(
                @intFromFloat(bx),
                @intFromFloat(by + line_height * @as(f32, @floatFromInt(i)) - 3),
                @intFromFloat(chars * char_width),
                @intFromFloat(line_height),
                rl.Fade(rl.BLUE, b),
            );
        }
        rl.DrawTextEx(font, src_z.ptr, .{ .x = bx, .y = by }, font_size, 1, rl.BLACK);
        rl.EndScissorMode();
    }
}
