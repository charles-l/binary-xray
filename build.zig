const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .Debug });

    const dynamorio_path = b.option(
        []const u8,
        "dynamorio",
        "Path to a DynamoRIO release package or build directory (https://github.com/DynamoRIO/dynamorio/releases)",
    ) orelse b.option([]const u8, "dynamorio-build", "Alias for -Ddynamorio") orelse
        b.graph.environ_map.get("DYNAMORIO_HOME");

    // ---- libbx: the DynamoRIO client ----
    //
    // DynamoRIO's Linux releases only support glibc, and its private loader
    // pulls the system glibc into the client, so the client is always built
    // against glibc even if the host (e.g. Alpine) uses musl.
    var client_query = target.query;
    if (target.result.os.tag == .linux) client_query.abi = .gnu;
    const client_target = b.resolveTargetQuery(client_query);

    const shm_c = translateC(b, "src/c/shm.h", client_target, optimize);
    const gui_shm_c = translateC(b, "src/c/shm.h", target, optimize);

    if (dynamorio_path) |dr| {
        const dr_include = b.pathJoin(&.{ dr, "include" });
        const dr_ext_include = b.pathJoin(&.{ dr, "ext/include" });
        const dr_ext_lib = b.pathJoin(&.{ dr, "ext/lib64/release" });

        const client_shm = shmModule(b, client_target, optimize, shm_c);
        const dr_c = translateC(b, "src/c/dr.h", client_target, optimize);
        dr_c.addIncludePath(.{ .cwd_relative = dr_include });
        dr_c.addIncludePath(.{ .cwd_relative = dr_ext_include });
        dr_c.defineCMacro("LINUX", "1");
        dr_c.defineCMacro("X86_64", "1");

        const lib_mod = b.createModule(.{
            .root_source_file = b.path("src/libbx.zig"),
            .target = client_target,
            .optimize = optimize,
            .link_libc = true,
            .pic = true,
            .imports = &.{
                .{ .name = "dr", .module = dr_c.createModule() },
                .{ .name = "shm", .module = client_shm },
                .{ .name = "cfg", .module = cfgModule(b, client_target, optimize, client_shm) },
                .{ .name = "dwarf", .module = b.createModule(.{ .root_source_file = b.path("src/dwarf.zig"), .target = client_target, .optimize = optimize }) },
            },
        });
        lib_mod.addIncludePath(.{ .cwd_relative = dr_include });
        lib_mod.addCSourceFile(.{ .file = b.path("src/c/dr_version.c"), .flags = &.{ "-DLINUX=1", "-DX86_64=1" } });
        lib_mod.addAssemblyFile(b.path("src/c/shim.S"));
        lib_mod.addLibraryPath(.{ .cwd_relative = dr_ext_lib });
        lib_mod.addRPath(.{ .cwd_relative = dr_ext_lib });
        lib_mod.linkSystemLibrary("drmgr", .{ .use_pkg_config = .no });
        for ([_][]const u8{ "drsyms", "drx", "drreg", "drutil", "drwrap" }) |name| lib_mod.linkSystemLibrary(name, .{ .use_pkg_config = .no });
        // drvector (static only)
        lib_mod.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ dr_ext_lib, "libdrcontainers.a" }) });

        const lib = b.addLibrary(.{ .name = "bx", .linkage = .dynamic, .root_module = lib_mod });
        b.installArtifact(lib);
    } else {
        std.log.warn("-Ddynamorio=/path/to/DynamoRIO not given: building only the viewers, not libbx.so", .{});
    }

    // ---- viewers ----
    const viewer_shm = shmModule(b, target, optimize, gui_shm_c);
    const viewer_cfg = cfgModule(b, target, optimize, viewer_shm);
    const view_mod = b.createModule(.{
        .root_source_file = b.path("src/view.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{ .{ .name = "shm", .module = viewer_shm }, .{ .name = "cfg", .module = viewer_cfg } },
    });

    // bxtop: terminal viewer
    const tui_c = translateC(b, "src/c/tui.h", target, optimize);
    const tui_mod = b.createModule(.{
        .root_source_file = b.path("src/tui.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "c", .module = tui_c.createModule() },
            .{ .name = "shm", .module = viewer_shm },
            .{ .name = "view", .module = view_mod },
            .{ .name = "cfg", .module = viewer_cfg },
        },
    });
    const tui = b.addExecutable(.{ .name = "bxtop", .root_module = b.createModule(.{
        .root_source_file = b.path("src/bxtop.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "tui", .module = tui_mod }},
    }) });
    b.installArtifact(tui);

    // bx: command line front end (starts programs under the client, reports)
    const bx_options = b.addOptions();
    // where to find drrun when neither BX_DRRUN nor DYNAMORIO_HOME is set
    bx_options.addOption(?[]const u8, "dynamorio", dynamorio_path);
    const bx = b.addExecutable(.{ .name = "bx", .root_module = b.createModule(.{
        .root_source_file = b.path("src/bx.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "tui", .module = tui_mod },
            .{ .name = "shm", .module = viewer_shm },
            .{ .name = "c", .module = translateC(b, "src/c/bx.h", target, optimize).createModule() },
            .{ .name = "build_options", .module = bx_options.createModule() },
        },
    }) });
    b.installArtifact(bx);

    const tui_step = b.step("tui", "Build only the terminal tools (bxtop, bx)");
    tui_step.dependOn(&b.addInstallArtifact(tui, .{}).step);
    tui_step.dependOn(&b.addInstallArtifact(bx, .{}).step);

    // bxgui: raylib viewer
    const raylib_c = translateC(b, "src/c/raylib_shim.h", target, optimize);
    raylib_c.addIncludePath(b.path("raylib/src"));
    raylib_c.addIncludePath(b.path("raygui/src"));

    const gui_mod = b.createModule(.{
        .root_source_file = b.path("src/gui.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "raylib", .module = raylib_c.createModule() },
            .{ .name = "shm", .module = viewer_shm },
            .{ .name = "view", .module = view_mod },
        },
    });
    gui_mod.addCMacro("PLATFORM_DESKTOP", "1");
    gui_mod.addIncludePath(b.path("raylib/src"));
    gui_mod.addIncludePath(b.path("raylib/src/external/glfw/include"));
    gui_mod.addIncludePath(b.path("raygui/src"));
    if (b.option([]const u8, "x11-sysroot", "Extra prefix to search for X11/GL headers (e.g. when they are not installed system-wide)")) |root| {
        gui_mod.addSystemIncludePath(.{ .cwd_relative = b.pathJoin(&.{ root, "usr/include" }) });
    }
    const c_flags: []const []const u8 = &.{ "-fno-sanitize=undefined", "-std=gnu99", "-D_GNU_SOURCE" };
    gui_mod.addCSourceFiles(.{
        .root = b.path("raylib/src"),
        .files = &.{ "rglfw.c", "rcore.c", "rshapes.c", "rtextures.c", "rtext.c", "rmodels.c", "utils.c", "raudio.c" },
        .flags = c_flags,
    });
    gui_mod.addCSourceFile(.{
        .file = b.path("raygui/src/raygui.h"),
        .flags = &.{ "-fno-sanitize=undefined", "-DRAYGUI_IMPLEMENTATION" },
        .language = .c,
    });

    const gui = b.addExecutable(.{ .name = "bxgui", .root_module = gui_mod });
    b.installArtifact(gui);

    const run_gui = b.addRunArtifact(gui);
    b.step("gui", "Run bxgui").dependOn(&run_gui.step);

    // ---- tests ----
    const test_step = b.step("test", "Run unit tests");
    const dwarf_mod = b.createModule(.{ .root_source_file = b.path("src/dwarf.zig"), .target = target, .optimize = optimize });
    for ([_]*std.Build.Module{ viewer_shm, view_mod, dwarf_mod, viewer_cfg }) |mod| {
        test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mod })).step);
    }
}

fn translateC(b: *std.Build, header: []const u8, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode) *std.Build.Step.TranslateC {
    return b.addTranslateC(.{ .root_source_file = b.path(header), .target = target, .optimize = optimize });
}

fn shmModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, shm_c: *std.Build.Step.TranslateC) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("src/shm.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "c", .module = shm_c.createModule() }},
    });
}

fn cfgModule(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, shm: *std.Build.Module) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path("src/cfg.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "shm", .module = shm }},
    });
}
