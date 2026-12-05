# binary xray

Peek inside a binary to see which lines are executing in realtime.

Works on Linux x86_64 with binaries built with debug info (`-g`).

https://user-images.githubusercontent.com/1291012/220166020-2725b953-20f5-48e9-a0b6-cec334201072.mp4

![bxtop zoomed into a function: exact executions per line, loop trip counts and branch outcomes, and with dataflow on, its arguments, divisor, load strides and working set](docs/bxtop-dataflow.png)

### building

Requirements:

* [Zig 0.17](https://ziglang.org/download/)
* [DynamoRIO](https://github.com/DynamoRIO/dynamorio/releases): a release package is enough
  (or a source build directory)
* X11/OpenGL development headers for the GUI (e.g. `apt install libx11-dev libxrandr-dev
  libxinerama-dev libxcursor-dev libxi-dev libgl-dev`). Pass `-Dx11-sysroot=<prefix>` if
  they live in `<prefix>/usr/include` instead of the system include path.

```
git clone --recursive https://github.com/charles-l/binary-xray
cd binary-xray
zig build -Ddynamorio=/path/to/DynamoRIO-Linux-11.3.0
```

`-Ddynamorio` can also be supplied by setting `DYNAMORIO_HOME`. Without it, only the viewers are built
(`zig build tui` builds just the terminal tools, `bx` and `bxtop`). Run the unit tests with `zig build test`;
`tools/screenshots/shoot.sh` regenerates the screenshots in `docs/` from live bxtop screens.

DynamoRIO only supports glibc, so the client (`libbx.so`) is always built for glibc;
the target program must be a glibc program too.

### usage

The `bx` command does everything from one terminal:

```
bx run ./program args          # start it under the client and open the live view
bx run --focus FN ./program    # ... zoomed into FN
bx run -d ./program args       # only start it (in the background)
bx ls                          # running sessions
bx top                         # the live view again (bxtop)
bx report                      # hottest functions, printed once
bx focus FN [--disasm] [--dataflow]
bx callers FN / bx callees FN
bx ab FN ./fast.so:fn_fast     # live A/B, see below
bx stop                        # end the program
```

`bx run` starts the program in a session of its own with its output in
`/tmp/bx-PROGRAM-PID.log`, so it keeps running when you quit the view or the ssh
connection drops: come back with `bx top`. If the view is zoomed into a function when
it goes away, counting stops too. `bx` finds `drrun` through `$BX_DRRUN`,
`$DYNAMORIO_HOME`, the `-Ddynamorio` it was built with, or `$PATH`, and `libbx.so` in
`../lib` next to itself (or `$BX_CLIENT`). `bx help` lists every option.

The same by hand: run the program under the client, then attach a viewer to it at any time:

```
drrun -c zig-out/lib/libbx.so [-sample_ms N] [function] -- path/to/executable [args]

./zig-out/bin/bxtop             # terminal viewer
./zig-out/bin/bxgui [function]  # source view (run from the repo root, it loads font/)
```

Viewers attach to the newest running session (`-p PID` picks one). Each instrumented
process publishes a session at `/dev/shm/bx.<pid>`.

**bxtop** lists functions by their share of CPU samples: recent, total, and including
callees (INCL). `c` shows who calls the selected function, along the sampled call
paths, and `c` again what it calls. Select one
with `↑`/`↓` (or `j`/`k`) and press `enter` to zoom in: from then on every basic block
of that function is counted exactly, and bxtop shows per-line executions per second,
total executions and samples next to the source. `d` switches to its disassembly,
annotated the same way per instruction and grouped under source lines (handy at `-O2`,
where lines are a rough guide; a function without line info, from a library or a binary
built without `-g`, opens on it directly). Code no symbol covers, like a stripped
library's internal functions, is listed by module and offset (`libc.so.6+0x9236e`: the
stretch between the symbols around it) and zooms in the same way; the vDSO's functions
are named from its in-memory symbol table. `v` turns on dataflow profiling for it (below).
`b`/`esc` goes back (and stops
counting), `s` cycles sorting by recent, total or inclusive samples, `q` quits. The list
keeps its order steady (rows only trade places when one is clearly hotter) and the cursor
stays on the function you picked as rows move; `p` freezes the order altogether.

![bxtop's function list: share of recent, total and inclusive samples, with inlined functions named after where they were inlined](docs/bxtop-functions.png)

![bxtop's disassembly view of an -O2 function: executions per instruction under their source lines, a loop's iterations per entry and how often each branch is taken](docs/bxtop-disasm.png)

`bxtop --dump [--focus NAME [--disasm] [--dataflow] [--ab LIB.so:FN]] [--callers|--callees NAME] [--wait SECONDS] [-n ROWS]`
prints the same tables once,
for scripts.

**bxgui** shows the source file of the focused function with lines lit up by how often
they execute. Give it a function name to focus that function, or leave it out to
follow whatever bxtop has focused.

### example

`examples/hotspots.c` runs three functions of roughly 8:2:1 cost on several threads:

```
cc -g -O2 -pthread examples/hotspots.c -o hotspots
./zig-out/bin/bx run ./hotspots 4 60     # 4 threads, 60 seconds: pick `heavy`, press enter
```

and `examples/dataflow.c` walks memory sequentially, with a stride, and at random (the
screenshot at the top):

```
cc -g -O2 -pthread examples/dataflow.c -o dataflow
./zig-out/bin/bx run --focus walk --dataflow ./dataflow 60
```

### how it works

* **Sampling, always on:** every `-sample_ms` (default 1ms) records which basic block each thread is in; 
  the client thread maps blocks to functions and lines using the binary's symbols and line tables (drsyms),
  covering every module. 
* **Exact counts, for one function at a time:** focusing a function uses DynamoRIO to inject inline 
  counter increment instrumentation in all basic blocks of the function. A line's count is that of 
  the hottest block containing one of its statements, as in gcov.
* **Inlined code:** the binary's DWARF says which code was inlined from which function, so
  optimized builds still show `heavy` (as `heavy (inlined into worker)`), and focusing it
  counts its lines exactly; a line inlined into several places adds up over its copies.
* **Call paths:** each sample also walks the frame-pointer chain (up to 20 return
  addresses). Callers are only as good as the frame pointers: build with
  `-fno-omit-frame-pointer` (some distributions' libraries, glibc included, are built
  without), and a sample in a leaf function that sets up no frame skips its caller.
* **Loops and branches:** in focus mode bxtop notes, per line and per instruction, how
  many iterations each loop runs per entry ("loop 4001×/entry": counted in machine code,
  so an unrolled loop shows fewer than the source) and what each conditional branch
  does. A branch that can leave its loop says how often it does ("exits loop 0.02%"),
  one that can steer around a whole loop says how often it skips it ("skips loop 0%"),
  and any other says how often it's taken ("taken 33%": in the machine code's sense, which
  the compiler may have flipped from the source's). A line's note leaves out branches that
  run under 1% as often as its busiest one, such as the checks before a loop, and only
  counts them ("+3 cold"); `d` shows each one. Branches near 0% or 100% are cheap;
  the ones in between are where the CPU mispredicts. All of it comes from the exact block
  counts and the function's control flow graph; the few branches whose outcome the graph
  can't tell get a counter of their own. `--dump --focus` also lists the hottest call sites.
* **Dataflow, opt-in (`v`):** the focused code also records what it works on: argument
  values at entry, divisors, and the addresses of its loads and stores (not stack ones).
  bxtop shows the common values ("÷3 100%", "rdx 16 50% 1 50%": constants worth
  specializing on, common cases worth a fast path) and, per load or store, its stride
  and working set ("stride +8, 1.2 MB": sequential; "irregular, 3.2 MB": cache misses).
  Records go through a per-thread ring the client reads a sample of, so it costs more
  than counting (about 1.4x on a memory-bound loop) but stays usable on a live program.
  `examples/dataflow.c` has a sequential, a strided and a random walk to try it on.
* **Live A/B:** write a new version of a hot function in its own file, build it as a
  shared library, and `--ab` swaps it in for the focused function in the running
  program and back, timing each (calls per second, with only the function's entry
  counted while the original runs):

  ```
  cc -O2 -shared -fPIC examples/hotspots_fast.c -o hotspots_fast.so
  ./zig-out/bin/bxtop --dump --focus heavy --ab ./hotspots_fast.so:heavy_fast --wait 2
  ```

  The replacement is loaded by DynamoRIO's private loader and runs natively (drwrap's
  native replacement) through a small shim that counts calls, so it gets no line counts
  of its own. It must take the same arguments, in registers only (at most 6 integer and
  8 floating-point ones), and can't replace code that was inlined. It's on you that it
  computes the same thing; nothing compares the results.
