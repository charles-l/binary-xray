#!/bin/sh
# Regenerates the README's screenshots, docs/bxtop-*.png, from live bxtop
# screens: runs the examples under `bx run` in a pseudo-terminal (script(1)),
# keeps the last screen it drew, and renders that with ansi2png.
#
#   tools/screenshots/shoot.sh
#
# Needs zig, script (util-linux), and a built bx that can start programs (see
# `bx help` for how it finds DynamoRIO). Environment:
#   BX   the bx to use (default zig-out/bin/bx)
#   ZIG  zig, to build ansi2png (default zig)
#   CC   C compiler for the examples (default cc)
set -e
cd "$(dirname "$0")/../.."
root=$PWD
BX=${BX:-$root/zig-out/bin/bx}
ZIG=${ZIG:-zig}
CC=${CC:-cc}
font=$root/font/iAWriterMonoS-Regular.ttf
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

$ZIG cc -O2 -Iraylib/src/external tools/screenshots/ansi2png.c -o "$work/ansi2png" -lm
# built and run from the repo root: their line tables name examples/*.c relative
# to it, and that is where bxtop looks for the source
$CC -g -O2 -fno-omit-frame-pointer -pthread examples/hotspots.c -o "$work/hotspots"
$CC -g -O2 -fno-omit-frame-pointer -pthread examples/dataflow.c -o "$work/dataflow"

# shot OUT COLS ROWS KEYS TITLE BX_ARGS...: run `bx BX_ARGS` in a COLS x ROWS
# terminal, type what the shell command KEYS prints, then render the last screen
shot() {
    out=$1 cols=$2 rows=$3 keys=$4 title=$5
    shift 5
    TERM=xterm-256color
    export TERM
    sh -c "$keys" | script -qfc "stty cols $cols rows $rows; $BX $*" "$work/tty.log" >/dev/null 2>&1
    "$BX" stop >/dev/null 2>&1 || true
    # screens start with ESC[H; the view's last one ends where it leaves the
    # alternate screen
    awk 'BEGIN { RS = "\033\\[H" } { f[NR] = $0 }
         END { for (i = NR; i > 0; i--) if (f[i] ~ /\033\[J/ || i < NR) { s = f[i]; sub(/\033\[\?1049l.*/, "", s); printf "%s", s; exit } }' \
        "$work/tty.log" >"$work/frame"
    "$work/ansi2png" "$work/frame" "$out" "$cols" "$rows" "$font" "$title"
    echo "$out"
}

shot "$root/docs/bxtop-dataflow.png" 112 15 "sleep 9; printf q" \
    "bx run --focus walk --dataflow ./dataflow" \
    run --focus walk --dataflow "$work/dataflow" 60
shot "$root/docs/bxtop-functions.png" 112 13 "sleep 8; printf q" \
    "bx run ./hotspots 4 60" \
    run "$work/hotspots" 4 60
# d for the disassembly, then down to heavy's hot loop
shot "$root/docs/bxtop-disasm.png" 112 24 "sleep 5; printf d; sleep 1; printf jjjjjjjjjjjjjjjjjjjjjjj; sleep 4; printf q" \
    "bx run --focus heavy ./hotspots 4 60   (d: disassembly)" \
    run --focus heavy "$work/hotspots" 4 60
