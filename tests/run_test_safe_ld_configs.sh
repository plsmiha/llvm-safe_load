#!/bin/bash
# Compile test_safe_ld_configs.c with every SLH config and print, for each
# function, every load in order: S = safe_* (hardened), P = plain.
# Usage: ./run_test_safe_ld_configs.sh [opt-level]     (default -O2)
cd "$(dirname "$0")"
OPT=${1:--O2}
B=../build/bin
OUT=out/safe_ld_configs
mkdir -p $OUT

ON="-mllvm -riscv-slh"; CST="-mllvm -riscv-slh-opt-const"
ANY="-mllvm -riscv-slh-opt-dependent-anyof"; ALL="-mllvm -riscv-slh-opt-dependent-allof"
declare -A F=( [noflag]="" [naive]="$ON" [const]="$ON $CST" [anyof]="$ON $ANY"
               [anyofconst]="$ON $ANY $CST" [allof]="$ON $ALL" [allofconst]="$ON $ALL $CST" )
CFGS="noflag naive const anyof anyofconst allof allofconst"

for c in $CFGS; do
  $B/clang --target=riscv64-unknown-elf -march=rv64gc -mabi=lp64d -mcmodel=medany \
    $OPT ${F[$c]} -S test_safe_ld_configs.c -o $OUT/$c.s || exit 1
done

python3 -I - $OUT $CFGS <<'EOF'
import re, sys
out, cfgs = sys.argv[1], sys.argv[2:]
LD = re.compile(r'^\t(safe_)?(lb|lh|lw|ld|lbu|lhu|lwu|flw|fld)\t(.*)$')
def parse(path):
    funcs, cur = {}, None
    for line in open(path):
        m = re.match(r'^([A-Za-z_]\w*):', line)
        if m and not line.startswith('.'):
            cur = m.group(1); funcs[cur] = []; continue
        if cur is None: continue
        if re.match(r'^\.LBB\d+_\d+:', line):
            funcs[cur].append(('block', line.split(':')[0])); continue
        if re.match(r'^\t(call|tail)\t', line):
            funcs[cur].append(('call', line.split()[1])); continue
        m = LD.match(line)
        if m:
            funcs[cur].append(('load', ('S' if m.group(1) else 'P'), m.group(2) + ' ' + m.group(3).split('#')[0].strip()))
    return funcs
asm = {c: parse(f'{out}/{c}.s') for c in cfgs}
hdr = ''.join(f'{c:>11}' for c in cfgs[1:])
W = max(len(x[2]) for f in asm['noflag'].values() for x in f if x[0] == 'load')
for fn, items in asm['noflag'].items():
    print(f'\n== {fn}')
    print(f'   {"load (noflag)":{W+4}}{hdr}')
    loads = {c: [x for x in asm[c][fn] if x[0] == 'load'] for c in cfgs}
    k = 0
    for it in items:
        if it[0] == 'block': print(f'   {it[1]}:'); continue
        if it[0] == 'call':  print(f'   -- call {it[1]}'); continue
        row = ''.join(f'{loads[c][k][1]:>11}' if k < len(loads[c]) else f'{"?":>11}' for c in cfgs[1:])
        print(f'   L{k+1:<2} {it[2]:{W}}{row}')
        k += 1
    for c in cfgs:
        if len(loads[c]) != len(loads['noflag']):
            print(f'   !! {c}: {len(loads[c])} loads vs {len(loads["noflag"])} in noflag')
EOF

