#!/usr/bin/env bash
# Time the original and the rewritten harness on the generated input.
# See "Timing" in README.md.

set -u

usage() {
    cat <<EOF
usage: compare.sh [-n <N>] <ORIGINAL> <REWRITTEN> <INPUT> [<EXTRA>...]

Times both harness binaries, which must run the input file that they get as
their only argument, like libFuzzer does.

  <ORIGINAL>   runs <INPUT>, as written by \`record -o <INPUT>\`
  <REWRITTEN>  runs <INPUT>.rewritten, written by the same command
  <EXTRA>...   more inputs for <ORIGINAL>; also runs <EXTRA>.rewritten with
               <REWRITTEN> if that file exists
  -n <N>       number of timed runs of each (default: 10)
EOF
}

die() {
    echo "error: $*" >&2
    exit 1
}

runs=10
while getopts "n:h" flag; do
    case $flag in
    n) runs=$OPTARG ;;
    h) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
if [ $# -lt 3 ]; then
    usage >&2
    exit 1
fi
[[ $runs =~ ^[1-9][0-9]*$ ]] || die "-n needs a positive number, not '$runs'"
[ -n "${EPOCHREALTIME:-}" ] || die "this script needs bash 5 or newer"

# Neither search PATH for the binaries nor take a file name for an option.
with_dir() {
    case $1 in
    */*) printf '%s' "$1" ;;
    *) printf './%s' "$1" ;;
    esac
}
original=$(with_dir "$1")
rewritten=$(with_dir "$2")
input=$(with_dir "$3")
shift 3
for binary in "$original" "$rewritten"; do
    [ -f "$binary" ] && [ -x "$binary" ] || die "$binary is not an executable file"
done
[ -f "$input.rewritten" ] || die "$input.rewritten not found; \`record -o $input\` writes both files"

tmp=$(mktemp -d) || die "cannot create a temporary directory"
trap 'rm -rf "$tmp"' EXIT
: > "$tmp/empty"

# One entry per row of the table.
harnesses=() binaries=() inputs=() names=()
add() {
    [ -f "$3" ] && [ -r "$3" ] || die "cannot read $3"
    harnesses+=("$1") binaries+=("$2") inputs+=("$3") names+=("$4")
}
add original "$original" "$input" "$input"
add rewritten "$rewritten" "$input.rewritten" "$input.rewritten"
add original "$original" "$tmp/empty" "(empty)"
for extra in "$@"; do
    extra=$(with_dir "$extra")
    add original "$original" "$extra" "$extra"
    [ ! -f "$extra.rewritten" ] || add rewritten "$rewritten" "$extra.rewritten" "$extra.rewritten"
done

# Run row $1 and set `elapsed` to its wall time in microseconds.
run() {
    local start end status
    start=$EPOCHREALTIME
    "${binaries[$1]}" "${inputs[$1]}" < /dev/null > "$tmp/log" 2>&1
    status=$?
    end=$EPOCHREALTIME
    if [ $status -ne 0 ]; then
        tail -n 20 "$tmp/log" >&2
        die "the ${harnesses[$1]} harness failed on ${names[$1]} (exit code $status)"
    fi
    # The decimal separator depends on the locale.
    elapsed=$((${end//[!0-9]/} - ${start//[!0-9]/}))
}

# Round 0 fills the caches and is not counted. Taking turns spreads a change in
# the load of the machine over all rows.
for ((round = 0; round <= runs; ++round)); do
    for row in "${!inputs[@]}"; do
        run "$row"
        [ "$round" -eq 0 ] || echo "$elapsed" >> "$tmp/times.$row"
    done
done

echo "$runs timed runs each; ratio = median / median of the first row"
printf '%-10s %12s %12s %8s  %s\n' harness "median ms" "min ms" ratio input
for row in "${!inputs[@]}"; do
    read -r median min < <(sort -n "$tmp/times.$row" | LC_ALL=C awk '
        { t[NR] = $1 }
        END { print (t[int((NR + 1) / 2)] + t[int(NR / 2) + 1]) / 2, t[1] }')
    [ "$row" -ne 0 ] || first=$median
    LC_ALL=C awk -v harness="${harnesses[$row]}" -v median="$median" -v min="$min" -v first="$first" 'BEGIN {
        ratio = first > 0 ? sprintf("%.2f", median / first) : "-"
        printf "%-10s %12.2f %12.2f %8s  ", harness, median / 1000, min / 1000, ratio
    }'
    printf '%s\n' "${names[$row]}"
done
