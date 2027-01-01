#!/usr/bin/env bash
# Searches for inputs that the parsers do not expect. Needs afl-fuzz (package afl++) and the .NET tool SharpFuzz.CommandLine.
# Usage: run.sh <seconds per target> <output directory> [target ...]
# The output directory must not exist. Findings are copied to <output>/findings/<target>. Look at one with
#   dotnet run --project tests/Lucinda.Tests.Fuzz -- replay <target> <file>
# and add it to tests/Lucinda.Tests/Fuzzing/Regressions/<target> after the error is fixed.
set -eu
seconds="$1"
output="$2"
shift 2
project="$(cd "$(dirname "$0")" && pwd)"
mkdir "$output"
output="$(cd "$output" && pwd)"

dotnet publish "$project" -c Release -o "$output/program" -v quiet
sharpfuzz "$output/program/Lucinda.dll"
sharpfuzz "$output/program/Lucinda.BouncyCastle.dll"
sharpfuzz "$output/program/Lucinda.KeyTransparency.dll"
targets="$(dotnet "$output/program/Lucinda.Tests.Fuzz.dll" seeds "$output/seeds")"
[ $# -eq 0 ] || targets="$*"

export AFL_SKIP_BIN_CHECK=1 AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_NO_AFFINITY=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
fuzz() {
    afl-fuzz -V "$1" -t 10000 -m none -i "$2/seeds/$3" -o "$2/$3" -- dotnet "$2/program/Lucinda.Tests.Fuzz.dll" fuzz "$3" > "$2/$3.log" 2>&1 || true
}
export -f fuzz
echo "$targets" | tr ' ' '\n' | xargs -P "$(nproc)" -I{} bash -c 'fuzz "$@"' _ "$seconds" "$output" {}

value() {
    sed -n "s/^$2 *: *//p" "$1"
}

failed=0
printf '%-22s %10s %8s %9s %6s\n' target inputs paths findings hangs
for target in $targets; do
    stats="$output/$target/default/fuzzer_stats"
    if [ ! -f "$stats" ]; then
        printf '%-22s did not start\n' "$target"
        tail -n 15 "$output/$target.log"
        failed=1
        continue
    fi

    findings="$(value "$stats" saved_crashes)"
    hangs="$(value "$stats" saved_hangs)"
    inputs="$(value "$stats" execs_done)"
    printf '%-22s %10s %8s %9s %6s\n' "$target" "$inputs" "$(value "$stats" corpus_count)" "$findings" "$hangs"

    # A fuzzer that does nothing would find nothing as well.
    if [ "$findings" != 0 ] || [ "$hangs" != 0 ] || [ "$inputs" -lt 20 ]; then
        failed=1
        mkdir -p "$output/findings/$target"
        number=0
        find "$output/$target/default/crashes" "$output/$target/default/hangs" -type f -name 'id*' | head -n 3 |
            while read -r found; do
                # AFL++ uses characters in the names that Windows does not know.
                number=$((number + 1))
                file="$output/findings/$target/$number"
                cp "$found" "$file"
                dotnet "$output/program/Lucinda.Tests.Fuzz.dll" replay "$target" "$file" 2>&1 | cut -c 1-1500 | head -n 12 || true
            done
    fi
done

exit "$failed"
