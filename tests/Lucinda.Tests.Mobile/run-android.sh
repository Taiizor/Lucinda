#!/usr/bin/env bash
# Runs the tests on the Android device or emulator that is connected. Usage: run-android.sh <path of the APK>
set -u
package=io.github.taiizor.lucinda.tests
log="$(mktemp)"
trap 'rm -f "$log"' EXIT

adb install -r "$1" || exit 1
adb logcat -G 16M
adb logcat -c
timeout 1500 adb shell am instrument -w "$package/io.github.taiizor.lucinda.TestInstrumentation"
adb logcat -d -v raw -s Lucinda | tr -d '\r' > "$log"
cat "$log"
if ! grep -qx 'Exit code: 0' "$log"; then
    # For example a crash before the first test
    adb logcat -d -v time '*:E' | tail -n 100
    exit 1
fi
