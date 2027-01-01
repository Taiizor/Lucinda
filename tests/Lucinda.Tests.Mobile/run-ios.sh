#!/usr/bin/env bash
# Runs the tests in a new iOS simulator. Usage: run-ios.sh <path of the .app directory>
set -u
log="$(mktemp)"
type="$(xcrun simctl list devicetypes | grep -o 'com.apple.CoreSimulator.SimDeviceType.iPhone-[0-9]*' | sort -t- -k2 -n | tail -n 1)"
device="$(xcrun simctl create lucinda-tests "$type")" || exit 1
trap 'xcrun simctl delete "$device"; rm -f "$log"' EXIT

# The build does not sign, see the project. It changes some libraries after they were signed, and the system ends processes that load them.
find "$1" -name '*.dylib' | while read -r library; do
    codesign --verify "$library" 2> /dev/null || codesign --force --sign - --timestamp=none "$library"
done
codesign --force --sign - --timestamp=none "$1"
codesign --verify --verbose "$1"

xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" "$1" || exit 1

# simctl ends with the application, but does not pass its exit code on.
xcrun simctl launch --console-pty "$device" io.github.taiizor.lucinda.tests 2>&1 | tr -d '\r' | tee "$log"
if grep -q 'Exit code: 0$' "$log"; then
    exit 0
fi

echo "The tests have failed, or the application has crashed."
xcrun simctl spawn "$device" log show --last 5m --style compact --predicate 'process CONTAINS "Lucinda"' | tail -n 60
find "$HOME/Library/Logs/DiagnosticReports" -name '*Lucinda*' -exec head -c 8000 {} \;
exit 1
