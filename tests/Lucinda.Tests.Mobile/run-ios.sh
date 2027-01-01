#!/usr/bin/env bash
# Runs the tests in a new iOS simulator. Usage: run-ios.sh <path of the .app directory>
set -u
log="$(mktemp)"
type="$(xcrun simctl list devicetypes | grep -o 'com.apple.CoreSimulator.SimDeviceType.iPhone-[0-9]*' | sort -t- -k2 -n | tail -n 1)"
device="$(xcrun simctl create lucinda-tests "$type")" || exit 1
trap 'xcrun simctl delete "$device"; rm -f "$log"' EXIT

xcrun simctl boot "$device"
xcrun simctl bootstatus "$device" -b
xcrun simctl install "$device" "$1" || exit 1

# simctl ends with the application, but does not pass its exit code on.
xcrun simctl launch --console-pty "$device" io.github.taiizor.lucinda.tests 2>&1 | tr -d '\r' | tee "$log"
grep -qx 'Exit code: 0' "$log"
