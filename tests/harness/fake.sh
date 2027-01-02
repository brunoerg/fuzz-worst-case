#!/bin/sh
# Stands in for a harness binary in tests/compare.rs: logs its name and input.
# The input says how long to sleep, or to fail.
echo "$(basename "$0") $(basename "$1")" >> "$FAKE_LOG"
read -r command < "$1"
case $command in
fail) echo "assertion failed"; exit 77 ;;
"") ;;
*) sleep "$command" ;;
esac
