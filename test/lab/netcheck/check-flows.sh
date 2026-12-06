#!/bin/sh
# check-flows.sh open|closed BUNDLE...
# open:   every check of the bundles must pass.
# closed: every check must time out. A refusal means the packet got through.
# Needs netcheck and jq. Exit 0: all as expected; 1: not; 2: usage or tool error.
set -u
mode="${1:-}"
[ "$mode" = open ] || [ "$mode" = closed ] || { echo "usage: $0 open|closed BUNDLE..." >&2; exit 2; }
shift
[ "$#" -gt 0 ] || { echo "usage: $0 open|closed BUNDLE..." >&2; exit 2; }
command -v netcheck >/dev/null && command -v jq >/dev/null || { echo "netcheck and jq are needed" >&2; exit 2; }

report=$(netcheck --format=json "$@") ; status=$?
[ "$status" -le 2 ] && [ -n "$report" ] || { echo "netcheck failed to run (exit $status)" >&2; exit 2; }

if [ "$mode" = open ]; then
	echo "$report" | jq -r '.[].results[] | "\(if .status == "passed" then "ok   " else "FAIL " end) \(if .check.name then .check.name + " " else "" end)\(.check.address)\(if .error then ": " + .error else "" end)"'
	echo "$report" | jq -e 'all(.[].results[]; .status == "passed")' >/dev/null
	exit $?
fi

# closed: classify by the error text
echo "$report" | jq -r '.[].results[] |
	(if .status == "passed" then "LEAK   connected"
	 elif (.error // "") | test("i/o timeout|deadline exceeded|timed out") then "ok     blocked (timeout)"
	 elif (.error // "") | test("refused") then "LEAK   refused: the packet reached the machine"
	 else "ERROR  " + (.error // "unknown") end) + " \(if .check.name then .check.name + " " else "" end)\(.check.address)"'
echo "$report" | jq -e 'all(.[].results[]; .status == "failed" and ((.error // "") | test("i/o timeout|deadline exceeded|timed out")))' >/dev/null
