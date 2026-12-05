"""An MCP client for the service test, run in the lab VM: one JSON-RPC session
through "devstack-mcp-server connect".

usage: client.py [--hold SECONDS] [TOOL JSON_ARGUMENTS]...
Prints one JSON line with the tool names, then one per call.
"""

import json
import subprocess
import sys
import time

args = sys.argv[1:]
hold = 0.0
if args[:1] == ["--hold"]:
    hold, args = float(args[1]), args[2:]

server = subprocess.Popen(["devstack-mcp-server", "connect"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def send(message):
    server.stdin.write(json.dumps(message) + "\n")
    server.stdin.flush()


def ask(ident, method, params):
    send({"jsonrpc": "2.0", "id": ident, "method": method, "params": params})
    for line in server.stdout:
        answer = json.loads(line)
        if answer.get("id") == ident:
            return answer
    sys.exit("the service closed the connection")


ask(1, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "lab", "version": "0"}})
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
print(json.dumps([t["name"] for t in ask(2, "tools/list", {})["result"]["tools"]]), flush=True)
for number, (tool, arguments) in enumerate(zip(args[::2], args[1::2]), start=3):
    result = ask(number, "tools/call", {"name": tool, "arguments": json.loads(arguments)})["result"]
    print(json.dumps({"tool": tool, "error": result.get("isError", False), "text": result["content"][0]["text"]}), flush=True)
time.sleep(hold)
server.stdin.close()
sys.exit(server.wait(timeout=30))
