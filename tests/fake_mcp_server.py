"""A tiny MCP server for tests. `new` as an argument means no handshake."""

import json
import sys

NEW = "new" in sys.argv[1:]
STRING = {"type": "string"}


def tool(name, *arguments):
    schema = {
        "type": "object",
        "properties": dict.fromkeys(arguments, STRING),
        "required": list(arguments),
    }
    return {"name": name, "description": name, "inputSchema": schema}


TOOLS = [tool("read_file", "path"), tool("delete_all"), tool("say", "text")]

for line in sys.stdin:
    message = json.loads(line)
    method, params = message.get("method"), message.get("params", {})
    if "id" not in message:
        continue
    reply = {"jsonrpc": "2.0", "id": message["id"]}
    if method == "initialize" and not NEW:
        reply["result"] = {
            "protocolVersion": params["protocolVersion"],
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "fake", "version": "1"},
        }
    elif method == "tools/list":
        reply["result"] = {"tools": TOOLS}
        if NEW:
            reply["result"] |= {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}
    elif method == "tools/call":
        text = params["arguments"].get("text") or json.dumps(params)
        reply["result"] = {"content": [{"type": "text", "text": text}]}
    else:
        reply["error"] = {"code": -32601, "message": "unknown method"}
    print(json.dumps(reply), flush=True)
