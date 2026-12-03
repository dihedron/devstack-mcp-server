```mermaid
flowchart LR
    client["MCP client (LLM host)"] -- "MCP over stdio" --> server["devstack-mcp-server serve"]
    server -- "HTTPS, Keystone token" --> cloud["DevStack (OpenStack) APIs"]
```
