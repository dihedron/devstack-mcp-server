```mermaid
flowchart TB
    cmd["cmd/devstack-mcp-server (go-flags)"] --> serve["command/serve"]
    serve --> tools["tools: schemas, orchestration, rollback"]
    tools --> policy["policy: pure functions"]
    tools --> devstack["devstack: client over gophercloud"]
    tools --> keys["keys: generate, parse, store"]
    tools --> audit["audit: JSON Lines"]
    serve --> config["config: policy file and clouds.yaml"]
    devstack --> cloud["Keystone, Nova, Neutron, Glance, Cinder"]
```
