```mermaid
sequenceDiagram
    participant A as Agent
    participant T as create_server
    participant P as Policy
    participant C as Cloud
    A->>T: arguments
    T->>P: limits, allow-lists, quotas, existing ports and volumes
    P-->>T: verdict (no cloud change so far)
    T->>C: key pair
    T->>C: security group and its TCP/22 rules
    T->>C: server (existing ports and volumes in the boot request)
    T->>C: poll until ACTIVE, with progress notifications
    T->>C: floating IP on the server's port
    T-->>A: address, ssh_user, ssh_command, inventory
    Note over T,C: a failure after a step: release what this call attached, remove what this call created, on a context of its own
```
