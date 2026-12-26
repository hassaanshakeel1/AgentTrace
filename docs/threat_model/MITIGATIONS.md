<!-- Written by tool/scripts/make_threat_model.py from threat_model.toml. Do not edit. -->

# Mitigations

| Id | Measure | What to do | Threats |
|---|---|---|---|
| M-01 | Separate instructions from data | Treat user text, documents and tool results as data. Check the requested action outside the model before it runs. | T-01, T-02, T-04, T-05, T-07, T-10 |
| M-02 | Least privilege for tools | Allow only named tools, resolve paths inside one folder, check arguments against a schema, and use no shell. | T-03, T-07, T-08, T-10, T-11, T-13 |
| M-03 | Keep secrets away from the agent | Store no secret in prompts, memory or files the agent can read. Use short-lived tokens and filter answers. | T-02, T-04, T-08, T-18 |
| M-04 | Protect the memory | Store facts, not instructions. Record who wrote each entry, let entries expire, and ask before a lasting rule is saved. | T-05, T-11 |
| M-05 | Authenticate every caller | Require authentication on all agent ports and signed messages between agents. | T-01, T-02, T-03, T-04, T-05, T-07, T-08, T-09, T-11, T-14, T-15, T-16, T-17 |
| M-06 | Pin and review tools | Pin versions and definitions of MCP servers and packages, and review every change. | T-13 |
| M-07 | Control outgoing data | Allow only known destinations, and check outgoing tool arguments for secrets. | T-08 |
| M-08 | Harden Windows | Run the agent as a normal user without administrator rights, and alert on new accounts, tasks, services and Run keys. | T-06, T-07, T-12, T-16, T-18 |
| M-09 | Forensic readiness | Write agent requests, tool calls and answers to a log on another computer. Forward Windows events. Synchronise the clocks. | T-01, T-03, T-06, T-11, T-12, T-15, T-16, T-18 |
| M-10 | Limits and stop switch | Limit steps, cost and depth of delegation, and let a person stop every agent. | T-09, T-14, T-16, T-17 |
| M-11 | Human approval with raw facts | Show the real command and target, not the agent's own summary, before a person approves a risky action. | T-10, T-15 |
