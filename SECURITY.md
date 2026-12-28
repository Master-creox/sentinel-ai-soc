# Security Policy

SentinelAI is an autonomous AI SOC **prototype** that monitors **simulated** network traffic. It is not a production security product yet, and its detection/response behaviour should be evaluated in a lab or demo environment only.

## Reporting a vulnerability

If you find a security issue in this repository:

1. Please do **not** open a public issue with exploit details.
2. Contact the maintainer privately through GitHub first, with a short description, the affected file or endpoint, and steps to reproduce in a test environment.
3. Give the maintainer reasonable time to fix the issue before disclosing it publicly.

## Scope and safe use

- Test only on systems and networks you own or have explicit written permission to test.
- Do not point this tool at third-party systems, and do not use its blocking/response features on production traffic.
- Never commit real API keys, tokens, passwords, or private network data to this repository. Use environment variables for secrets.

## Supported versions

Only the latest code on the `main` branch is supported. Older commits and forks may not receive fixes.
