# inyector — authorized security testing

`inyector` is an open-source, Docker-based SQL injection assessment project by [TribuCibernetica](https://www.tribucibernetica.com/). It brings reconnaissance, scan orchestration, and report generation together for **authorized assessments and isolated training labs**. It is not a hosted scanning service.

- **Repository:** [TribuCibernetica/inyector](https://github.com/TribuCibernetica/inyector)
- **Project listing:** [TribuCibernetica tools](https://www.tribucibernetica.com/herramientas/)
- **License:** MIT (see `LICENSE`)
- **Runtime:** Docker; Python 3.11 application

## Intended audience

Security engineers, application owners, and students working in local labs or on systems covered by explicit written authorization. Before assessing a production service, agree on scope, timing, rate limits, data handling, and stop conditions with its owner.

## Transparency and data handling

The core scanner communicates with the configured target. Optional integrations can send data elsewhere: the Gemini assistant transmits target context and response excerpts to Google's Gemini API when enabled. Review the project README and your organization's rules before enabling it. Treat reports, cookies, and scan logs as sensitive; redact them before sharing.

## Learn more

See the repository [README](https://github.com/TribuCibernetica/inyector#readme) for documented capabilities, Docker setup, tests, and limitations. Start with the project's included local integration labs rather than public or third-party systems.

This overview is informational and does not grant authorization to test any system. Use is limited to systems you own or are explicitly authorized to assess. See [SECURITY.md](../SECURITY.md) and [CONTRIBUTING.md](../CONTRIBUTING.md) for reporting and contribution guidance.
