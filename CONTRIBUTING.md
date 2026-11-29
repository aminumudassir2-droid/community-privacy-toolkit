# Contributing

Thank you for helping make basic security checks more accessible.

- Never publish passwords, API keys, private URLs, personal information or confidential security findings.
- Report suspected vulnerabilities privately using the contact method on the maintainer's GitHub profile.
- Explain the issue, expected behaviour and safe reproduction steps.

## Development

Requires Node.js 18.17 or newer.

```bash
npm test
npm run audit -- https://example.org
```

Keep changes small and documented. Add automated tests for new checks. Do not add invasive scanning, credential collection, crawling or exploit behaviour without a documented threat model and maintainer review.

Design principles: safe defaults, explicit authorisation, minimal requests, no page-content collection, clear explanations and accessible local-language support.
