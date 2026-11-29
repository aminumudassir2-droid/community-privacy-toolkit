# Community Privacy & Security Toolkit

An open-source, passive first-check security audit for small organisations, community groups, nonprofits and early-stage digital products.

The initial tool makes one HTTP(S) request to a website you are authorised to assess and checks visible response headers: HTTPS/HSTS, Content Security Policy, clickjacking protection, MIME-sniffing protection, Referrer Policy, Permissions Policy and basic cookie flags.

It does not exploit vulnerabilities, crawl pages, submit forms, test passwords, or inspect page content. It is not a penetration test or compliance certification.

## Quick start

Requirements: Node.js 18.17 or newer. No third-party packages are required.

```bash
npm test
npm run audit -- https://example.org
npm run audit -- https://example.org --json
```

Only assess websites you own or have explicit permission to assess. The tool makes one GET request, does not follow redirects, and does not read or store response bodies.

## Project goals

1. Make basic security checks understandable to organisations without an in-house security team.
2. Provide transparent, repeatable checks that run locally.
3. Keep the tool lightweight, dependency-free and accessible.
4. Develop with feedback from small organisations and community groups.

## Status and limitations

Early prototype; response-header checks only. It has not been independently security-audited. Results are indicative and must not be treated as a security certification.

## Roadmap

- [x] Initial passive HTTP header checks
- [x] Basic automated tests
- [ ] Hausa and other local-language explanations
- [ ] Exportable, privacy-preserving reports
- [ ] Community feedback and usability testing
- [ ] Documented threat model and independent review

## Public-benefit commitment

The toolkit is intended to remain usable without purchasing FACE UNITY or any other commercial product. It is released under Apache License 2.0. Do not submit private URLs, credentials, personal data or confidential security findings in public issues.

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

This project is independent and is not affiliated with or endorsed by Mozilla Foundation.
