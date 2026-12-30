# Contributing to @solidredact/core

Thank you for helping audit and harden local, zero-upload redaction.

## Developer Certificate of Origin (DCO-Only — No CLA)

This project uses the **Developer Certificate of Origin (DCO) v1.1** only. We do **not** require a Contributor License Agreement (CLA). By contributing, you certify your right to submit the code under `AGPL-3.0-or-later`.

Sign off every commit with:

```bash
git commit -s -m "fix(lexer): handle nested object streams"
```

Which appends:

```text
Signed-off-by: Your Name <you@example.com>
```

## DCO Text (v1.1)

By making a contribution to this project, I certify that:

1. The contribution was created in whole or in part by me and I have the right to submit it under the open source license indicated in the file; or
2. The contribution is based upon previous work that, to the best of my knowledge, is covered under an appropriate open source license and I have the right under that license to submit that work with modifications, whether created in whole or in part by me, under the same open source license (unless I am permitted to submit under a different license), as indicated in the file; or
3. The contribution was provided directly to me by some other person who certified (1), (2), or (3) and I have not modified it.
4. I understand and agree that this project and the contribution are public and that a record of the contribution (including all personal information I submit with it, including my sign-off) is maintained indefinitely and may be redistributed consistent with this project or the open source license(s) involved.

## Clean-Room & Security Rules

1. **Zero DOM & Zero Network**: Files under `src/` must never reference `window`, `document`, `HTMLElement`, `localStorage`, `navigator`, `fetch`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, `EventSource`, or any `http(s)://` URL.
2. **Fail-Closed Default**: When a PDF is encrypted, truncated, malformed, or uses an unsupported stream filter, return `verdict: 'NOT_CHECKED_FAIL_CLOSED'` — never `CLEAN`.
3. **Never Commit Real Sensitive Documents**: Use synthetic canaries from `tests/fixtures.mjs` only.
4. **Tests Before PR**: Run `npm test` and `npm run forensics` locally and confirm all assertions pass.
