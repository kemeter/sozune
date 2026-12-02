# Security Policy

## Supported versions

Security fixes are made on `main` and shipped in the next release. Only the latest release receives them; upgrade to it before reporting.

| Version          | Supported |
| ---------------- | --------- |
| Latest release   | Yes       |
| Older releases   | No        |

## Reporting a vulnerability

**Please do not report security vulnerabilities through public issues, pull requests or discussions.**

Report them privately through GitHub: open the repository's [Security tab](https://github.com/kemeter/sozune/security) and click **Report a vulnerability**.

If you cannot use GitHub, email [security+sozune@kemeter.io](mailto:security+sozune@kemeter.io).

Include as much as you can:

- the affected version or commit;
- the component involved (proxy, a middleware, a provider, ACME, the REST API, the dashboard, the CLI);
- the impact, and the configuration needed to reach it (listeners, routes, labels, middlewares, API users and roles);
- the steps to reproduce it.

## What to expect

- An acknowledgement of your report within 7 days.
- An assessment, and a fix or mitigation plan, as soon as the issue is confirmed.
- Credit in the advisory and the changelog once the fix is released, unless you prefer to stay anonymous.

Please give us reasonable time to release a fix before disclosing the issue publicly.

## Scope

Sōzune sits in front of your services, so a report is most useful when it crosses a boundary Sōzune is meant to enforce, for example:

- reaching a backend or a route that a middleware (basic auth, forward auth, IP allow list) should protect;
- sending a request to a backend other than the one its route selects;
- acting on the REST API beyond a user's role, or without credentials;
- obtaining or serving a certificate for a domain that should not get one, or reading certificates and private keys;
- making Sōzune stop serving traffic with requests a client can send.

The following are out of scope: exposing the REST API, the dashboard or the metrics listener beyond loopback without access control, vulnerabilities in the backends Sōzune routes to, and vulnerabilities in Sōzu itself, which should be reported to the [Sōzu project](https://github.com/sozu-proxy/sozu).
