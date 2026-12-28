# Caslink

Caslink is a self-hosted URL shortener written in Go. The server provides link creation and redirection, click analytics, QR codes, bulk link operations, user and organization accounts, custom domains, and a server-admin interface. Web pages are server-rendered with Go templates; JavaScript enhances selected interactions.

## Capabilities

- Short links with custom codes and configurable password, visibility, expiry, and targeting rules
- Click statistics with referrer, device, and GeoIP enrichment
- QR generation and CSV/JSON link import and export
- User accounts, API tokens, TOTP, passkeys, and organizations
- Custom domain verification and certificate management
- Server configuration, scheduled maintenance, backup, and moderation tools
- Optional billing with plans, subscriptions, invoices, and payment-provider integrations
- REST and GraphQL APIs, OpenAPI documentation, and API autodiscovery
- English, Spanish, Chinese, French, Arabic, German, Italian, and Japanese translations

Federation and other protocol integrations are described in [Integrations](integrations.md), including their current availability.

## Create a short link

The homepage is the link-shortening form. Guest creation is enabled on a fresh
installation; operators can require sign-in with
[`caslink.url.allow_anonymous_creation`](configuration.md#url-shortening).
Signed-in users can manage links from their dashboard. API link creation
requires a Bearer token.

## Start here

- [Install Caslink](installation.md)
- [Configure the server](configuration.md)
- [Use the API](api.md)
- [Manage the server](admin.md)
- [Review the security model](security.md)
- [Configure integrations](integrations.md)
- [Configure billing](billing.md)
- [Build and contribute](development.md)
- [Translate the interface](translating.md)

## License

Source: MIT. Binaries: GPL-3.0-or-later. See the [repository license](https://github.com/webappsgo/caslink/blob/main/LICENSE.md).
