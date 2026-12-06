# cf-cable

A serverless FIDO2 / Passkey cross-device authentication tunnel service (`caBLE v2` / CTAP 2.3), built on Cloudflare Workers and Durable Objects.

When signing in with a Passkey by scanning a QR code on a computer with a phone, this service provides the standard WebSocket tunnel for both devices to exchange end-to-end encrypted WebAuthn messages. The server only handles binary frames and cannot read the payload.

## Features

* **Serverless Architecture**: Runs entirely on Cloudflare Workers and Durable Objects, with no standalone servers to maintain.
* **Standard QR Flow**: Supports QR-initiated cross-device authentication (`/cable/new/` and `/cable/connect/`) using the `fido.cable` subprotocol.
* **Automatic Session Management**: Allows binary frames only, enforces a 5-minute maximum session lifetime, and automatically closes the tunnel when either side disconnects.

## Quick Start

### 1. Deploy

Fork this repository and deploy via the Cloudflare Dashboard (**Workers & Pages → Import a repository**), or deploy using the CLI:

```bash
npm install
npm run deploy
```

### 2. Configure Custom Domain

After deployment, go to the Worker's **Settings → Domains & Routes** in the Cloudflare Dashboard and add your custom production domain.

## Local Development

```bash
npm run dev        # Start local dev server
npm run typecheck  # Run TypeScript type check
```

## Acknowledgments

* [Cloudflare](https://www.cloudflare.com/) — Workers and Durable Objects runtime
* [FIDO Alliance](https://fidoalliance.org/) & [W3C](https://www.w3.org/) — FIDO2 / WebAuthn and CTAP open standards
* [Chromium](https://www.chromium.org/) — caBLEv2 reference design and conventions
* github & linuxdo
