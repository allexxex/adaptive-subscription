# Private adaptive rule origin on Cloudflare

One Worker with one SQLite Durable Object serves a single publisher's routing decisions. Keep your existing subscription and selected exit on each device. This origin never needs node credentials. It stores routing domains, ports, path preferences and snapshot metadata. Protect the domain list and both capabilities. GitHub Pages alone cannot implement the authenticated write endpoint.

## Installation

Use the Cloudflare Workers Free plan with SQLite storage. This project does not provision paid resources. Review [plan quotas](https://developers.cloudflare.com/durable-objects/platform/pricing/) and [Worker limits](https://developers.cloudflare.com/workers/platform/limits/) before deploying. Neither a dedicated server nor a custom domain is required.

Use Node 26 in the `cloudflare` directory. From a full checkout, run `go -C core mod download` at the repository root to populate the Go cache for the offline interoperability fixture. This is unnecessary for deployment alone.

```sh
npm ci --ignore-scripts
npm run check
npm test
```

The tests start isolated local Wrangler processes with temporary credentials and SQLite state. Set `CVA_TEST_CORE` to an absolute path to this edition's compiled core to exercise its real publisher. A Worker-only download can run `node --test test/origin.test.mjs` without the Go repository.

## Private deployment

1. Choose a unique name in `wrangler.jsonc` before the first deployment. Use the same name, account, binding, migration and object ID on updates. Renaming the Worker can create a separate empty namespace.
2. Authorize Wrangler on your machine using `npx wrangler login`. Select the intended account. If necessary set `CLOUDFLARE_ACCOUNT_ID` privately in the shell.
3. Generate two different random 32-byte secrets, for example by running `openssl rand -hex 32` twice in a private terminal. Put them in a private JSON object with string keys `RULE_WRITE_TOKEN` and `RULE_READ_TOKEN`. Each accepts 32–256 ASCII letters, digits, underscores or hyphens. Keep the file outside this checkout, restrict it to your user and never serve its directory. See [Cloudflare secret bindings](https://developers.cloudflare.com/workers/configuration/secrets/).
4. Run `npm run deploy -- --secrets-file /absolute/private/path/keys.json`. Use a private local path, never inline secrets. A later `npm run deploy` preserves configured secrets. Missing or invalid bindings return 503. Use the HTTPS workers.dev hostname printed by Wrangler or a dedicated custom hostname at the URL root. The Worker derives the update URL from the actual request origin. No PUBLIC_BASE_URL setting is required. Use only hostnames you control. Disable any logging of URL paths, headers and bodies, and avoid cache rules overriding no-store.
5. Open the learning desktop's private `rule-publisher/admin.url`. Select the scope, enter the HTTPS base URL and both credentials, save and publish. Start with one synthetic exact domain. Confirm that changing DIRECT to PROXY removes it from the direct provider and updates the proxy and phone files. Withdraw and refresh all clients to remove the test exception. Scheduled upload is opt-in. The desktop uploader uses its own product User-Agent.
6. Import the generated links from the client tab. Never distribute the write key. Treat read URLs as passwords. Rotating the read token changes those URLs; update every client. Revoking publishes a complete snapshot with only protected defaults. It cannot erase cached rules from disconnected clients or historical provider backups.

For local manual testing, place two temporary KEY=value lines in `.dev.vars` using the two secret names above and run `npm run dev`. Use only synthetic domains. Wrangler's development console may display paths, so never test with production credentials. The desktop includes an independent built-in loopback test origin. Its UI accepts HTTPS for a remote site.

## Protocol and operational limits

- Authenticated GET and PUT at `/v1/rules` use Bearer write authorization. A paired read-token SHA-256 hash is returned in `X-Read-Hash` even for the initial authenticated 404. PUT returns 204 after a complete commit. A stale or conflicting version returns 409. Identical resubmission is idempotent. Arbitrary increasing Go uint64 values, including jumps, use BigInt and decimal SQLite TEXT.
- Private GET and HEAD at `/s/<read-token>/direct.yaml`, `/s/<read-token>/proxy.yaml` and `/s/<read-token>/shadow.conf` expose a strong content ETag. Conditional requests can return 304. Only the Shadowrocket file contains its own read URL. The template is stored without credentials and filled on read.
- One synchronous transaction compares versions and replaces the canonical snapshot and all rendered chunks. Failed validation leaves prior content intact. The active version has no scheduled expiry. Separate downloads are independent; refresh both Mihomo providers after a correction. Use the proxy provider first. TCP rules keep exact host and port. The four protected suffixes always use PROXY in these exports.
- The protocol caps uploads at 8 MiB and 20,000 rules. Actual service capacity depends on Cloudflare CPU, request and storage quotas. Offline maximum-size fixtures do not certify throughput on the Free tier. If necessary use the standalone Go origin. An exhausted quota can prevent reads or writes. Monitor the desktop's upload status.
- Consumers do not learn locally. Reassess direct exceptions when changing networks. Shadowrocket background scheduling and physical iOS operation require on-device testing. This service has no multi-user isolation. Use a separate deployment and separate credentials for each independent publisher.

The application, modified core, Go reference implementation, test fixtures and licenses are in the corresponding release source archive. No API credentials or runtime snapshots are required in source control.

## TODO

- [ ] Multi-user isolation on a shared site. Give each user independent read and write credentials, a separate rule namespace and version history, and permissions that prevent cross-user reads, writes and revocations. This release supports one publisher per deployment.
