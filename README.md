# Prototype Pollution Report

Compares `npm audit` results over time for each framework's official packages. Requires Node 24+ and npm 11+; run `npm install` once for the Font Awesome icons.

- `node collect.js` adds today's snapshot to `data/snapshots/`, with one file per date.
- `node collect.js --months 12` backfills the first of each month for a year; dates can also be passed directly (`node collect.js 2025-06-01`), and `--only 11ty,astro` limits frameworks.
- `node collect.js --malware` only refreshes `data/malware.json`, the past malware OSV.dev lists for each framework's own packages (every collection updates it too).
- `node render.js` writes `index.html` and a JSON API of each framework's latest per-package audit results at `https://ppr.zachleat.dev/api/<framework>.json`, listed in `/api/index.json`.

Ecosystems are defined in `frameworks.js` as npm orgs (optionally narrowed by a `match` pattern) plus `include`/`exclude` lists. Deprecated, placeholder (`0.0.0`), nightly/edge/canary and platform-binary packages are skipped.

Past dates are point-in-time: packages resolve with `npm install --before`, and only advisories published by that date count (publish dates from OSV.dev, cached in `data/advisories.json`). Deprecated counts use today's status even for past dates, because npm doesn't record when a package was deprecated.

Provenance records which official packages' checked versions have an npm provenance attestation; the attestations themselves aren't verified.

Ecosystem installs use `--legacy-peer-deps` because official packages' peer ranges conflict; core packages are also audited alone with their required peers installed.

Next.js's precompiled `dist/compiled` packages are audited as regular dependencies, with versions read from the release tag's `package.json` files on GitHub. Vite's bundled packages, listed in its `LICENSE.md`, are audited the same way wherever Vite appears in the install tree, with versions read from the release tag's `pnpm-lock.yaml`.

Icons:

- [Font Awesome](https://fontawesome.com/)
- [Octicons](https://primer.style/octicons/) (MIT): provenance icon in `logos.js`
- [Simple Icons](https://simpleicons.org/) (CC0): Nuxt, Next.js, Astro, Gatsby, TanStack, Solid, Remix, Preact, Lit and Vite logos in `logos.js`
