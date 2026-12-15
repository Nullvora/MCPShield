# Nullvora launch site — deployment

This directory is the static production website for `nullvora.com`.

## Cloudflare Workers branch previews

The connected mcpshield Worker runs `npx wrangler preview` from the repository root on non-production branches. Keep the root `wrangler.jsonc` previews block, even when empty. Static assets come from this website directory. The asset allowlist excludes deployment notes and repository sources. Update it when adding public files.

Check the configuration locally from the repository root with `npx wrangler@4.173.1 deploy --dry-run`. This does not publish a deployment. Confirm the preview serves the home page and hero image and returns 404 for /DEPLOY.md and /pyproject.toml. Do not change production domains or routes as part of a preview check.

## Cloudflare Pages configuration (separate from Workers previews)

- Production branch: `main`
- Root directory: `website`
- Framework preset: None
- Build command: leave empty
- Build output directory: `.`

Cloudflare Pages should publish the files in this directory directly.

## Verification after deployment

- https://nullvora.com/
- https://nullvora.com/assets/hero-bg.jpg
- https://nullvora.com/sitemap.xml
- GitHub links point to https://github.com/Nullvora/MCPShield

## Launch notes

- MCPShield v1.1.1rc5 is a public beta available on PyPI.
- The runtime guard is defense in depth, not an OS sandbox.
- PyPI installation is verified on Windows, macOS and Linux. GHCR remains private; do not advertise anonymous registry pulls. Verify the live installation block and feedback links after deployment.
