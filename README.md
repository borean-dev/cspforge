# CSPForge

> Audit Content Security Policy and HTTP security headers in CI for XSS and script bypasses.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://cspforge.borean.dev](https://cspforge.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/cspforge@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_csp_policy`
- `build_strict_csp`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
