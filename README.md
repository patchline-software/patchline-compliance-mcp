# Patchline Open-Source EU Compliance Toolkit (EAA + CRA)

<!-- mcp-name: io.github.patchline-software/patchline-compliance-mcp -->

[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Patchline%20EU%20CRA%20Gate-2ea44f?logo=github)](https://github.com/marketplace/actions/patchline-eu-cra-sbom-gate)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-Active%20v1.2.0-2563eb)](https://registry.modelcontextprotocol.io/v0.1/servers?search=patchline-software)
[![License: MIT](https://img.shields.io/badge/License-MIT-slate.svg)](LICENSE)

Deterministic open-source CLI tools, GitHub Action, and live Streamable-HTTP Model Context Protocol (MCP) server for two active European Union engineering mandates:

1. **European Accessibility Act (Directive (EU) 2019/882) & WCAG 2.2 AA for Shopify OS 2.0**:
   - `scanner/audit_store.py`: headless Chromium + official `axe-core` storefront diagnostic checking WCAG 2.2 AA DOM violations, `/pages/accessibility` Annex V conformance, and legacy third-party overlay widgets.
   - Free browser EAA Annex V HTML generator: https://patchline-af3.pages.dev/#statement-generator
   - Commercial drop-in Shopify theme remediation kit ($49 one-time): https://patchlineeaa.gumroad.com/l/shopify-eaa-kit

2. **EU Cyber Resilience Act (Regulation (EU) 2024/2847, Article 14) SBOM & CISA KEV Gate**:
   - `cra-cli/cra_guard.py` + root `action.yml`: zero-dependency Python 3.11+ CLI and GitHub Action generating spec-valid **CycloneDX v1.6 JSON SBOMs** and checking pinned dependencies against live **OSV.dev** and the **CISA Known Exploited Vulnerabilities (KEV)** catalog.
   - Free browser CycloneDX 1.6 + OSV scanner & RFC 9116 `security.txt` generator: https://patchline-af3.pages.dev/cra/
   - Commercial EU CRA Article 14 Engineering & Procurement Pack with OpenVEX builder, GitLab/GitHub CI templates, and ENISA 24h/72h/14d reporting playbook ($59 one-time): https://patchlineeaa.gumroad.com/l/eu-cra-kit

## Live Remote MCP Server (Zero Install, Streamable HTTP)

Connect Claude, Cursor, Windsurf, or VS Code directly to our hosted Cloudflare Workers endpoint:

```json
{
  "mcpServers": {
    "patchline-compliance": {
      "url": "https://patchline-mcp.patchline-dev-83d.workers.dev/mcp"
    }
  }
}
```

Exposed live MCP tools:
- `audit_shopify_eaa_edge`: Live edge WCAG 2.2 AA markup check, `/pages/accessibility` verification, overlay detection, and Shopify March 1, 2027 `ScriptTag` sunset scan.
- `generate_eaa_annex_v_statement`: Ready-to-publish HTML for `/pages/accessibility` (Directive (EU) 2019/882 Annex V + UK Equality Act 2010).
- `audit_dependencies_cra_article14`: Live OSV.dev + CISA KEV active-exploit scan for EU Cyber Resilience Act Article 14 (24h ENISA reporting triggers).
- `generate_cyclonedx_16_sbom`: Spec-valid CycloneDX v1.6 JSON SBOM builder with Package URLs (`purl`).
- `generate_rfc9116_security_txt`: RFC 9116 `/.well-known/security.txt` generator aligned with CRA Annex I Part II.

## GitHub Action Usage

Available on [GitHub Marketplace (Patchline EU CRA & SBOM Gate)](https://github.com/marketplace/actions/patchline-eu-cra-sbom-gate):

```yaml
- name: EU CRA SBOM & CISA KEV Check
  uses: patchline-software/patchline-compliance-mcp@v1.0.0
  with:
    manifest: package-lock.json
    project_name: my-service
    fail_on_kev: "true"
```

## Run Locally via CLI

```bash
# EU CRA CycloneDX 1.6 SBOM + live OSV + CISA KEV scan (zero external dependencies)
python3 cra-cli/cra_guard.py package-lock.json --sbom-out cra-sbom.cdx.json --fail-on-kev

# Local Shopify WCAG 2.2 AA audit (requires uv + Playwright Chromium)
uv run scanner/audit_store.py https://your-store.co.uk audit-report.json
```

## Connect Local stdio MCP Server

```json
{
  "mcpServers": {
    "patchline-compliance-local": {
      "command": "uv",
      "args": ["run", "mcp-server/patchline_mcp.py"]
    }
  }
}
```

## License

MIT License. Commercial remediation kits (`patchline-eaa-shopify-os2` and `patchline-cra-guard`) are licensed separately.
