# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright>=1.49.0"]
# ///
"""
Patchline Open-Source MCP Server (Model Context Protocol over stdio JSON-RPC 2.0).
Allows AI coding clients (Claude Desktop, Cursor, Windsurf, Smithery, Glama) to:
1. Run deterministic axe-core WCAG 2.2 AA & EAA storefront audits on any Shopify URL
2. Generate Annex V Directive (EU) 2019/882 Accessibility Statements
"""
from __future__ import annotations

import html
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scanner"))
from audit_store import audit_single_store  # noqa: E402

TOOLS = [
    {
        "name": "audit_shopify_eaa",
        "description": "Run a real headless Chromium + axe-core WCAG 2.2 AA & European Accessibility Act (EAA) diagnostic on a public Shopify storefront URL, including Before/After DOM remediation simulation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Full https:// URL of the Shopify storefront to audit"}
            },
            "required": ["url"],
        },
    },
    {
        "name": "generate_eaa_annex_v_statement",
        "description": "Generate ready-to-publish HTML for a Shopify /pages/accessibility conformance page aligned with Directive (EU) 2019/882 Annex V, EN 301 549 v3.2.1, and UK Equality Act 2010.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "legal_entity": {"type": "string", "description": "Registered company name (e.g. Acme Apparel Ltd)"},
                "company_number": {"type": "string", "description": "Optional UK/EU company registration number"},
                "store_url": {"type": "string", "description": "Canonical storefront URL"},
                "contact_email": {"type": "string", "description": "Public accessibility support email"},
            },
            "required": ["legal_entity", "store_url", "contact_email"],
        },
    },
]


def build_statement_html(legal_entity: str, store_url: str, contact_email: str, company_number: str = "") -> str:
    ent = html.escape(legal_entity.strip())
    co_str = f" (Company No. {html.escape(company_number.strip())})" if company_number.strip() else ""
    url_e = html.escape(store_url.strip())
    mail_e = html.escape(contact_email.strip())
    return f"""<section class="eaa-accessibility-statement" style="max-width:780px;margin:40px auto;padding:0 16px;line-height:1.65;">
  <h1>Accessibility &amp; EAA Conformance Statement</h1>
  <p><strong>{ent}</strong>{co_str} is committed to digital accessibility across <code>{url_e}</code> in alignment with the <strong>European Accessibility Act (Directive (EU) 2019/882, Annex V)</strong>, harmonized standard <strong>EN 301 549 v3.2.1</strong>, the <strong>UK Equality Act 2010</strong>, and <strong>WCAG 2.2 Level AA</strong>.</p>
  <h2>Technical measures</h2>
  <ul>
    <li>Keyboard navigation with visible <code>:focus-visible</code> indicators (WCAG 2.4.7, 2.4.11) and skip-to-content bypass link (WCAG 2.4.1).</li>
    <li>Accessible labels on cart drawers, search dialogs, quantity steppers, and form controls (WCAG 1.3.1, 3.3.2, 4.1.2).</li>
    <li>Minimum 4.5:1 body text contrast, 24x24px minimum target size (WCAG 2.2 SC 2.5.8), and up to 500% viewport zoom (WCAG 1.4.4).</li>
  </ul>
  <h2>Feedback &amp; contact</h2>
  <p>If you encounter an accessibility barrier or need assistance placing an order, email <a href="mailto:{mail_e}">{mail_e}</a>. We aim to respond within 2 business days.</p>
  <h2>Enforcement</h2>
  <p>Unresolved complaints may be escalated to the competent EU Member State market surveillance authority under Article 19 of Directive (EU) 2019/882 or, in the UK, the Equality Advisory and Support Service (EASS).</p>
</section>"""


def handle_request(msg: dict) -> dict | None:
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "patchline-eaa-mcp", "version": "1.0.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "audit_shopify_eaa":
                rep = audit_single_store(args["url"])
                summary = {
                    "store": rep["meta"]["final_url"],
                    "is_shopify": rep["meta"]["is_shopify"],
                    "theme": rep["meta"]["theme"],
                    "accessibility_page": rep["accessibility_statement"],
                    "overlays_detected": rep["meta"]["overlays_detected"],
                    "delta": rep["delta"],
                    "remediation_kit": "Patchline EAA & WCAG 2.2 AA Kit for Shopify OS 2.0 ($49 one-time license)",
                }
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(summary, indent=2)}]},
                }
            if name == "generate_eaa_annex_v_statement":
                out_html = build_statement_html(
                    args["legal_entity"],
                    args["store_url"],
                    args["contact_email"],
                    args.get("company_number", ""),
                )
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {"content": [{"type": "text", "text": out_html}]},
                }
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": f"Audit error: {exc}"}], "isError": True},
            }
    if msg_id is not None:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
