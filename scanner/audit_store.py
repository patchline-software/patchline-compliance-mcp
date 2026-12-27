# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright>=1.49.0"]
# ///
"""
Patchline Empirical Before/After Shopify EAA & WCAG 2.2 AA Auditor.
Runs official axe-core in headless Chromium before and after injecting the exact
snippets/patchline-eaa.liquid runtime payload into memory (100% read-only; zero remote writes).
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIQUID_PATH = ROOT / "product" / "patchline-eaa-kit" / "snippets" / "patchline-eaa.liquid"
AXE_VENDOR_PATH = ROOT / "scanner" / "vendor" / "axe.min.js"
AXE_CDN_URL = "https://cdnjs.cloudflare.com/ajax/libs/axe-core/4.10.2/axe.min.js"


def ensure_axe_js() -> str:
    AXE_VENDOR_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not AXE_VENDOR_PATH.exists() or AXE_VENDOR_PATH.stat().st_size < 100_000:
        req = urllib.request.Request(AXE_CDN_URL, headers={"User-Agent": "PatchlineAuditor/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            AXE_VENDOR_PATH.write_bytes(r.read())
    return AXE_VENDOR_PATH.read_text(encoding="utf-8")


def compile_liquid_for_browser(locale: str = "en") -> tuple[str, str]:
    if not LIQUID_PATH.exists():
        return "", ""
    raw = LIQUID_PATH.read_text(encoding="utf-8")
    raw = re.sub(r"\{%\s*comment\s*%\}.*?\{%\s*endcomment\s*%\}", "", raw, flags=re.S)
    raw = re.sub(r"\{%-?\s*liquid.*?-?%\}", "", raw, flags=re.S)
    raw = raw.replace("{{ pl_focus_color }}", "#0F5C4C")
    raw = raw.replace("{{ pl_locale | json }}", json.dumps(locale))
    raw = raw.replace("{{ pl_auto_contrast | json }}", "true")
    raw = raw.replace("{{ pl_target_size | json }}", "true")
    raw = re.sub(r"\{%\s*if\s+pl_target_size\s*%\}(.*?)\{%\s*endif\s*%\}", r"\1", raw, flags=re.S)

    style_m = re.search(r"<style[^>]*>(.*?)</style>", raw, flags=re.S)
    script_m = re.search(r"<script[^>]*>(.*?)</script>", raw, flags=re.S)
    css_code = style_m.group(1).strip() if style_m else ""
    js_code = script_m.group(1).strip() if script_m else ""
    return css_code, js_code


def check_url_status(url: str) -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "text/html,*/*",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            body = r.read(16384).decode("utf-8", errors="replace")
            return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return 0, ""


def check_accessibility_page(origin: str) -> dict:
    for path in ("/pages/accessibility", "/pages/accessibility-statement", "/policies/accessibility-statement"):
        code, body = check_url_status(origin.rstrip("/") + path)
        if code == 200 and len(body) > 500:
            has_eaa = bool(re.search(r"2019/882|European Accessibility Act|EN\s*301\s*549|WCAG", body, re.I))
            return {"exists": True, "path": path, "http_status": 200, "mentions_eaa_or_wcag": has_eaa}
    return {"exists": False, "path": "/pages/accessibility", "http_status": 404, "mentions_eaa_or_wcag": False}


def summarize_axe(axe_res: dict) -> dict:
    violations = axe_res.get("violations", [])
    total_nodes = sum(len(v.get("nodes", [])) for v in violations)
    by_impact = {"critical": 0, "serious": 0, "moderate": 0, "minor": 0}
    rules = []
    for v in violations:
        imp = v.get("impact") or "minor"
        cnt = len(v.get("nodes", []))
        by_impact[imp] = by_impact.get(imp, 0) + cnt
        sample_nodes = []
        for n in v.get("nodes", [])[:4]:
            target_sel = " > ".join(str(t) for t in (n.get("target") or [])[:2])
            html_snip = re.sub(r"\s+", " ", (n.get("html") or "").strip())[:180]
            sample_nodes.append({"selector": target_sel, "html": html_snip})
        rules.append(
            {
                "id": v.get("id"),
                "impact": imp,
                "help": v.get("help"),
                "description": v.get("description"),
                "tags": [t for t in v.get("tags", []) if t.startswith("wcag") or t == "best-practice"],
                "node_count": cnt,
                "samples": sample_nodes,
            }
        )
    rules.sort(key=lambda r: ({"critical": 0, "serious": 1, "moderate": 2, "minor": 3}.get(r["impact"], 4), -r["node_count"]))
    return {
        "rule_count": len(violations),
        "node_count": total_nodes,
        "passes_count": len(axe_res.get("passes", [])),
        "by_impact": by_impact,
        "rules": rules,
    }


def audit_single_store(url: str, timeout_ms: int = 28000) -> dict:
    axe_source = ensure_axe_js()
    css_payload, js_payload = compile_liquid_for_browser("en")
    parsed = urllib.parse.urlparse(url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    a11y_page = check_accessibility_page(origin)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1366, "height": 900},
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
            locale="en-GB",
        )
        page = context.new_page()
        page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
        page.wait_for_timeout(2000)

        meta = page.evaluate(
            """() => {
                const sh = window.Shopify || null;
                const theme = (sh && sh.theme) ? {
                    name: sh.theme.name || null,
                    schema_name: sh.theme.schema_name || null,
                    schema_version: sh.theme.schema_version || null,
                    theme_store_id: sh.theme.theme_store_id || null
                } : null;
                const sections = document.querySelectorAll('[id^="shopify-section-"]').length;
                const cdn = !!document.querySelector('link[href*="cdn.shopify.com"], script[src*="cdn.shopify.com"], link[href*="/cdn/shop/"], script[src*="/cdn/shop/"]');
                const overlays = [];
                if (document.querySelector('script[src*="acsbapp.com"], #acsb-trigger')) overlays.push('accessiBe');
                if (document.querySelector('script[src*="userway.org"], #userwayAccessibilityIcon')) overlays.push('UserWay');
                if (document.querySelector('script[src*="equalweb.com"]')) overlays.push('EqualWeb');
                if (document.querySelector('script[src*="audioeye.com"]')) overlays.push('AudioEye');
                return {
                    final_url: location.href,
                    title: document.title,
                    is_shopify: !!(sh || sections > 0 || cdn),
                    shopify_shop: sh ? (sh.shop || null) : null,
                    shopify_currency: (sh && sh.currency) ? sh.currency : null,
                    theme,
                    os2_sections_count: sections,
                    overlays_detected: overlays
                };
            }"""
        )

        page.add_script_tag(content=axe_source)

        axe_before = page.evaluate(
            """async () => {
                return await window.axe.run(document, {
                    runOnly: {
                        type: 'tag',
                        values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']
                    }
                });
            }"""
        )

        page.add_style_tag(content=css_payload)
        page.add_script_tag(content=js_payload)
        patch_stats = page.evaluate(
            """() => {
                return window.__PATCHLINE_RUN_NOW__ ? window.__PATCHLINE_RUN_NOW__() : (window.__PATCHLINE_REPORT__ || {});
            }"""
        )

        axe_after = page.evaluate(
            """async () => {
                return await window.axe.run(document, {
                    runOnly: {
                        type: 'tag',
                        values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice']
                    }
                });
            }"""
        )
        browser.close()

    before_sum = summarize_axe(axe_before)
    after_sum = summarize_axe(axe_after)

    after_map = {r["id"]: r["node_count"] for r in after_sum["rules"]}
    remediated_rules = []
    for r in before_sum["rules"]:
        rem_after = after_map.get(r["id"], 0)
        fixed = r["node_count"] - rem_after
        if fixed > 0:
            remediated_rules.append(
                {
                    "id": r["id"],
                    "impact": r["impact"],
                    "help": r["help"],
                    "before_nodes": r["node_count"],
                    "after_nodes": rem_after,
                    "fixed_nodes": fixed,
                    "sample_selectors": [s["selector"] for s in r["samples"][:3]],
                    "sample_html": [s["html"] for s in r["samples"][:2]],
                }
            )

    nodes_before = before_sum["node_count"]
    nodes_after = after_sum["node_count"]
    nodes_fixed = max(0, nodes_before - nodes_after)
    pct_fixed = round((nodes_fixed / nodes_before) * 100, 1) if nodes_before > 0 else 0.0

    return {
        "audited_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_url": url,
        "meta": meta,
        "accessibility_statement": a11y_page,
        "before": before_sum,
        "after": after_sum,
        "delta": {
            "nodes_before": nodes_before,
            "nodes_after": nodes_after,
            "nodes_fixed": nodes_fixed,
            "pct_automated_reduction": pct_fixed,
            "rules_before": before_sum["rule_count"],
            "rules_after": after_sum["rule_count"],
            "remediated_rules": remediated_rules,
        },
        "patchline_telemetry": patch_stats,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: uv run scanner/audit_store.py <https://store-url> [output.json]", file=sys.stderr)
        sys.exit(1)
    target = sys.argv[1]
    report = audit_single_store(target)
    out_json = json.dumps(report, indent=2, ensure_ascii=False)
    if len(sys.argv) >= 3:
        pathlib.Path(sys.argv[2]).write_text(out_json, encoding="utf-8")
        print(f"Saved audit report to {sys.argv[2]}: {report['delta']['nodes_before']} -> {report['delta']['nodes_after']} failing nodes ({report['delta']['pct_automated_reduction']}% fixed)")
    else:
        print(out_json)
