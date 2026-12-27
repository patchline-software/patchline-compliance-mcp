/**
 * Patchline Remote Streamable-HTTP MCP Server (Cloudflare Workers, $0 Free Tier)
 * Protocol: Model Context Protocol (2025-03-26 & 2024-11-05 JSON-RPC 2.0 over Streamable HTTP)
 *
 * Exposes 5 deterministic, live edge compliance & security tools (zero mocks):
 * 1. audit_shopify_eaa_edge - Live edge HTMLRewriter WCAG 2.2 AA, EAA /pages/accessibility & March 1, 2027 ScriptTag sunset audit
 * 2. generate_eaa_annex_v_statement - Directive (EU) 2019/882 Annex V + EN 301 549 + UK Equality Act 2010 HTML generator
 * 3. audit_dependencies_cra_article14 - Live OSV.dev + CISA Known Exploited Vulnerabilities (KEV) EU Cyber Resilience Act Article 14 scanner
 * 4. generate_cyclonedx_16_sbom - Spec-valid CycloneDX v1.6 JSON SBOM builder for npm & Python manifests/lockfiles
 * 5. generate_rfc9116_security_txt - RFC 9116 /.well-known/security.txt & CRA Annex I Part II s.5 CVD policy builder
 */

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "Mcp-Session-Id",
};

const SERVER_INFO = {
  name: "patchline-compliance-mcp",
  version: "1.2.0",
};

const TOOLS = [
  {
    name: "audit_shopify_eaa_edge",
    description:
      "Run a live HTTP + DOM markup audit on a public Shopify storefront for European Accessibility Act (EAA / WCAG 2.2 AA) barriers, /pages/accessibility conformance, third-party overlay widgets, and legacy Shopify ScriptTags sunsetting March 1, 2027.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "Public https:// URL of the Shopify storefront (e.g. https://example.co.uk)",
        },
      },
      required: ["url"],
    },
  },
  {
    name: "generate_eaa_annex_v_statement",
    description:
      "Generate ready-to-publish HTML for a Shopify /pages/accessibility page aligned with Directive (EU) 2019/882 Annex V, EN 301 549 v3.2.1, WCAG 2.2 AA, and the UK Equality Act 2010.",
    inputSchema: {
      type: "object",
      properties: {
        legal_entity: { type: "string", description: "Registered company name (e.g. Acme Goods Ltd)" },
        company_number: { type: "string", description: "Optional UK Companies House or EU register number" },
        store_url: { type: "string", description: "Canonical storefront URL" },
        contact_email: { type: "string", description: "Public accessibility contact email" },
      },
      required: ["legal_entity", "store_url", "contact_email"],
    },
  },
  {
    name: "audit_dependencies_cra_article14",
    description:
      "Scan package.json, package-lock.json, or requirements.txt dependencies against live OSV.dev and the live CISA Known Exploited Vulnerabilities (KEV) catalog to identify EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14 24-hour mandatory ENISA reporting triggers.",
    inputSchema: {
      type: "object",
      properties: {
        manifest_type: {
          type: "string",
          enum: ["package.json", "package-lock.json", "requirements.txt"],
          description: "Format of the dependency file content provided",
        },
        content: {
          type: "string",
          description: "Raw text content of package.json, package-lock.json, or requirements.txt",
        },
      },
      required: ["manifest_type", "content"],
    },
  },
  {
    name: "generate_cyclonedx_16_sbom",
    description:
      "Generate a spec-valid CycloneDX v1.6 JSON Software Bill of Materials (SBOM) with standardized Package URLs (purl) from package.json, package-lock.json, or requirements.txt for EU Cyber Resilience Act technical documentation.",
    inputSchema: {
      type: "object",
      properties: {
        project_name: { type: "string", description: "Application or service name" },
        project_version: { type: "string", description: "Release version (e.g. 1.0.0)" },
        manifest_type: {
          type: "string",
          enum: ["package.json", "package-lock.json", "requirements.txt"],
        },
        content: { type: "string", description: "Raw text content of the dependency manifest" },
      },
      required: ["project_name", "manifest_type", "content"],
    },
  },
  {
    name: "generate_rfc9116_security_txt",
    description:
      "Generate an RFC 9116 compliant /.well-known/security.txt file and EU Cyber Resilience Act Annex I Part II §5 Coordinated Vulnerability Disclosure (CVD) header with valid <365-day ISO-8601 expiry.",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Canonical domain (e.g. app.example.com)" },
        security_email: { type: "string", description: "Dedicated vulnerability disclosure email (e.g. security@example.com)" },
        policy_url: { type: "string", description: "Optional full URL to public CVD policy page" },
        preferred_languages: { type: "string", description: "Comma-separated ISO language tags (default: en)" },
      },
      required: ["domain", "security_email"],
    },
  },
];

function escapeHtml(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function cleanVersion(raw) {
  return String(raw || "")
    .trim()
    .replace(/^[~^>=<*!]+/, "")
    .split(/\s+/)[0]
    .split(";")[0]
    .trim();
}

function parseDependencies(manifestType, content) {
  const deps = [];
  const seen = new Set();
  const add = (ecosystem, name, version) => {
    const v = cleanVersion(version);
    if (!name || !v || !/^[0-9]/.test(v)) return;
    const key = `${ecosystem}:${name}@${v}`;
    if (seen.has(key)) return;
    seen.add(key);
    deps.push({ ecosystem, name, version: v });
  };

  if (manifestType === "package.json") {
    const pkg = JSON.parse(content);
    for (const sec of ["dependencies", "devDependencies", "optionalDependencies"]) {
      const obj = pkg[sec] || {};
      for (const [k, v] of Object.entries(obj)) add("npm", k, v);
    }
  } else if (manifestType === "package-lock.json") {
    const lock = JSON.parse(content);
    if (lock.packages && typeof lock.packages === "object") {
      for (const [p, meta] of Object.entries(lock.packages)) {
        if (!p || !meta || !meta.version) continue;
        const idx = p.lastIndexOf("node_modules/");
        const name = idx >= 0 ? p.slice(idx + "node_modules/".length) : p;
        if (name) add("npm", name, meta.version);
      }
    } else if (lock.dependencies && typeof lock.dependencies === "object") {
      for (const [k, meta] of Object.entries(lock.dependencies)) {
        if (meta && meta.version) add("npm", k, meta.version);
      }
    }
  } else if (manifestType === "requirements.txt") {
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.split("#")[0].trim();
      if (!line || line.startsWith("-")) continue;
      const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([0-9A-Za-z_.-]+)/);
      if (m) add("PyPI", m[1], m[2]);
    }
  }
  return deps.slice(0, 250);
}

async function fetchCisaKevSet() {
  try {
    const resp = await fetch(
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      { cf: { cacheTtl: 3600, cacheEverything: true } }
    );
    if (!resp.ok) return new Map();
    const data = await resp.json();
    const map = new Map();
    for (const v of data.vulnerabilities || []) {
      if (v.cveID) {
        map.set(v.cveID.toUpperCase(), {
          cve: v.cveID,
          vendor: v.vendorProject,
          product: v.product,
          dateAdded: v.dateAdded,
          dueDate: v.dueDate,
          ransomwareUse: v.knownRansomwareCampaignUse,
          shortDescription: v.shortDescription,
        });
      }
    }
    return map;
  } catch {
    return new Map();
  }
}

async function runCraAudit(manifestType, content) {
  const deps = parseDependencies(manifestType, content);
  if (deps.length === 0) {
    return {
      parsed_dependencies: 0,
      note: "No pinned semantic versions found. Supply pinned versions (e.g. 4.17.20 or ==2.31.0) for deterministic OSV + CISA KEV matching.",
    };
  }

  const queries = deps.map((d) => ({
    package: { name: d.name, ecosystem: d.ecosystem },
    version: d.version,
  }));

  const [osvResp, kevMap] = await Promise.all([
    fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries }),
    }),
    fetchCisaKevSet(),
  ]);

  if (!osvResp.ok) {
    throw new Error(`OSV.dev querybatch returned HTTP ${osvResp.status}`);
  }
  const osvData = await osvResp.json();
  const results = osvData.results || [];

  // Hydrate full OSV vulnerability details (aliases contain CVE-xxxx-xxxx needed for CISA KEV lookup)
  const vulnIds = new Set();
  for (const r of results) {
    for (const v of r.vulns || []) {
      if (v.id) vulnIds.add(v.id);
    }
  }

  const hydrated = new Map();
  const idsToFetch = Array.from(vulnIds).slice(0, 40);
  await Promise.all(
    idsToFetch.map(async (id) => {
      try {
        const vr = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
          cf: { cacheTtl: 3600, cacheEverything: true },
        });
        if (vr.ok) hydrated.set(id, await vr.json());
      } catch {}
    })
  );

  const findings = [];
  const article14Triggers = [];

  results.forEach((res, idx) => {
    const dep = deps[idx];
    const vulns = res.vulns || [];
    for (const v of vulns) {
      const detail = hydrated.get(v.id) || {};
      const aliases = Array.isArray(detail.aliases) ? detail.aliases : [];
      const allIds = [v.id, ...aliases].map((x) => String(x).toUpperCase());
      const cves = allIds.filter((x) => x.startsWith("CVE-"));
      let kevHit = null;
      for (const cve of cves) {
        if (kevMap.has(cve)) {
          kevHit = kevMap.get(cve);
          break;
        }
      }
      let fixedIn = null;
      for (const aff of detail.affected || []) {
        for (const rng of aff.ranges || []) {
          for (const ev of rng.events || []) {
            if (ev.fixed) fixedIn = ev.fixed;
          }
        }
      }
      const item = {
        package: `${dep.ecosystem}:${dep.name}@${dep.version}`,
        osv_id: v.id,
        cves,
        summary: detail.summary || null,
        fixed_version: fixedIn,
        in_cisa_kev_active_exploit: Boolean(kevHit),
        cra_article_14_24h_reporting_risk: Boolean(kevHit),
        kev_metadata: kevHit,
      };
      findings.push(item);
      if (kevHit) article14Triggers.push(item);
    }
  });

  return {
    standard: "EU Cyber Resilience Act (Regulation (EU) 2024/2847, Article 14 live Sept 11, 2026)",
    parsed_dependencies: deps.length,
    total_vulnerabilities: findings.length,
    cisa_kev_active_exploits_count: article14Triggers.length,
    cra_article_14_status:
      article14Triggers.length > 0
        ? "CRITICAL: Actively exploited CISA KEV dependency detected. Assess exploitability immediately; if reachable in your product, CRA Article 14 requires 24-hour ENISA Early Warning or formal OpenVEX not_affected justification."
        : findings.length > 0
          ? "ACTION NEEDED: Known OSV vulnerabilities detected (0 in CISA KEV). Patch or generate OpenVEX/CycloneDX VEX justifications for enterprise procurement."
          : "CLEAN: 0 known OSV or CISA KEV vulnerabilities across pinned dependencies.",
    article_14_active_exploit_triggers: article14Triggers,
    vulnerabilities: findings.slice(0, 50),
    commercial_procurement_kit: {
      name: "Patchline CRA-Guard: EU Cyber Resilience Act (Article 14) CycloneDX 1.6, OpenVEX & ENISA 24h Runbook Kit",
      sandbox_url: "https://patchline-af3.pages.dev/cra/",
      license_url: "https://patchlineeaa.gumroad.com/l/eu-cra-kit",
    },
  };
}

function buildCycloneDx16(projectName, projectVersion, manifestType, content) {
  const deps = parseDependencies(manifestType, content);
  const components = deps.map((d) => {
    const purlType = d.ecosystem === "npm" ? "npm" : "pypi";
    const encodedName = d.name.startsWith("@")
      ? `%40${d.name.slice(1)}`
      : encodeURIComponent(d.name.toLowerCase());
    return {
      type: "library",
      "bom-ref": `pkg:${purlType}/${encodedName}@${encodeURIComponent(d.version)}`,
      name: d.name,
      version: d.version,
      purl: `pkg:${purlType}/${encodedName}@${encodeURIComponent(d.version)}`,
    };
  });

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: "application",
            name: "patchline-cra-guard-mcp",
            version: SERVER_INFO.version,
          },
        ],
      },
      component: {
        type: "application",
        "bom-ref": `app:${projectName}@${projectVersion || "1.0.0"}`,
        name: projectName,
        version: projectVersion || "1.0.0",
      },
    },
    components,
  };
}

function buildSecurityTxt(domain, securityEmail, policyUrl, preferredLanguages = "en") {
  const cleanDom = String(domain || "")
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .trim();
  const exp = new Date(Date.now() + 330 * 24 * 60 * 60 * 1000).toISOString();
  const canonical = `https://${cleanDom}/.well-known/security.txt`;
  const pol = policyUrl && policyUrl.trim() ? policyUrl.trim() : `https://${cleanDom}/security-policy`;
  return [
    "# Coordinated Vulnerability Disclosure (RFC 9116 & EU Cyber Resilience Act Annex I Part II §5)",
    `Contact: mailto:${securityEmail.trim()}`,
    `Expires: ${exp}`,
    `Preferred-Languages: ${(preferredLanguages || "en").trim()}`,
    `Canonical: ${canonical}`,
    `Policy: ${pol}`,
  ].join("\n");
}

function buildEaaStatement(legalEntity, storeUrl, contactEmail, companyNumber = "") {
  const ent = escapeHtml(legalEntity.trim());
  const coStr = companyNumber && companyNumber.trim() ? ` (Company No. ${escapeHtml(companyNumber.trim())})` : "";
  const urlE = escapeHtml(storeUrl.trim());
  const mailE = escapeHtml(contactEmail.trim());
  return `<section class="eaa-accessibility-statement" style="max-width:780px;margin:40px auto;padding:0 16px;line-height:1.65;">
  <h1>Accessibility &amp; EAA Conformance Statement</h1>
  <p><strong>${ent}</strong>${coStr} is committed to digital accessibility across <code>${urlE}</code> in alignment with the <strong>European Accessibility Act (Directive (EU) 2019/882, Annex V)</strong>, harmonized standard <strong>EN 301 549 v3.2.1</strong>, the <strong>UK Equality Act 2010</strong>, and <strong>WCAG 2.2 Level AA</strong>.</p>
  <h2>Technical measures</h2>
  <ul>
    <li>Keyboard navigation with visible <code>:focus-visible</code> indicators (WCAG 2.4.7, 2.4.11) and skip-to-content bypass link (WCAG 2.4.1).</li>
    <li>Accessible labels on cart drawers, search dialogs, quantity steppers, and form controls (WCAG 1.3.1, 3.3.2, 4.1.2).</li>
    <li>Minimum 4.5:1 body text contrast, 24x24px minimum target size (WCAG 2.2 SC 2.5.8), and up to 500% viewport zoom (WCAG 1.4.4).</li>
  </ul>
  <h2>Feedback &amp; contact</h2>
  <p>If you encounter an accessibility barrier or need assistance placing an order, email <a href="mailto:${mailE}">${mailE}</a>. We aim to respond within 2 business days.</p>
  <h2>Enforcement</h2>
  <p>Unresolved complaints may be escalated to the competent EU Member State market surveillance authority under Article 19 of Directive (EU) 2019/882 or, in the UK, the Equality Advisory and Support Service (EASS).</p>
</section>`;
}

async function auditShopifyEdge(rawUrl) {
  let targetUrl = String(rawUrl || "").trim();
  if (!/^https?:\/\//i.test(targetUrl)) targetUrl = "https://" + targetUrl;
  const parsed = new URL(targetUrl);
  const origin = parsed.origin;

  const resp = await fetch(targetUrl, {
    headers: {
      "User-Agent": "Mozilla/5.0 (compatible; PatchlineComplianceAuditor/1.2; +https://patchline-af3.pages.dev)",
      Accept: "text/html,application/xhtml+xml",
    },
    redirect: "follow",
  });

  if (!resp.ok) {
    throw new Error(`Storefront returned HTTP ${resp.status}`);
  }

  let htmlLangPresent = false;
  let viewportLocksZoom = false;
  let imagesMissingAlt = 0;
  let totalImages = 0;
  let iframesMissingTitle = 0;
  let inputsMissingLabelAttr = 0;
  let os2Sections = 0;
  let skipLinkDetected = false;

  const cloneForText = resp.clone();
  const rewriter = new HTMLRewriter()
    .on("html", {
      element(el) {
        if (el.getAttribute("lang")) htmlLangPresent = true;
      },
    })
    .on("meta[name='viewport']", {
      element(el) {
        const c = (el.getAttribute("content") || "").toLowerCase();
        if (c.includes("user-scalable=no") || c.includes("user-scalable=0") || /maximum-scale\s*=\s*1(\.0)?\b/.test(c)) {
          viewportLocksZoom = true;
        }
      },
    })
    .on("img", {
      element(el) {
        totalImages++;
        if (el.getAttribute("alt") === null && el.getAttribute("role") !== "presentation") {
          imagesMissingAlt++;
        }
      },
    })
    .on("iframe", {
      element(el) {
        const hidden = el.getAttribute("aria-hidden") === "true" || (el.getAttribute("style") || "").includes("display:none");
        if (!hidden && !el.getAttribute("title") && !el.getAttribute("aria-label")) {
          iframesMissingTitle++;
        }
      },
    })
    .on("input, select, textarea", {
      element(el) {
        const t = (el.getAttribute("type") || "text").toLowerCase();
        if (["hidden", "submit", "button", "image", "reset"].includes(t)) return;
        if (!el.getAttribute("aria-label") && !el.getAttribute("aria-labelledby") && !el.getAttribute("id")) {
          inputsMissingLabelAttr++;
        }
      },
    })
    .on("[id^='shopify-section-']", {
      element() {
        os2Sections++;
      },
    })
    .on("a[href^='#']", {
      element(el) {
        const h = (el.getAttribute("href") || "").toLowerCase();
        const cls = (el.getAttribute("class") || "").toLowerCase();
        if (h.includes("main") || h.includes("content") || cls.includes("skip")) {
          skipLinkDetected = true;
        }
      },
    });

  await rewriter.transform(resp).arrayBuffer();
  const htmlText = await cloneForText.text();

  const isShopify =
    htmlText.includes("Shopify.theme") ||
    htmlText.includes("cdn.shopify.com") ||
    htmlText.includes("/cdn/shop/") ||
    os2Sections > 0;

  let themeName = null;
  const tm = htmlText.match(/Shopify\.theme\s*=\s*\{[^}]*"name"\s*:\s*"([^"]+)"/);
  if (tm) themeName = tm[1];

  const overlays = [];
  if (htmlText.includes("acsbapp.com")) overlays.push("accessiBe");
  if (htmlText.includes("userway.org")) overlays.push("UserWay");
  if (htmlText.includes("equalweb.com")) overlays.push("EqualWeb");
  if (htmlText.includes("audioeye.com")) overlays.push("AudioEye");

  // Detect legacy Shopify ScriptTags inside asyncLoad() sunsetting March 1, 2027
  let legacyScriptTagUrls = [];
  const asyncMatch = htmlText.match(/function\s+asyncLoad\s*\(\)\s*\{\s*var\s+urls\s*=\s*\[([\s\S]*?)\];/);
  if (asyncMatch) {
    const rawUrls = asyncMatch[1].match(/"([^"]+)"/g) || [];
    legacyScriptTagUrls = rawUrls.map((u) => u.slice(1, -1).replace(/\\\//g, "/"));
  }

  // Check /pages/accessibility
  let a11yPage = { exists: false, path: "/pages/accessibility", http_status: 404, cites_eaa_or_wcag: false };
  for (const path of ["/pages/accessibility", "/pages/accessibility-statement"]) {
    try {
      const ar = await fetch(origin + path, {
        headers: { "User-Agent": "Mozilla/5.0 (compatible; PatchlineComplianceAuditor/1.2)" },
      });
      if (ar.ok) {
        const atxt = await ar.text();
        if (atxt.length > 500) {
          a11yPage = {
            exists: true,
            path,
            http_status: 200,
            cites_eaa_or_wcag: /2019\/882|European Accessibility Act|EN\s*301\s*549|WCAG/i.test(atxt),
          };
          break;
        }
      }
    } catch {}
  }

  return {
    storefront: origin,
    is_shopify: isShopify,
    theme_name: themeName,
    os2_sections_detected: os2Sections,
    accessibility_statement_page: a11yPage,
    third_party_overlays_detected: overlays,
    march_2027_deprecated_script_tags_count: legacyScriptTagUrls.length,
    march_2027_deprecated_script_tag_hosts: legacyScriptTagUrls.slice(0, 10).map((u) => {
      try {
        return new URL(u.startsWith("//") ? "https:" + u : u).hostname;
      } catch {
        return u;
      }
    }),
    server_rendered_wcag22_signals: {
      html_lang_present: htmlLangPresent,
      viewport_blocks_500pct_zoom: viewportLocksZoom,
      skip_to_content_link_present: skipLinkDetected,
      total_images: totalImages,
      images_missing_alt: imagesMissingAlt,
      iframes_missing_title: iframesMissingTitle,
      form_controls_missing_id_or_aria_label: inputsMissingLabelAttr,
    },
    free_annex_v_generator: "https://patchline-af3.pages.dev/#statement-generator",
    drop_in_remediation_kit: {
      name: "Patchline EAA & WCAG 2.2 AA Kit for Shopify OS 2.0 ($49 one-time license)",
      checkout_url: "https://patchlineeaa.gumroad.com/l/shopify-eaa-kit",
    },
  };
}

async function handleJsonRpc(msg) {
  if (!msg || typeof msg !== "object") {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request" } };
  }
  const { method, id, params } = msg;

  if (method === "initialize") {
    const clientProto = (params && params.protocolVersion) || "2024-11-05";
    const supported = ["2025-03-26", "2024-11-05"];
    const negotiated = supported.includes(clientProto) ? clientProto : "2024-11-05";
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: negotiated,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  }

  if (method === "tools/call") {
    const name = params && params.name;
    const args = (params && params.arguments) || {};
    try {
      let out;
      if (name === "audit_shopify_eaa_edge") {
        out = JSON.stringify(await auditShopifyEdge(args.url), null, 2);
      } else if (name === "generate_eaa_annex_v_statement") {
        out = buildEaaStatement(args.legal_entity, args.store_url, args.contact_email, args.company_number || "");
      } else if (name === "audit_dependencies_cra_article14") {
        out = JSON.stringify(await runCraAudit(args.manifest_type, args.content), null, 2);
      } else if (name === "generate_cyclonedx_16_sbom") {
        out = JSON.stringify(
          buildCycloneDx16(args.project_name, args.project_version || "1.0.0", args.manifest_type, args.content),
          null,
          2
        );
      } else if (name === "generate_rfc9116_security_txt") {
        out = buildSecurityTxt(args.domain, args.security_email, args.policy_url || "", args.preferred_languages || "en");
      } else {
        return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
      }
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: out }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: `Tool execution error: ${err && err.message ? err.message : String(err)}` }],
          isError: true,
        },
      };
    }
  }

  if (id !== undefined && id !== null) {
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
  }
  return null;
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
      return new Response(
        JSON.stringify(
          {
            server: SERVER_INFO,
            status: "ok",
            transport: "streamable-http",
            mcp_endpoint: `${url.origin}/mcp`,
            tools: TOOLS.map((t) => t.name),
            docs: "https://patchline-af3.pages.dev",
            cra_sandbox: "https://patchline-af3.pages.dev/cra/",
          },
          null,
          2
        ),
        {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
        }
      );
    }

    if (url.pathname === "/mcp" || url.pathname === "/") {
      if (request.method === "GET") {
        // Streamable HTTP GET probe: return 405 Method Not Allowed if client probes server-initiated SSE stream,
        // per MCP 2025-03-26 Streamable HTTP specification when standalone GET stream is not needed,
        // OR return JSON discovery when Accept prefers application/json.
        const accept = request.headers.get("Accept") || "";
        if (accept.includes("text/event-stream")) {
          return new Response("Standalone GET SSE stream not required; POST JSON-RPC 2.0 to /mcp.", {
            status: 405,
            headers: { Allow: "POST, OPTIONS", ...CORS_HEADERS },
          });
        }
        return new Response(
          JSON.stringify({ server: SERVER_INFO, mcp_endpoint: `${url.origin}/mcp`, tools: TOOLS }, null, 2),
          { status: 200, headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS } }
        );
      }

      if (request.method === "POST") {
        let payload;
        try {
          payload = await request.json();
        } catch {
          return new Response(
            JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }),
            { status: 400, headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS } }
          );
        }

        if (Array.isArray(payload)) {
          const responses = (await Promise.all(payload.map((m) => handleJsonRpc(m)))).filter((r) => r !== null);
          if (responses.length === 0) {
            return new Response(null, { status: 202, headers: CORS_HEADERS });
          }
          return new Response(JSON.stringify(responses), {
            status: 200,
            headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
          });
        }

        const resp = await handleJsonRpc(payload);
        if (resp === null) {
          return new Response(null, { status: 202, headers: CORS_HEADERS });
        }
        return new Response(JSON.stringify(resp), {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
        });
      }
    }

    return new Response(JSON.stringify({ error: "Not found", mcp_endpoint: `${url.origin}/mcp` }), {
      status: 404,
      headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS },
    });
  },
};
