---
phase: "recon / assess"
name: pt-web
description: Web application HackTricks index: testing checklist by class, entry points, bypasses, tooling.
---

# pt-web — self-contained ARTEX topic skill

Source: ARTEX pentest references/ht-web.md (inlined because worker sandboxes cannot read /app/skills).

# HackTricks — Web & API Index

Paths relative to `references/hacktricks/`. Covers `pentesting-web/` (172 pages) and the
per-technology web targets under `network-services-pentesting/pentesting-web/` (84 pages).

**Read order for an unfamiliar web target:** `network-services-pentesting/pentesting-web/README.md`
(discovery) → fingerprint the stack in *Technology-specific targets* below → `pentesting-web/web-vulnerabilities-methodology.md`
(per-input decision tree) → the vuln-class page.

---

## 0. Methodology & first probes

| Page | Contents |
|------|----------|
| `network-services-pentesting/pentesting-web/README.md` | 80/443 methodology: server version triage, step-by-step app discovery, tech fingerprinting |
| `pentesting-web/web-vulnerabilities-methodology.md` | Which classes to test per input source (proxies, user input, headers, files) |
| `pentesting-web/pocs-and-polygloths-cheatsheet/README.md` | Polyglot payload list covering CSTI/CRLF/LFI/SSRF/SSTI/XSLT/XSS in one string |
| `pentesting-web/pocs-and-polygloths-cheatsheet/web-vulns-list.md` | Quick shotgun payloads + differential probes for a new parameter |
| `network-services-pentesting/pentesting-web/403-and-401-bypasses.md` | Verb/header/path/param fuzzing to bypass 401/403 |
| `network-services-pentesting/pentesting-web/special-http-headers.md` | Header catalogue: hop-by-hop, Expect, Range, cache, conditionals, casing bypasses |
| `network-services-pentesting/pentesting-web/web-api-pentesting.md` | API pentest methodology summary |
| `network-services-pentesting/pentesting-web/code-review-tools.md` | SAST/CodeQL/Semgrep per language for whitebox review |
| `pentesting-web/web-tool-wfuzz.md` | wfuzz filtering/advanced switches |

## 1. Injection

| Page | Contents |
|------|----------|
| `pentesting-web/sql-injection/README.md` | Entry-point detection, union/error/blind/time/stacked/OOB, auth bypass, INSERT |
| `pentesting-web/sql-injection/mysql-injection/README.md` | MySQL: column count, union, SSRF, WAF bypass, FTS boolean-mode abuse, updatexml exfil |
| `pentesting-web/sql-injection/mysql-injection/mysql-ssrf.md` | FILE priv → SSRF/RCE |
| `pentesting-web/sql-injection/mssql-injection.md` | MSSQL: AD enum from SQLi, error-based vectors, SSRF, WAF tricks |
| `pentesting-web/sql-injection/postgresql-injection/README.md` | PostgreSQL read/write/RCE/privesc, WAF bypass |
| `pentesting-web/sql-injection/postgresql-injection/rce-with-postgresql-extensions.md` | RCE via extensions |
| `pentesting-web/sql-injection/postgresql-injection/rce-with-postgresql-languages.md` | RCE via plpython/plperl/C |
| `pentesting-web/sql-injection/postgresql-injection/network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md` | dblink port scan + NTLM challenge disclosure |
| `pentesting-web/sql-injection/postgresql-injection/big-binary-files-upload-postgresql.md` | Large objects upload |
| `pentesting-web/sql-injection/postgresql-injection/pl-pgsql-password-bruteforce.md` | In-DB password brute force |
| `pentesting-web/sql-injection/oracle-injection.md` | Oracle SSRF + 19c→23c packages |
| `pentesting-web/sql-injection/ms-access-sql-injection.md` | MS Access: limits, enumeration, filesystem |
| `pentesting-web/sql-injection/cypher-injection-neo4j.md` | Neo4j Cypher injection |
| `pentesting-web/sql-injection/sqlmap/README.md` + `sqlmap.md` | sqlmap args, injection placement, customization |
| `pentesting-web/sql-injection/sqlmap/second-order-injection-sqlmap.md` | Second-order with sqlmap, tamper limits |
| `pentesting-web/login-bypass/README.md`, `login-bypass/sql-login-bypass.md` | Login bypass checks + SQL auth-bypass payload set |
| `pentesting-web/nosql-injection.md` | MongoDB operators, blind script, recent CVEs |
| `pentesting-web/orm-injection.md` | Django/Beego/Prisma/Strapi/EF-OData/Ransack ORM leaks and filter oracles |
| `pentesting-web/rsql-injection.md` | RSQL/FIQL filter injection → info leak, authz evasion, IDOR, privesc |
| `pentesting-web/ldap-injection.md` | LDAP filter injection |
| `pentesting-web/xpath-injection.md` | XPath auth bypass, blind + OOB extraction |
| `pentesting-web/command-injection.md` | Shell metacharacter injection, blind detection |
| `pentesting-web/crlf-0d-0a.md` | CRLF header/response injection |
| `pentesting-web/parameter-pollution.md` | HPP per technology + JSON injection |
| `pentesting-web/email-injections.md` | Header injection in sent mail, name field, Reply-To abuse |
| `pentesting-web/formula-csv-doc-latex-ghostscript-injection.md` | CSV formula, LaTeX, Ghostscript injection |
| `pentesting-web/server-side-inclusion-edge-side-inclusion-injection.md` | SSI + ESI injection |
| `pentesting-web/xslt-server-side-injection-extensible-stylesheet-language-transformations.md` | XSLT: SSRF, file read/write, code exec |
| `pentesting-web/unicode-injection/README.md`, `unicode-injection/unicode-normalization.md` | Normalization bypasses, best-fit mapping, emoji injection |
| `pentesting-web/json-xml-yaml-hacking.md` | Parser-differential bugs across JSON/XML/YAML |

## 2. SSTI / template

| Page | Contents |
|------|----------|
| `pentesting-web/ssti-server-side-template-injection/README.md` | Detection, per-engine exploits, tooling, brute-force list |
| `pentesting-web/ssti-server-side-template-injection/jinja2-ssti.md` | Jinja2 chains incl. char-restricted variants |
| `pentesting-web/ssti-server-side-template-injection/el-expression-language.md` | Java EL payloads + WAF bypass |
| `pentesting-web/client-side-template-injection-csti.md` | AngularJS/Vue/Mavo client-side template injection |

## 3. XSS & client-side

| Page | Contents |
|------|----------|
| `pentesting-web/xss-cross-site-scripting/README.md` | The master page: contexts, raw HTML/attr/JS-string injection, DOM sinks, bypasses, payloads |
| `pentesting-web/xss-cross-site-scripting/dom-xss.md` | Sources/sinks, implicit globals, window.name, pre-seeded storage, template-literal gaps |
| `pentesting-web/xss-cross-site-scripting/dom-clobbering.md` | Clobbering window/document objects, forms, HTMLCollection-backed config |
| `pentesting-web/xss-cross-site-scripting/js-hoisting.md` | Hoisting to reach undefined functions |
| `pentesting-web/xss-cross-site-scripting/other-js-tricks.md` | JS fuzzing, .map files, sandbox escape, window recovery |
| `pentesting-web/xss-cross-site-scripting/shadow-dom.md` | Shadow roots, declarative shadow DOM injection, mXSS/sanitizer footguns |
| `pentesting-web/xss-cross-site-scripting/xss-in-markdown.md` | Markdown renderer XSS |
| `pentesting-web/xss-cross-site-scripting/steal-info-js.md` | Exfil snippets from an XSS |
| `pentesting-web/xss-cross-site-scripting/abusing-service-workers.md` | SW registration for persistence; importScripts via DOM clobbering |
| `pentesting-web/xss-cross-site-scripting/iframes-in-xss-and-csp.md` | Iframe behaviour under XSS/CSP/SOP |
| `pentesting-web/xss-cross-site-scripting/some-same-origin-method-execution.md` | SOME attack |
| `pentesting-web/xss-cross-site-scripting/server-side-xss-dynamic-pdf.md` | XSS in headless PDF renderers → SSRF/file read |
| `pentesting-web/xss-cross-site-scripting/pdf-injection.md` | PDF object injection, embedded actions |
| `pentesting-web/xss-cross-site-scripting/chrome-cache-to-xss.md` | Cache-backed XSS |
| `pentesting-web/xss-cross-site-scripting/wasm-linear-memory-template-overwrite-xss.md` | WASM memory corruption → DOM XSS |
| `pentesting-web/xss-cross-site-scripting/integer-overflow.md` | Integer math bugs in web apps |
| `pentesting-web/xss-cross-site-scripting/dom-invader.md`, `debugging-client-side-js.md` | Tooling for DOM sink hunting |
| `pentesting-web/xssi-cross-site-script-inclusion.md` | XSSI / JSONP data theft |
| `pentesting-web/dangling-markup-html-scriptless-injection/README.md` | Scriptless injection when JS is blocked |
| `pentesting-web/content-security-policy-csp-bypass/README.md` | Unsafe directives, JSONP/CDN gadgets, exfil bypasses |
| `pentesting-web/content-security-policy-csp-bypass/csp-bypass-self-+-unsafe-inline-with-iframes.md` | self + unsafe-inline iframe bypass |
| `pentesting-web/postmessage-vulnerabilities/README.md` | postMessage listener abuse, origin-check flaws |
| `pentesting-web/postmessage-vulnerabilities/bypassing-sop-with-iframes-1.md`, `pentesting-web/postmessage-vulnerabilities/bypassing-sop-with-iframes-2.md` | SOP bypass via iframes |
| `pentesting-web/postmessage-vulnerabilities/steal-postmessage-modifying-iframe-location.md`, `blocking-main-page-to-steal-postmessage.md` | Stealing messages |
| `pentesting-web/clickjacking.md`, `pentesting-web/iframe-traps.md`, `pentesting-web/reverse-tab-nabbing.md` | UI redress, iframe traps, tabnabbing |
| `pentesting-web/client-side-path-traversal.md` | CSPT: hunting workflow, cache poisoning assist, payload cookbook |

## 4. XS-Leaks / side channels

| Page | Contents |
|------|----------|
| `pentesting-web/xs-search/README.md` | Full XS-Leak catalogue: timing, event handlers, global limits, Performance API, error messages |
| `pentesting-web/xs-search/css-injection/README.md` + `css-injection-code.md` | CSS injection exfiltration |
| `pentesting-web/xs-search/css-injection/less-code-injection.md` | LESS injection → SSRF/file read |
| `pentesting-web/xs-search/connection-pool-example.md`, `connection-pool-by-destination-example.md` | Connection-pool oracles |
| `pentesting-web/xs-search/event-loop-blocking-+-lazy-images.md`, `performance.now-example.md`, `performance.now-+-force-heavy-task.md` | Timing oracles |
| `pentesting-web/xs-search/javascript-execution-xs-leak.md`, `cookie-bomb-+-onerror-xs-leak.md`, `url-max-length-client-side.md` | Other oracles |
| `pentesting-web/timing-attacks.md` | Making server-side timing attacks practical |
| `pentesting-web/uuid-insecurities.md` | UUIDv1 sandwich attack, predictable IDs |
| `pentesting-web/regular-expression-denial-of-service-redos.md` | Evil regex detection + payloads |

## 5. SSRF / XXE / file

| Page | Contents |
|------|----------|
| `pentesting-web/ssrf-server-side-request-forgery/README.md` | Protocols, allowlist bypass, gopher, PDF renderers, SSRF+command injection |
| `pentesting-web/ssrf-server-side-request-forgery/url-format-bypass.md` | URL parser bypass corpus |
| `pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md` | AWS/GCP/Azure/DigitalOcean metadata endpoints and token extraction |
| `pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md` | High-signal SSRF surfaces + blind canaries |
| `pentesting-web/xxe-xee-xml-external-entity.md` | XXE incl. hidden surfaces (SOAP/XLIFF/RSS/office), WAF bypass, XMLDecoder RCE |
| `pentesting-web/file-inclusion/README.md` | LFI/RFI/path traversal, PHP wrappers, top-25 params, .git exposure |
| `pentesting-web/file-inclusion/lfi2rce-via-php-filters.md` | Filter-chain RCE (no upload) |
| `pentesting-web/file-inclusion/lfi2rce-via-phpinfo.md`, `via-php_session_upload_progress.md`, `lfi2rce-via-temp-file-uploads.md` | Temp-file race LFI→RCE |
| `pentesting-web/file-inclusion/lfi2rce-via-nginx-temp-files.md`, `lfi2rce-via-eternal-waiting.md`, `lfi2rce-via-segmentation-fault.md`, `lfi2rce-via-compress.zlib-+-php_stream_prefer_studio-+-path-disclosure.md` | Server-specific LFI→RCE |
| `pentesting-web/file-inclusion/phar-deserialization.md` | phar:// → object injection |
| `pentesting-web/file-upload/README.md` | Upload bypass methodology, magic bytes, polyglots, zip/tar, ImageTragick, Jetty/uWSGI RCE |
| `generic-hacking/archive-extraction-path-traversal.md` | Zip-Slip / WinRAR CVE-2025-8088 class |

## 6. Deserialization & object injection

| Page | Contents |
|------|----------|
| `pentesting-web/deserialization/README.md` | PHP/Python/Node/Java/.NET deserialization overview + JNDI/JMS |
| `pentesting-web/deserialization/basic-java-deserialization-objectinputstream-readobject.md` | readObject anti-patterns, modern mitigations |
| `pentesting-web/deserialization/java-transformers-to-rutime-exec-payload.md` | CommonsCollections1 chain internals |
| `pentesting-web/deserialization/java-dns-deserialization-and-gadgetprobe.md` | Blind detection via DNS + GadgetProbe |
| `pentesting-web/deserialization/java-signedobject-gated-deserialization.md` | SignedObject-gated sinks, pre-auth reachability (CVE-2025-10035) |
| `pentesting-web/deserialization/jndi-java-naming-and-directory-interface-and-log4shell.md` | JNDI + Log4Shell exploitation and post-ex |
| `pentesting-web/deserialization/exploiting-__viewstate-parameter.md` | ViewState without secrets |
| `pentesting-web/deserialization/exploiting-__viewstate-knowing-the-secret.md` | ViewState forging with ysoserial.net |
| `pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md` | .NET gadgets, YSoNet, Sitecore/WSUS sinks |
| `pentesting-web/deserialization/java-jsf-viewstate-.faces-deserialization.md` | JSF ViewState |
| `pentesting-web/deserialization/php-deserialization-+-autoload-classes.md` | PHP autoload gadgets, PHPUnit PHPT, TCPDF POP chain |
| `pentesting-web/deserialization/python-yaml-deserialization.md` | YAML → RCE |
| `pentesting-web/deserialization/ruby-class-pollution.md`, `ruby-_json-pollution.md` | Ruby class/_json pollution |
| `pentesting-web/deserialization/livewire-hydration-synthesizer-abuse.md` | Laravel Livewire snapshot forging, CVE-2025-54068 |
| `pentesting-web/deserialization/nodejs-proto-prototype-pollution/README.md` | Prototype pollution fundamentals + client-side |
| `pentesting-web/deserialization/nodejs-proto-prototype-pollution/prototype-pollution-to-rce.md` | PP2RCE via env vars, --import, child_process, VM gadgets |
| `pentesting-web/deserialization/nodejs-proto-prototype-pollution/client-side-prototype-pollution.md` | Script gadgets, sanitizer bypass via PP |
| `pentesting-web/deserialization/nodejs-proto-prototype-pollution/express-prototype-pollution-gadgets.md` | Express-specific gadgets |
| `generic-methodologies-and-resources/python/class-pollution-pythons-prototype-pollution.md` | Python class pollution |

## 7. Access control, auth, session

| Page | Contents |
|------|----------|
| `pentesting-web/idor.md` | IDOR identification, McHire case study, impact framing, tooling |
| `pentesting-web/mass-assignment-cwe-915.md` | Hidden-field recon, role escalation, framework pitfalls |
| `pentesting-web/account-takeover.md` | ATO catalogue: unicode normalization, reset-token reuse, pre-ATO, CORS/CSRF/XSS→ATO, OAuth |
| `pentesting-web/registration-vulnerabilities.md` | Registration takeover, weak OTP/magic link, pre-hijacking, registration-as-reset |
| `pentesting-web/reset-password.md` | Reset poisoning, referrer leak, token prediction/reuse/expiry, response manipulation |
| `pentesting-web/2fa-bypass.md` | MFA/OTP bypass techniques |
| `pentesting-web/rate-limit-bypass.md` | Rate-limit bypass techniques + tools |
| `pentesting-web/captcha-bypass.md` | Captcha bypass and solving services |
| `pentesting-web/hacking-jwt-json-web-tokens.md` | JWT attack catalogue |
| `pentesting-web/oauth-to-account-takeover.md` | OAuth flaws: redirect_uri, race conditions, mutable claims, client confusion, scope upgrade |
| `pentesting-web/saml-attacks/README.md` | XSW, signature exclusion, cert faking, XXE/XSLT via SAML, Ruby-SAML CVE-2024-45409 |
| `pentesting-web/saml-attacks/saml-basics.md` | SAML flow and signature primer |
| `pentesting-web/hacking-with-cookies/README.md` | Cookie attributes, flags, prefixes, attacks |
| `pentesting-web/hacking-with-cookies/cookie-tossing.md`, `cookie-jar-overflow.md`, `cookie-bomb.md` | Cookie-write primitives incl. HttpOnly overwrite |
| `pentesting-web/csrf-cross-site-request-forgery.md` | CSRF defence bypasses, exploit templates, login CSRF brute force |
| `pentesting-web/cors-bypass.md` | Exploitable CORS misconfigs + bypasses |
| `pentesting-web/soap-jax-ws-threadlocal-auth-bypass.md` | ThreadLocal auth bypass in JAX-WS |
| `network-services-pentesting/pentesting-web/fortinet-fortiweb.md` | API-prefix traversal + CGIINFO impersonation auth bypass |

## 8. Business logic, race, payment

| Page | Contents |
|------|----------|
| `pentesting-web/race-condition.md` | Single-packet attack, RC methodology, hidden substates, WebSocket races |
| `pentesting-web/bypass-payment-process.md` | Payment flow bypass techniques |
| `pentesting-web/phone-number-injections.md` | Phone-number handling flaws |

## 9. Caching, proxies, smuggling

| Page | Contents |
|------|----------|
| `pentesting-web/cache-deception/README.md` | Cache poisoning vs deception, unkeyed inputs, exploitation examples |
| `pentesting-web/cache-deception/cache-poisoning-via-url-discrepancies.md` | Delimiter/normalization/static-resource tricks |
| `pentesting-web/cache-deception/cache-poisoning-to-dos.md` | CP-DoS primitives |
| `pentesting-web/http-request-smuggling/README.md` | CL.TE/TE.CL discovery, pipelining artifacts vs real desync, Turbo Intruder scripts |
| `pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md` | H2.TE/H2.CL downgrade chains |
| `pentesting-web/http-request-smuggling/browser-http-request-smuggling.md` | Browser-powered smuggling |
| `pentesting-web/http-response-smuggling-desync.md` | Response queue desync |
| `pentesting-web/http-connection-request-smuggling.md`, `http-connection-contamination.md` | Connection-state attacks |
| `pentesting-web/h2c-smuggling.md` | h2c upgrade smuggling, WebSocket smuggling |
| `pentesting-web/abusing-hop-by-hop-headers.md` | Hop-by-hop header abuse |
| `pentesting-web/proxy-waf-protections-bypass.md` | Nginx ACL path tricks, ModSecurity/AWS WAF bypass, multipart parser differentials |
| `network-services-pentesting/pentesting-web/uncovering-cloudflare.md` | Origin IP discovery + Cloudflare bypass |

## 10. Other classes

| Page | Contents |
|------|----------|
| `pentesting-web/open-redirect.md` | Redirect params, SVG uploads, hunting workflow |
| `pentesting-web/domain-subdomain-takeover.md` | Takeover detection, data sources, exploitation |
| `pentesting-web/dependency-confusion.md` | Attacker + defender playbooks per ecosystem |
| `pentesting-web/websocket-attacks.md` | CSWSH, fuzzing, MQTT-over-WS, races, WS smuggling |
| `pentesting-web/grpc-web-pentest.md` | gRPC-Web payload manipulation and JS analysis |
| `network-services-pentesting/pentesting-web/graphql.md` | Introspection-less enum, batching/alias rate-limit bypass, authz, @defer/@stream, CSRF/CSWSH |
| `pentesting-web/dapps-DecentralizedApplications.md` | Web3 DApp attack surface |
| `network-services-pentesting/pentesting-web/imagemagick-security.md` | MVG/msl injection, Ghostscript delegate, policy review |
| `network-services-pentesting/pentesting-web/put-method-webdav.md` | WebDAV PUT/MOVE exploitation |
| `network-services-pentesting/pentesting-web/cgi.md` | ShellShock, PATH_INFO abuse, PHP-CGI argument injection |
| `network-services-pentesting/pentesting-web/custom-protocols.md` | Custom UDP RPC enumeration and file-transfer abuse |
| `pentesting-web/browser-extension-pentesting-methodology/README.md` | Extension architecture, manifest, content/background/native messaging, audit checklist |
| `pentesting-web/browser-extension-pentesting-methodology/browext-clickjacking.md`, `browext-xss-example.md`, `browext-permissions-and-host_permissions.md`, `forced-extension-load-preferences-mac-forgery-windows.md` | Extension-specific attacks |

## 11. Technology-specific targets

**PHP** — `network-services-pentesting/pentesting-web/php-tricks-esp/README.md` (comparison bypass, EAR, wrappers, variable variables, Xdebug RCE) ·
`php-tricks-esp/php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md` ·
`php-tricks-esp/php-ssrf.md` ·
`php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md` plus 15 version-specific bypass pages in that same directory: `disable_functions-bypass-php-fpm-fastcgi.md`, `disable_functions-bypass-dl-function.md`, `disable_functions-bypass-imagick-less-than-3.3.0-php-greater-than-5.4-exploit.md`, `disable_functions-bypass-mod_cgi.md`, `disable_functions-bypass-via-mem.md`, `disable_functions-php-5.2.4-ioncube-extension-exploit.md`, `disable_functions-php-5.x-shellshock-exploit.md`, `disable_functions-bypass-php-perl-extension-safe_mode-bypass-exploit.md`, `disable_functions-bypass-php-5.2.3-win32std-ext-protections-bypass.md`, `disable_functions-bypass-php-5.2.4-and-5.2.5-php-curl.md`, `disable_functions-bypass-php-5.2-fopen-exploit.md`, `disable_functions-bypass-php-4-greater-than-4.2.0-php-5-pcntl_exec.md`, `disable_functions-bypass-php-7.0-7.4-nix-only.md`, `disable_functions-bypass-php-less-than-5.2.9-on-windows.md`, `disable_functions-bypass-php-safe_mode-bypass-via-proc_open-and-custom-environment-exploit.md`

**Python/Flask/Django** — `network-services-pentesting/pentesting-web/django.md` (cache→RCE, host-header reset poisoning, pickle session RCE, SSTI) ·
`flask.md` · `werkzeug.md` (console PIN derivation, path traversal) · `wsgi.md` (uWSGI magic vars, gopher pivot) · `python.md`

**Node/JS frameworks** — `nodejs-express.md` (cookie signature, query parser abuse, trust proxy, method override) ·
`nextjs.md` (architecture, server-action enumeration by hash) · `vuejs.md` · `angular.md` (checklist, sourcemaps, security model) ·
`electron-desktop-apps/README.md` (nodeIntegration/contextIsolation/preload/webviewTag RCE, shell.openExternal) plus
`electron-desktop-apps/electron-contextisolation-rce-via-ipc.md`,
`electron-desktop-apps/electron-contextisolation-rce-via-preload-code.md`,
`electron-desktop-apps/electron-contextisolation-rce-via-electron-internal-code.md`

**Ruby/Rails** — `ruby-tricks.md` (Rack LFI CVE-2025-27610, multipart ReDoS, secret_key_base cookie forging, signed-ID forging, Active Storage RCE)

**Java/.NET servers** — `tomcat/README.md` · `jboss.md` · `spring-actuators.md` (auth bypass, heapdump mining) ·
`iis-internet-information-services.md` (writable webroot, .config exec, path normalization, DataProtection decryption, fileless backdoors) ·
`telerik-ui-aspnet-ajax-unsafe-reflection-webresource-axd.md` · `dotnet-soap-wsdl-client-exploitation.md` (UNC NTLM capture, file:// writes) ·
`h2-java-sql-database.md` · `golang.md` · `jsp.md` · `perl-tricks.md`

**Web servers / proxies** — `apache.md` (handlers, CVE-2021-41773, .htaccess ErrorDocument LFI, confusion attack) ·
`nginx.md` (missing root location, alias LFI, unsafe variables, merge_slashes, proxy_pass normalization, header injection)

**CMS / apps** — `wordpress.md` (enum, plugin RCE, XSS→RCE, unauth ATO via social-login AJAX, REST key minting) ·
`drupal/README.md` + `drupal/drupal-rce.md` · `joomla.md` · `moodle.md` · `bolt-cms.md` · `prestashop.md` · `roundcube.md` ·
`jira.md` (Confluence RCEs, backdoor plugins) · `microsoft-sharepoint.md` (ToolShell chain) ·
`sitecore/README.md` (HTML cache poisoning → BinaryFormatter RCE) · `dotnetnuke-dnn.md` · `aem-adobe-experience-cloud.md` ·
`ispconfig.md` · `rocket-chat.md` · `servicenow.md` (widget table oracles, Table REST API) · `meshcentral.md` ·
`grafana.md` (datasource looting, CVE-2024-9264) · `zabbix.md` · `artifactory-hacking-guide.md` · `laravel.md` (APP_KEY crypto, CVE-2024-52301) ·
`symphony.md` (Symfony) · `git.md` · `zoneminder-motioneye-motion.md` · `vmware-esx-vcenter....md` · `buckets/README.md`, `buckets/firebase-database.md`

---

## Cross-references outside this index

- Payload strings for any class above → `patt-index.md` (PayloadsAllTheThings mirror)
- Service-level exploitation once you reach a backend (MSSQL, Redis, MongoDB, LDAP) → `ht-services.md`
- OS foothold after RCE → `ht-linux-containers.md` / `ht-windows-ad.md`
- Reverse shells, tunneling, exfil after RCE → `ht-recon-network.md`

