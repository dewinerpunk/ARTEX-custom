/*
 * Next.js Server Action ID harvester.
 *
 * Paste into the target page's DevTools console while on an App Router route (or run it through the
 * `browser_exec` tool's js(...) helper). It walks the page's /_next/static/chunks/ bundles, finds
 * action-ID references, and maps them to the export names the webpack output exposes.
 *
 * Returns rows: { name, id, chunk, chunkUrl }. `name === '(unresolved)'` means an ID was referenced
 * but its export name could not be recovered from that chunk - still worth probing.
 *
 * Limits: lazy-loaded chunks and non-webpack bundle formats are missed; a 40+ char hex string is a
 * LEAD, not confirmation (check the bundle uses it as an action reference); IDs change on every
 * deploy, so re-run after a release. Technique distilled from public Next.js Server Action writeups.
 */
(async () => {
  const CHUNK_IN_HTML = /static\/chunks\/([0-9a-f-]+\.js)/g;
  const REF_TO_ID = /([\w$]+)\s*=\s*\(0,[^)]+\)\s*\(\s*["']([0-9a-f]{40,})["']/g;
  const EXPORT_TO_REF = /([\w$]+):function\(\)\{return ([\w$]+)\}/g;

  const urls = new Set(
    [...document.querySelectorAll('script[src]')]
      .map((s) => s.src)
      .filter((u) => u.includes('/_next/static/chunks/'))
  );
  for (const m of document.documentElement.innerHTML.matchAll(CHUNK_IN_HTML)) {
    urls.add(new URL('/_next/static/chunks/' + m[1], location.origin).href);
  }
  if (!urls.size) console.warn('[havester] no chunk URLs found on this page');

  const rows = [];
  const seen = new Set();
  for (const url of urls) {
    let code;
    try {
      const res = await fetch(url);
      if (!res.ok) continue;
      code = await res.text();
    } catch {
      continue;
    }
    const chunk = (code.match(/push\(\[\[(\d+)/) || [null, '?'])[1];
    const refs = {};
    for (const m of code.matchAll(REF_TO_ID)) refs[m[1]] = m[2];
    // tier 1: ID with a recovered export name
    for (const m of code.matchAll(EXPORT_TO_REF)) {
      const id = refs[m[2]];
      if (!id || seen.has(id)) continue;
      rows.push({ name: m[1], id, chunk, chunkUrl: url });
      seen.add(id);
    }
    // tier 2: referenced ID with no export name in this chunk
    for (const id of Object.values(refs)) {
      if (seen.has(id)) continue;
      rows.push({ name: '(unresolved)', id, chunk, chunkUrl: url });
      seen.add(id);
    }
  }

  console.table(rows);
  console.log(
    '%d candidate action ID(s). Replay: POST <route> with Accept: text/x-component, ' +
      'Next-Action: <id>, Content-Type: text/plain;charset=UTF-8, and a JSON array of arguments - ' +
      'once you understand what the action does.',
    rows.length
  );
  return rows;
})();
