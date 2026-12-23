/** Labels for sites (e.g. the customer a site belongs to) and the filter of the admin site list. */
import type { Deps } from './config.js';
import type { SiteRow } from './sites.js';

const MAX_LABELS = 10;
const MAX_LENGTH = 40;

/** "John Lindo, Event" → ['John Lindo', 'Event'] (trimmed, unique regardless of case). */
export function parseLabels(input: string): string[] {
  const out = new Map<string, string>();
  for (const part of input.split(',')) {
    const label = part.replace(/\s+/g, ' ').trim().slice(0, MAX_LENGTH).trim();
    if (label && !out.has(label.toLowerCase())) out.set(label.toLowerCase(), label);
  }
  return [...out.values()].slice(0, MAX_LABELS);
}

/** All labels, by site id. */
export async function labelsBySite(d: Deps): Promise<Map<string, string[]>> {
  const rows = await d.sql.all<{ site_id: string; label: string }>('SELECT site_id, label FROM site_labels ORDER BY label COLLATE NOCASE');
  const map = new Map<string, string[]>();
  for (const r of rows) map.set(r.site_id, [...(map.get(r.site_id) || []), r.label]);
  return map;
}

/** Replace the labels of a site. A label that exists already keeps its spelling. */
export async function setLabels(d: Deps, siteId: string, labels: string[]): Promise<void> {
  await d.sql.run('DELETE FROM site_labels WHERE site_id = ?', [siteId]);
  for (const label of labels) {
    const known = await d.sql.get<{ label: string }>('SELECT label FROM site_labels WHERE label = ? COLLATE NOCASE LIMIT 1', [label]);
    await d.sql.run('INSERT INTO site_labels (site_id, label) VALUES (?,?)', [siteId, known ? known.label : label]);
  }
}

/** Distinct labels with the number of sites. */
export function labelCounts(labels: Map<string, string[]>): { label: string; n: number }[] {
  const count = new Map<string, number>();
  for (const list of labels.values()) for (const l of list) count.set(l, (count.get(l) || 0) + 1);
  return [...count].map(([label, n]) => ({ label, n })).sort((a, b) => a.label.localeCompare(b.label));
}

/** Every word of `q` must occur in the name, URL, status or a label; `label` must match exactly. */
export function filterSites(sites: SiteRow[], labels: Map<string, string[]>, q: string, label: string): SiteRow[] {
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  return sites.filter((s) => {
    const own = labels.get(s.id) || [];
    if (label && !own.some((l) => l.toLowerCase() === label.toLowerCase())) return false;
    const hay = [s.name, s.base_url, s.status.replace('_', ' '), ...own].join('\n').toLowerCase();
    return words.every((w) => hay.includes(w));
  });
}

/** Query string that keeps the current filter ('' when there is none). */
export function filterQuery(q: string, label: string): string {
  const p = new URLSearchParams();
  if (q) p.set('q', q);
  if (label) p.set('label', label);
  const s = p.toString();
  return s ? '?' + s : '';
}
