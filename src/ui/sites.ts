/** The "Sites" card of the admin page. Dialogs use the popover attribute, so the page needs no JavaScript. */
import { filterQuery, labelCounts } from '../labels.js';
import { siteTools, type SiteRow } from '../sites.js';
import { fmtTime, h, raw, type Raw } from './html.js';

/** Font Awesome from Andreas' asset server; the CSP in app.ts allows this origin for styles and fonts. */
export const ICON_ORIGIN = 'https://library.goo1.de';

const HEAD = raw(`<link rel="stylesheet" href="${ICON_ORIGIN}/fontawesome/7/css/all.min.css"><style>
.sites td:last-child{white-space:nowrap;text-align:right}.sites button.icon{padding:8px 11px}
.pop{width:min(460px,calc(100vw - 32px));white-space:normal;text-align:left;font-size:15px;background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:20px}
.pop::backdrop{background:rgba(0,0,0,.45)}.pop .end{display:flex;gap:8px;justify-content:flex-end;margin-top:14px}
@media (max-width:640px){.sites th:last-child,.sites td:last-child{display:table-cell;white-space:normal}}
</style>`);

export interface SitesView {
  all: SiteRow[];
  sites: SiteRow[];
  labels: Map<string, string[]>;
  q: string;
  label: string;
  csrf: Raw;
}

export function sitesCard({ all, sites, labels, q, label, csrf }: SitesView): Raw {
  const keep = filterQuery(q, label);
  const active = (l: string) => l.toLowerCase() === label.toLowerCase();
  const pill = (st: string) =>
    h`<span class="pill ${st === 'connected' ? 'ok' : st === 'needs_reconnect' || st === 'error' ? 'bad' : 'warn'}">${st.replace('_', ' ')}</span>`;

  const row = (x: SiteRow, i: number) => {
    const own = labels.get(x.id) || [];
    const url = (action: string) => `/admin/sites/${x.id}/${action}${keep}`;
    return h`<tr><td><b>${x.name}</b><br><span class="muted">${x.id}</span>${own.length ? h`<br>${own.map((l) => h`<a class="pill" style="text-decoration:none;color:var(--accent)" href="/admin${filterQuery('', l)}">${l}</a> `)}` : ''}</td>
      <td>${pill(x.status)}${x.last_error ? h`<br><span class="bad" style="font-size:13px">${x.last_error}</span>` : ''}</td>
      <td>${x.scope || '—'}</td><td>${x.bridge_version || '—'}</td><td>${siteTools(x).length || '—'}<br><span class="muted">${fmtTime(x.tools_at)}</span></td>
      <td>
        <form class="inline" method="post" action="${url('connect')}">${csrf}<button type="submit">${x.status === 'connected' ? 'Reconnect' : 'Connect'}</button></form>
        <form class="inline" method="post" action="${url('refresh')}">${csrf}<button class="sec" type="submit">Refresh tools</button></form>
        <button class="sec icon" type="button" popovertarget="edit-${i}" title="Edit" aria-label="Edit ${x.name}"><i class="fa-solid fa-pen" aria-hidden="true"></i></button>
        <button class="danger icon" type="button" popovertarget="remove-${i}" title="Remove" aria-label="Remove ${x.name}"><i class="fa-solid fa-trash-can" aria-hidden="true"></i></button>
        <div class="pop" id="edit-${i}" popover><h2>Edit site</h2>
          <form method="post" action="${url('edit')}">${csrf}
            <label><span>Name</span><input type="text" name="name" value="${x.name}" maxlength="100" required></label>
            <label><span>Labels, separated by commas (e.g. the customer)</span><input type="text" name="labels" value="${own.join(', ')}" maxlength="420"></label>
            <p class="muted" style="margin:0">MCP address<br><code>${x.mcp_url || x.base_url}</code></p>
            <div class="end"><button class="sec" type="button" popovertarget="edit-${i}" popovertargetaction="hide">Cancel</button><button type="submit">Save</button></div></form></div>
        <div class="pop" id="remove-${i}" popover><h2>Remove “${x.name}”?</h2>
          <p>Claude can no longer reach <b>${x.id}</b> through WP Fleet. To use it again you have to add and approve the site again.</p>
          <form method="post" action="${url('remove')}">${csrf}
            <div class="end"><button class="sec" type="button" popovertarget="remove-${i}" popovertargetaction="hide">Cancel</button><button class="danger" type="submit">Remove</button></div></form></div>
      </td></tr>`;
  };

  return h`${HEAD}<div class="card"><h1>Sites <span class="muted">${keep ? sites.length + ' of ' + all.length : all.length}</span></h1>
    <form method="get" action="/admin" class="row">
      ${label ? h`<input type="hidden" name="label" value="${label}">` : ''}
      <label><span>Filter by name, address, label or status</span><input type="text" name="q" value="${q}" maxlength="100"></label>
      <p style="margin:0 0 10px"><button type="submit">Filter</button> ${keep ? h`<a class="btn sec" href="/admin">Show all</a>` : ''}</p></form>
    <p style="margin:0 0 12px;line-height:2">${labelCounts(labels).map(
      (l) => h`<a class="pill ${active(l.label) ? 'ok' : 'muted'}" style="text-decoration:none" href="/admin${filterQuery(q, active(l.label) ? '' : l.label)}">${l.label} (${l.n})</a> `,
    )}</p>
    <table class="sites"><tr><th>Site</th><th>Status</th><th>Access</th><th>Bridge</th><th>Tools</th><th></th></tr>${sites.map(row)}</table>
    ${sites.length ? '' : h`<p class="muted">${all.length ? 'No site matches this filter.' : 'No sites yet.'}</p>`}
    <h2 style="margin-top:18px">Add a site</h2>
    <form method="post" action="/admin/sites" class="row">${csrf}
      <label><span>Site URL (goo1 Claude Bridge 1.6 or newer)</span><input type="url" name="url" placeholder="https://example.com" required></label>
      <label><span>Name (optional)</span><input type="text" name="name" maxlength="100"></label>
      <label><span>Labels (optional, separated by commas)</span><input type="text" name="labels" maxlength="420"></label>
      <button type="submit">Add and connect</button></form>
    <p class="muted">“Connect” opens the site's own approval page (log in to WordPress as an administrator and choose the access level). Removing a site here does not delete the connection on the site — disconnect “WP Fleet” there under Claude Bridge → Connector (OAuth).</p>
  </div>`;
}
