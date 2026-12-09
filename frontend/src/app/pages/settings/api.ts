import { ChangeDetectionStrategy, Component, OnInit, computed, inject, signal } from '@angular/core';
import { FormsModule } from '@angular/forms';

import { Api } from '../../core/api';
import type { OpenApiDoc, OpenApiOperation, OpenApiParam } from '../../core/models';
import { Alerts } from '../../shared/alerts';
import { Clipboard } from '../../shared/clipboard';
import { plural } from '../../shared/format';

/** One endpoint, flattened out of the OpenAPI document for rendering. */
interface Endpoint {
  method: string;
  path: string;
  op: OpenApiOperation;
  tag: string;
  search: string;
}

/**
 * The API reference, rendered from the server's own OpenAPI document.
 *
 * Nothing here is written by hand, which is the point: the document is
 * generated from the same route table the router is built from, so this screen
 * cannot describe an endpoint that does not exist or miss one that does.
 */
@Component({
  selector: 'skm-apidocs',
  imports: [FormsModule, Alerts],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .layout { display: grid; grid-template-columns: 12rem 1fr; gap: 1.5rem; align-items: start; }
    @media (max-width: 60rem) { .layout { grid-template-columns: 1fr; } }
    .toc { position: sticky; top: 1rem; }
    .toc a { display: block; padding: 0.2rem 0; font-size: 0.86rem;
             color: var(--text-muted); text-decoration: none; }
    .toc a:hover { color: var(--accent); }
    .intro { white-space: pre-wrap; font-size: 0.9rem; color: var(--text-muted);
             margin-bottom: 1.6rem; }
    .ep { border: 1px solid var(--border-soft); border-radius: var(--radius-md);
          padding: 0.9rem 1.1rem; margin-bottom: 0.7rem; background: var(--bg-panel); }
    .sig {
      display: flex; width: 100%; background: none; border: none; padding: 0;
      text-align: left; white-space: normal; color: inherit; font-weight: 400;
      gap: 0.7rem; align-items: center; cursor: pointer; flex-wrap: wrap;
    }
    .sig:hover { background: none; border-color: transparent; }
    .m { font-family: var(--mono); font-size: 0.7rem; font-weight: 600; letter-spacing: 0.06em;
         padding: 0.22rem 0.45rem; border-radius: 4px; color: #fff; flex-shrink: 0; }
    .m.GET { background: #4ea1d3; } .m.POST { background: #4caf7d; }
    .m.PATCH { background: #d6a44c; } .m.DELETE { background: #d2686a; }
    .p { font-family: var(--mono); font-size: 0.87rem; }
    .sum { color: var(--text-muted); font-size: 0.86rem; }
    .body { margin-top: 0.9rem; border-top: 1px solid var(--border-soft); padding-top: 0.9rem; }
    .desc { white-space: pre-wrap; font-size: 0.88rem; margin: 0 0 0.8rem; }
    .lbl { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em;
           color: var(--text-dim); margin-top: 0.9rem; }
    table { width: 100%; border-collapse: collapse; font-size: 0.84rem; margin-top: 0.4rem; }
    td, th { text-align: left; padding: 0.3rem 0.6rem 0.3rem 0;
             border-bottom: 1px solid var(--border-soft); vertical-align: top; }
    th { font-size: 0.74rem; color: var(--text-dim); font-weight: 500; }
    td.n { font-family: var(--mono); white-space: nowrap; }
    td.t { font-family: var(--mono); font-size: 0.78rem; color: var(--text-dim); white-space: nowrap; }
    .req { color: var(--danger); font-size: 0.72rem; }
    .resp-code { font-family: var(--mono); font-size: 0.76rem; font-weight: 600;
                 padding: 0.12rem 0.45rem; border-radius: 4px; display: inline-block; }
    .resp-code.ok { background: rgba(var(--ok-rgb), 0.14); color: var(--ok); }
    .resp-code.warn { background: rgba(var(--danger-rgb), 0.12); color: var(--warn); }
    .resp-code.danger { background: rgba(var(--danger-rgb), 0.16); color: var(--danger); }
    pre { background: var(--bg-sunken); border: 1px solid var(--border-soft);
          border-radius: var(--radius-md); padding: 0.7rem 0.9rem; overflow-x: auto;
          font-family: var(--mono); font-size: 0.78rem; margin: 0.4rem 0 0; }
    .toolbar { display: flex; gap: 0.6rem; align-items: center; margin-bottom: 1.2rem;
               flex-wrap: wrap; }
    .toolbar input { max-width: 20rem; }
    .spacer { flex: 1; }
  `],
  template: `
    <p class="muted" style="margin-bottom: 1.2rem;">API reference, generated from the server's route table.</p>

    <div class="row" style="align-items: center; margin-bottom: 1.2rem;">
      <a class="ghost sm" href="/api/v1/openapi.json" target="_blank" rel="noopener">openapi.json</a>
      <a class="ghost sm" href="/api/v1/docs" target="_blank" rel="noopener">Standalone HTML</a>
    </div>

    <skm-alerts [error]="error" />

    <div class="toolbar">
      <input type="search" placeholder="Filter by path, summary, or permission…"
             [(ngModel)]="query" (ngModelChange)="filter.set($event)" name="q" />
      <span class="spacer"></span>
      <span class="small faint">{{ shown().length }} of {{ plural(endpoints().length, 'endpoint') }}</span>
    </div>

    @if (doc(); as d) {
      <div class="intro">{{ d.info.description }}</div>

      <div class="layout">
        <nav class="toc">
          @for (tag of tags(); track tag) {
            <a [href]="'#tag-' + tag" (click)="jump($event, tag)">{{ tag }}</a>
          }
        </nav>

        <div>
          @for (tag of tags(); track tag) {
            @if (byTag(tag).length) {
              <h2 [id]="'tag-' + tag" style="margin-top: 1.6rem;">{{ tag }}</h2>
              @for (e of byTag(tag); track e.method + e.path) {
                <div class="ep">
                  <button type="button" class="sig" [attr.aria-expanded]="open() === e.method + e.path" (click)="toggle(e)">
                    <span class="m" [class]="e.method">{{ e.method }}</span>
                    <span class="p">{{ e.path }}</span>
                    <span class="spacer"></span>
                    <span class="sum">{{ e.op.summary }}</span>
                  </button>

                  @if (open() === e.method + e.path) {
                    <div class="body">
                      <p class="desc">{{ e.op.description }}</p>

                      @if (params(e, 'path').length) {
                        <div class="lbl">Path</div>
                        <div class="table-wrap">
                          <table><tbody>
                            @for (p of params(e, 'path'); track p.name) {
                              <tr><td class="n">{{ p.name }}</td><td>{{ p.description }}</td></tr>
                            }
                          </tbody></table>
                        </div>
                      }

                      @if (params(e, 'query').length) {
                        <div class="lbl">Query</div>
                        <div class="table-wrap">
                          <table>
                            <thead><tr><th>Name</th><th>Type</th><th>Description</th></tr></thead>
                            <tbody>
                              @for (p of params(e, 'query'); track p.name) {
                                <tr><td class="n">{{ p.name }}
                                        @if (p.required) { <span class="req">required</span> }</td>
                                    <td class="t">{{ schemaType(p.schema) }}</td>
                                    <td>{{ p.description }}</td></tr>
                              }
                            </tbody>
                          </table>
                        </div>
                      }

                      @if (bodyFields(e).length) {
                        <div class="lbl">Body</div>
                        <div class="table-wrap">
                          <table>
                            <thead><tr><th>Field</th><th>Type</th><th>Description</th></tr></thead>
                            <tbody>
                              @for (f of bodyFields(e); track f.name) {
                                <tr>
                                  <td class="n">{{ f.name }}
                                      @if (f.required) { <span class="req">required</span> }</td>
                                  <td class="t">{{ f.type }}</td>
                                  <td>{{ f.description }}</td>
                                </tr>
                              }
                            </tbody>
                          </table>
                        </div>
                      }

                      @if (responses(e).length) {
                        <div class="lbl">Responses</div>
                        <div class="table-wrap">
                          <table>
                            <thead><tr><th>Status</th><th>Description</th></tr></thead>
                            <tbody>
                              @for (r of responses(e); track r.code) {
                                <tr>
                                  <td class="n"><span class="resp-code" [class]="statusTone(r.code)">{{ r.code }}</span></td>
                                  <td>
                                    {{ r.description }}
                                    @if (r.schema) { <code class="mono small" style="margin-left: 0.4rem;">{{ r.schema }}</code> }
                                  </td>
                                </tr>
                              }
                            </tbody>
                          </table>
                        </div>
                      }

                      <div class="row between" style="margin-top: 0.9rem;">
                        <div class="lbl" style="margin-top: 0;">Example</div>
                        <button class="ghost sm" type="button" (click)="clipboard.copy(curl(e), 'curl example copied.')">Copy</button>
                      </div>
                      <pre>{{ curl(e) }}</pre>
                    </div>
                  }
                </div>
              }
            }
          }
        </div>
      </div>
    } @else if (!error()) {
      <div class="empty"><span class="spinner"></span> Loading the specification…</div>
    }
  `,
})
export class ApiDocsPage implements OnInit {
  private readonly api = inject(Api);
  protected readonly clipboard = inject(Clipboard);
  protected readonly plural = plural;

  protected readonly doc = signal<OpenApiDoc | null>(null);
  protected readonly error = signal<string | null>(null);
  protected readonly open = signal<string | null>(null);
  protected readonly filter = signal('');

  protected query = '';

  /** Every operation, flattened once so filtering is a string match. */
  protected readonly endpoints = computed<Endpoint[]>(() => {
    const d = this.doc();
    if (!d) return [];

    const out: Endpoint[] = [];
    for (const [path, methods] of Object.entries(d.paths)) {
      for (const [method, op] of Object.entries(methods)) {
        out.push({
          method: method.toUpperCase(),
          path,
          op,
          tag: op.tags?.[0] ?? 'Other',
          search: `${method} ${path} ${op.summary} ${op.description}`.toLowerCase(),
        });
      }
    }
    return out.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
  });

  protected readonly shown = computed(() => {
    const q = this.filter().trim().toLowerCase();
    if (!q) return this.endpoints();
    return this.endpoints().filter((e) => e.search.includes(q));
  });

  protected readonly tags = computed(() => {
    const seen = new Set(this.shown().map((e) => e.tag));
    return [...seen].sort();
  });

  ngOnInit(): void {
    this.api.openApi().subscribe({
      next: (d) => this.doc.set(d),
      error: (err: Error) => this.error.set(err.message),
    });
  }

  protected byTag(tag: string): Endpoint[] {
    return this.shown().filter((e) => e.tag === tag);
  }

  protected toggle(e: Endpoint): void {
    const key = e.method + e.path;
    this.open.set(this.open() === key ? null : key);
  }

  protected jump(ev: Event, tag: string): void {
    ev.preventDefault();
    document.getElementById('tag-' + tag)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  protected params(e: Endpoint, where: 'path' | 'query'): OpenApiParam[] {
    return (e.op.parameters ?? []).filter((p) => p.in === where);
  }

  protected bodyFields(e: Endpoint): { name: string; type: string; description: string; required: boolean }[] {
    const schema = e.op.requestBody?.content['application/json'].schema;
    if (!schema?.properties) return [];

    const required = new Set(schema.required ?? []);
    return Object.entries(schema.properties).map(([name, prop]) => ({
      name,
      type: this.schemaType(prop),
      description: prop.description,
      required: required.has(name),
    }));
  }

  protected schemaType(schema: { type: string; items?: { type: string } }): string {
    if (schema.type === 'array' && schema.items?.type) {
      return `${schema.items.type}[]`;
    }
    return schema.type;
  }

  protected responses(e: Endpoint): { code: string; description: string; schema?: string }[] {
    if (!e.op.responses) return [];
    return Object.entries(e.op.responses)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([code, resp]) => ({
        code,
        description: resp.description,
        schema: resp.content?.['application/json']?.schema?.description,
      }));
  }

  protected statusTone(code: string): string {
    if (code.startsWith('2')) return 'ok';
    if (code.startsWith('5')) return 'danger';
    return 'warn';
  }

  /** A copyable example, built the same way the server's own page builds one. */
  protected curl(e: Endpoint): string {
    const lines = ['curl -sS'];
    if (e.method !== 'GET') lines[0] += ` -X ${e.method}`;
    const isPublic = Array.isArray(e.op.security) && e.op.security.length === 0;
    if (!isPublic) {
      lines.push(`  -H 'Authorization: Bearer $SKM_TOKEN'`);
    }

    const fields = this.bodyFields(e).filter((f) => f.required);
    if (fields.length) {
      lines.push(`  -H 'Content-Type: application/json'`);
      const body = fields.map((f) => `"${f.name}": ${sample(f.type)}`).join(', ');
      lines.push(`  -d '{${body}}'`);
    }
    const reqQuery = this.params(e, 'query').filter((p) => p.required);
    const qs = reqQuery.length ? `?${reqQuery.map((p) => `${p.name}=…`).join('&')}` : '';
    lines.push(`  "$SKM_URL${e.path}${qs}"`);
    return lines.join(' \\\n');
  }
}

function sample(type: string): string {
  if (type.endsWith('[]')) return '["…"]';
  switch (type) {
    case 'boolean': return 'true';
    case 'integer': return '0';
    case 'array': return '["…"]';
    case 'object': return '{}';
    default: return '"…"';
  }
}
