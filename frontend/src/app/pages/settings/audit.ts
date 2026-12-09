import { ChangeDetectionStrategy, Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { DatePipe, JsonPipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { Subject, Subscription } from 'rxjs';
import { debounceTime } from 'rxjs/operators';

import { Api } from '../../core/api';
import { Auth } from '../../core/auth';
import { Alerts } from '../../shared/alerts';
import { Clipboard } from '../../shared/clipboard';
import { Pager } from '../../shared/pager';
import type { AuditEvent, ChainVerification } from '../../core/models';

const AUDIT_ACTIONS = [
  'api_token.create', 'api_token.revoke',
  'auth.login', 'auth.login_failed', 'auth.logout', 'auth.mfa_verify',
  'authz.denied',
  'backup.create', 'backup.download', 'backup.restore', 'backup.verify',
  'changeset.rollback',
  'consumer.create', 'consumer.deliver', 'consumer.rebind', 'consumer.update',
  'credential.update',
  'job.retry',
  'key.adopt', 'key.create', 'key.deploy', 'key.destroy', 'key.import',
  'key.remove', 'key.reveal', 'key.revoke', 'key.rotate', 'key.update', 'key.verify',
  'reconcile.run', 'rotation_policy.update', 'snapshot.take',
  'target.create', 'target.delete', 'target.update',
  'user.create', 'user.update',
  'vault.kek_rotate', 'vault.seal', 'vault.unseal',
  'webhook.create',
];

const RESOURCE_TYPES = [
  'api_token', 'backup', 'changeset', 'consumer', 'credential',
  'job', 'key', 'principal', 'reconcile', 'rotation',
  'rotation_policy', 'snapshot', 'target', 'user', 'vault', 'webhook',
];

@Component({
  selector: 'skm-audit',
  imports: [Alerts, DatePipe, FormsModule, JsonPipe, Pager],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .toolbar { display: flex; gap: 0.6rem; align-items: center; margin-bottom: 1rem; flex-wrap: wrap; }
    .toolbar input[type=search] { max-width: 190px; }
    .toolbar input[type=date] { max-width: 155px; }
    .detail {
      font-family: var(--mono); font-size: 0.76rem; color: var(--text-muted);
      margin: 0; white-space: pre-wrap; word-break: break-word;
      overflow-x: auto; max-height: 20rem; overflow-y: auto;
    }
    .hash { font-family: var(--mono); font-size: 0.7rem; color: var(--text-faint); }
    tr.expandable { cursor: pointer; }
  `],
  template: `
    <p class="muted" style="margin-bottom: 1.2rem;">
      Every entry commits to its predecessor by hash. Altering or removing one
      invalidates every entry after it, and verification detects that.
    </p>

    <skm-alerts [error]="error" />

    @if (chain(); as c) {
      @if (c.valid) {
        <div class="notice ok">
          <strong>Chain intact.</strong> {{ c.checked }} events verified.
        </div>
      } @else {
        <div class="notice error">
          <strong>Chain broken at event {{ c.broken_at_seq }}.</strong> {{ c.reason }}
        </div>
      }
    }

    <div class="toolbar">
      <input type="search" placeholder="Actor…" [ngModel]="actorFilter()" (ngModelChange)="onActorChange($event)" name="audit-actor" />
      <select [ngModel]="actionFilter()" (ngModelChange)="actionFilter.set($event); onFilterChange()" name="audit-action" style="max-width: 185px;">
        <option value="">All actions</option>
        @for (a of actions; track a) { <option [value]="a">{{ a }}</option> }
      </select>
      <select [ngModel]="resourceFilter()" (ngModelChange)="resourceFilter.set($event); onFilterChange()" name="audit-resource" style="max-width: 165px;">
        <option value="">All resources</option>
        @for (r of resourceTypes; track r) { <option [value]="r">{{ r }}</option> }
      </select>
      <select [ngModel]="outcomeFilter()" (ngModelChange)="outcomeFilter.set($event); onFilterChange()" name="audit-outcome" style="max-width: 150px;">
        <option value="">All outcomes</option>
        <option value="success">success</option>
        <option value="failure">failure</option>
        <option value="denied">denied</option>
      </select>
      <input type="date" aria-label="From date" title="From date" [ngModel]="sinceFilter()" (ngModelChange)="sinceFilter.set($event); onFilterChange()" name="audit-since" />
      <input type="date" aria-label="To date" title="To date" [ngModel]="untilFilter()" (ngModelChange)="untilFilter.set($event); onFilterChange()" name="audit-until" />
      @if (hasFilters()) {
        <button class="ghost sm" type="button" (click)="clearFilters()">Clear</button>
      }
      <span class="spacer"></span>
      @if (auth.can('audit.export')) {
        <button class="ghost sm" type="button" [disabled]="exporting() !== null" (click)="exportAs('json')">
          @if (exporting() === 'json') { <span class="spinner"></span> } Export JSON
        </button>
        <button class="ghost sm" type="button" [disabled]="exporting() !== null" (click)="exportAs('csv')">
          @if (exporting() === 'csv') { <span class="spinner"></span> } Export CSV
        </button>
      }
      @if (auth.can('audit.verify')) {
        <button type="button" [disabled]="verifying()" (click)="verify()">
          @if (verifying()) { <span class="spinner"></span> } Verify chain integrity
        </button>
      }
    </div>

    <div class="card">
      @if (!auth.can('audit.read')) {
        <div class="empty">You do not have permission to view the audit trail.</div>
      } @else if (loading()) {
        <div class="empty"><span class="spinner"></span> Loading…</div>
      } @else if (events().length === 0) {
        <div class="empty">No audit events match.</div>
      } @else {
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>#</th><th>When</th><th>Actor</th><th>Action</th>
                  <th>Resource</th><th>Outcome</th><th>From</th></tr>
            </thead>
            <tbody>
              @for (e of events(); track e.seq) {
                <tr class="expandable" (click)="toggle(e.seq)">
                  <td class="faint small">{{ e.seq }}</td>
                  <td class="small">{{ e.occurred_at | date:'MMM d, HH:mm:ss' }}</td>
                  <td>{{ e.actor_name || e.actor_type }}</td>
                  <td class="mono small">{{ e.action }}</td>
                  <td class="muted truncate" style="max-width: 200px;">{{ e.resource_name || '—' }}</td>
                  <td>
                    <span class="badge" [class.ok]="e.outcome === 'success'"
                          [class.warn]="e.outcome === 'denied'"
                          [class.danger]="e.outcome === 'failure'">{{ e.outcome }}</span>
                  </td>
                  <td class="small faint">{{ e.ip_address || '—' }}</td>
                </tr>
                @if (expanded() === e.seq) {
                  <tr>
                    <td colspan="7" style="background: var(--bg-input);">
                      <pre class="detail">{{ e.detail | json }}</pre>
                      <div class="hash" style="margin-top: 0.5rem;">
                        hash {{ e.hash }}<br />prev {{ e.prev_hash || '(genesis)' }}
                      </div>
                    </td>
                  </tr>
                }
              }
            </tbody>
          </table>
        </div>
        <skm-pager [total]="total()" [limit]="pageSize" [offset]="offset()" (offsetChange)="onPageChange($event)" />
      }
    </div>
  `,
})
export class AuditPage implements OnInit {
  private readonly api = inject(Api);
  protected readonly auth = inject(Auth);
  private readonly clipboard = inject(Clipboard);
  private readonly destroyRef = inject(DestroyRef);

  private readonly actorChanged = new Subject<void>();
  private listSub?: Subscription;

  protected readonly events = signal<AuditEvent[]>([]);
  protected readonly pageSize = 50;
  protected readonly offset = signal(0);
  protected readonly total = signal(0);
  protected readonly chain = signal<ChainVerification | null>(null);
  protected readonly expanded = signal<number | null>(null);
  protected readonly loading = signal(true);
  protected readonly verifying = signal(false);
  protected readonly exporting = signal<'json' | 'csv' | null>(null);
  protected readonly error = signal<string | null>(null);

  protected readonly actions = AUDIT_ACTIONS;
  protected readonly resourceTypes = RESOURCE_TYPES;

  protected readonly actorFilter = signal('');
  protected readonly actionFilter = signal('');
  protected readonly resourceFilter = signal('');
  protected readonly outcomeFilter = signal('');
  protected readonly sinceFilter = signal('');
  protected readonly untilFilter = signal('');

  protected readonly hasFilters = computed(() => Boolean(
    this.actorFilter().trim() ||
    this.actionFilter() ||
    this.resourceFilter() ||
    this.outcomeFilter() ||
    this.sinceFilter() ||
    this.untilFilter(),
  ));

  ngOnInit(): void {
    this.actorChanged
      .pipe(debounceTime(250), takeUntilDestroyed(this.destroyRef))
      .subscribe(() => {
        this.offset.set(0);
        this.reload();
      });
    this.reload();
  }

  protected onActorChange(value: string): void {
    this.actorFilter.set(value);
    this.actorChanged.next();
  }

  protected onFilterChange(): void {
    this.offset.set(0);
    this.reload();
  }

  protected clearFilters(): void {
    this.actorFilter.set('');
    this.actionFilter.set('');
    this.resourceFilter.set('');
    this.outcomeFilter.set('');
    this.sinceFilter.set('');
    this.untilFilter.set('');
    this.offset.set(0);
    this.reload();
  }

  protected onPageChange(nextOffset: number): void {
    this.offset.set(nextOffset);
    this.reload();
  }

  private currentFilter(limit: number) {
    return {
      action: this.actionFilter() ? [this.actionFilter()] : undefined,
      actor: this.actorFilter().trim() || undefined,
      resource_type: this.resourceFilter() || undefined,
      outcome: this.outcomeFilter() || undefined,
      since: this.sinceFilter() || undefined,
      until: this.untilFilter() || undefined,
      limit,
    };
  }

  protected reload(): void {
    this.listSub?.unsubscribe();
    if (!this.auth.can('audit.read')) {
      this.events.set([]);
      this.total.set(0);
      this.loading.set(false);
      return;
    }
    this.loading.set(true);
    this.error.set(null);
    this.listSub = this.api.listAudit({
      ...this.currentFilter(this.pageSize),
      offset: this.offset(),
    }).subscribe({
      next: (r) => {
        this.events.set(r.items);
        this.total.set(r.total);
        this.loading.set(false);
      },
      error: (err: Error) => {
        this.error.set(err.message);
        this.loading.set(false);
      },
    });
  }

  protected exportAs(format: 'json' | 'csv'): void {
    this.exporting.set(format);
    this.error.set(null);
    this.api.exportAudit(format, this.currentFilter(1000)).subscribe({
      next: (res) => {
        this.exporting.set(null);
        this.clipboard.downloadBlob(res.filename, res.blob, `Exported ${res.filename}.`);
      },
      error: (err: Error) => {
        this.exporting.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected verify(): void {
    this.verifying.set(true);
    this.api.verifyAudit().subscribe({
      next: (c) => {
        this.chain.set(c);
        this.verifying.set(false);
      },
      error: (err: Error) => {
        this.error.set(err.message);
        this.verifying.set(false);
      },
    });
  }

  protected toggle(seq: number): void {
    this.expanded.set(this.expanded() === seq ? null : seq);
  }
}
