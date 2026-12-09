import { ChangeDetectionStrategy, Component, DestroyRef, OnDestroy, OnInit, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { debounceTime, filter } from 'rxjs/operators';

import { Api } from '../../core/api';
import { Auth } from '../../core/auth';
import { Live } from '../../core/live';
import { Alerts } from '../../shared/alerts';
import { Confirm } from '../../shared/confirm';
import { Pager } from '../../shared/pager';
import type { Job, JobLog } from '../../core/models';

function isJobActive(j: Job): boolean {
  return j.state === 'queued' || j.state === 'running';
}

const JOB_TYPES = [
  'deploy', 'reconcile', 'rotation.step', 'rotation.stage',
  'rotation.verify', 'rotation.retire', 'webhook.deliver',
  'consumer.deliver', 'backup.create',
];

@Component({
  selector: 'skm-jobs',
  imports: [Alerts, DatePipe, FormsModule, Pager],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .state { font-size: 0.75rem; padding: 0.1rem 0.45rem; border-radius: 999px;
             border: 1px solid var(--border-soft); white-space: nowrap; }
    .state.running { color: var(--accent); border-color: var(--accent-dim); }
    .state.ok { color: var(--ok); border-color: var(--ok); }
    .state.bad { color: var(--danger); border-color: var(--danger); }

    .log { font-family: var(--mono); font-size: 0.8rem; background: var(--bg-sunken);
           border: 1px solid var(--border-soft); border-radius: var(--radius-md);
           padding: 0.6rem 0.8rem; max-height: 22rem; overflow-y: auto; }
    .log .line { display: flex; gap: 0.7rem; padding: 0.1rem 0; }
    .log .at { color: var(--text-dim); flex-shrink: 0; }
    .log .warn { color: var(--warn); }
    .log .error { color: var(--danger); }
    .filters { display: flex; gap: 0.4rem; flex-wrap: wrap; margin-bottom: 0.8rem; align-items: center; }
    .filters button.on { border-color: var(--accent); color: var(--accent); }
  `],
  template: `
    <p class="muted" style="margin-bottom: 1.2rem;">Monitor scheduled work and manual operations.</p>

    <skm-alerts [error]="error" [notice]="notice" />

    <p class="small faint">
      Every rotation step, deploy, and fleet check runs as a durable job.
      A job that gave up stays here rather than disappearing — that is exactly
      what you need to see when something stopped working.
    </p>

    <div class="filters">
      @for (f of stateFilters; track f.value) {
        <button class="ghost sm" type="button" [class.on]="filter() === f.value"
                (click)="setFilter(f.value)">{{ f.label }}</button>
      }
      <span class="spacer"></span>
      <select [ngModel]="typeFilter()" (ngModelChange)="setTypeFilter($event)" name="job-type" style="max-width: 190px;">
        <option value="">All job types</option>
        @for (t of jobTypes; track t) { <option [value]="t">{{ t }}</option> }
      </select>
    </div>

    <div class="card" style="margin-bottom: 1.4rem;">
      @if (!auth.can('job.read')) {
        <div class="empty">You do not have permission to view jobs.</div>
      } @else if (jobs().length) {
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>State</th><th>Type</th><th>Attempts</th><th>Started</th><th>Detail</th><th></th></tr>
            </thead>
            <tbody>
              @for (j of jobs(); track j.id) {
                <tr (click)="open(j)" style="cursor: pointer;"
                    [style.background]="selected()?.id === j.id ? 'var(--bg-sunken)' : ''">
                  <td><span class="state" [class]="stateClass(j.state)">{{ j.state }}</span></td>
                  <td><code class="small">{{ j.type }}</code></td>
                  <td class="small">{{ j.attempts }}/{{ j.max_attempts }}</td>
                  <td class="small faint">{{ j.started_at ? (j.started_at | date: 'short') : '—' }}</td>
                  <td class="small faint" style="max-width: 28rem; overflow: hidden; text-overflow: ellipsis;">
                    {{ j.last_error || '' }}
                  </td>
                  <td style="text-align: right; white-space: nowrap;">
                    @if ((j.state === 'dead' || j.state === 'failed') && auth.can('job.write')) {
                      <button class="ghost sm" type="button" (click)="retry(j, $event)" [disabled]="busyId() !== null">
                        @if (busyId() === j.id) { <span class="spinner"></span> } Retry
                      </button>
                    }
                    @if ((j.state === 'queued' || j.state === 'running') && auth.can('job.cancel')) {
                      <button class="ghost sm" type="button" (click)="cancel(j, $event)" [disabled]="busyId() !== null">
                        @if (busyId() === j.id) { <span class="spinner"></span> } Cancel
                      </button>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        <skm-pager [total]="total()" [limit]="pageSize" [offset]="offset()" (offsetChange)="onPageChange($event)" />
      } @else {
        <div class="empty">No jobs match this filter.</div>
      }
    </div>

    @if (selected(); as j) {
      <div class="card">
        <div class="card-header">
          <h2><code>{{ j.type }}</code></h2>
          <span class="state" [class]="stateClass(j.state)">{{ j.state }}</span>
        </div>
        <div class="card-body">
          @if (j.last_error) { <div class="notice error">{{ j.last_error }}</div> }

          @if (logs().length) {
            <div class="log">
              @for (l of logs(); track l.id) {
                <div class="line">
                  <span class="at">{{ l.logged_at | date: 'HH:mm:ss' }}</span>
                  <span [class]="l.level">{{ l.message }}</span>
                </div>
              }
            </div>
          } @else {
            <div class="empty">This job has written no progress lines.</div>
          }
        </div>
      </div>
    }
  `,
})
export class JobsPage implements OnInit, OnDestroy {
  private readonly api = inject(Api);
  protected readonly auth = inject(Auth);
  private readonly live = inject(Live);
  private readonly confirm = inject(Confirm);
  private readonly route = inject(ActivatedRoute);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly jobs = signal<Job[]>([]);
  protected readonly pageSize = 25;
  protected readonly offset = signal(0);
  protected readonly total = signal(0);
  protected readonly logs = signal<JobLog[]>([]);
  protected readonly selected = signal<Job | null>(null);
  protected readonly filter = signal<string>('');
  protected readonly typeFilter = signal<string>('');
  protected readonly error = signal<string | null>(null);
  protected readonly notice = signal<string | null>(null);
  protected readonly busyId = signal<string | null>(null);

  protected readonly jobTypes = JOB_TYPES;
  protected readonly stateFilters = [
    { label: 'All', value: '' },
    { label: 'Running', value: 'running' },
    { label: 'Queued', value: 'queued' },
    { label: 'Dead', value: 'dead' },
    { label: 'Failed', value: 'failed' },
    { label: 'Cancelled', value: 'cancelled' },
    { label: 'Succeeded', value: 'succeeded' },
  ];

  private cursor = 0;
  private detach?: () => void;
  private poller?: ReturnType<typeof setInterval>;

  ngOnInit(): void {
    this.route.queryParamMap
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe((params) => {
        const st = params.get('state') ?? '';
        const allowed = this.stateFilters.some((f) => f.value === st);
        this.filter.set(allowed ? st : '');
        const tp = params.get('type') ?? '';
        this.typeFilter.set(tp);
        this.offset.set(0);
        this.refresh();
      });

    if (this.auth.can('job.read')) {
      this.detach = this.live.attach();
      this.live.events$
        .pipe(
          filter((ev) =>
            ev.type === 'job.updated' ||
            ev.type === 'job.failed' ||
            ev.type.startsWith('rotation.') ||
            ev.type === 'backup.completed' ||
            ev.type === 'key.deployed' ||
            ev.type === 'deploy.failed' ||
            ev.type === 'drift.detected'),
          debounceTime(300),
          takeUntilDestroyed(this.destroyRef),
        )
        .subscribe(() => this.refresh());
    }
  }

  ngOnDestroy(): void {
    this.detach?.();
    if (this.poller) clearInterval(this.poller);
  }

  protected setFilter(value: string): void {
    this.filter.set(value);
    this.offset.set(0);
    this.refresh();
  }

  protected setTypeFilter(value: string): void {
    this.typeFilter.set(value);
    this.offset.set(0);
    this.refresh();
  }

  protected onPageChange(nextOffset: number): void {
    this.offset.set(nextOffset);
    this.refresh();
  }

  private syncPoller(): void {
    const cur = this.selected();
    const needsPoll = this.jobs().some(isJobActive) || (cur ? isJobActive(cur) : false);
    if (needsPoll && !this.poller) {
      this.poller = setInterval(() => this.refresh(), 3000);
    } else if (!needsPoll && this.poller) {
      clearInterval(this.poller);
      this.poller = undefined;
    }
  }

  protected refresh(): void {
    if (!this.auth.can('job.read')) {
      this.jobs.set([]);
      this.total.set(0);
      return;
    }
    const state = this.filter();
    const type = this.typeFilter();
    const current = this.selected();
    const wasActive = current ? isJobActive(current) : false;

    this.api.listJobs({
      state: state ? [state] : undefined,
      type: type ? [type] : undefined,
      limit: this.pageSize,
      offset: this.offset(),
    }).subscribe({
      next: (res) => {
        this.jobs.set(res.items);
        this.total.set(res.total);
        if (res.items.length === 0 && this.offset() > 0 && res.total > 0) {
          this.offset.set(Math.max(0, this.offset() - this.pageSize));
          this.refresh();
          return;
        }
        const cur = this.selected();
        let nowActive = cur ? isJobActive(cur) : false;
        if (cur) {
          const updated = res.items.find((j) => j.id === cur.id);
          if (updated) {
            this.selected.set(updated);
            nowActive = isJobActive(updated);
          }
        }
        if (cur && (wasActive || nowActive)) {
          this.pollLogs(cur.id);
        }
        this.syncPoller();
      },
      error: (err: Error) => this.error.set(err.message),
    });
  }

  protected open(j: Job): void {
    if (this.selected()?.id === j.id) return;

    this.selected.set(j);
    this.logs.set([]);
    this.cursor = 0;
    this.pollLogs(j.id);
    this.syncPoller();
  }

  private pollLogs(id: string): void {
    this.api.jobLogs(id, this.cursor).subscribe({
      next: (res) => {
        if (res.items.length) {
          this.logs.update((existing) => [...existing, ...res.items]);
        }
        this.cursor = res.cursor;
      },
      error: (err: Error) => this.error.set(err.message),
    });
  }

  protected retry(j: Job, ev: Event): void {
    ev.stopPropagation();
    this.busyId.set(j.id);
    this.error.set(null);
    this.notice.set(null);
    this.api.retryJob(j.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set('Job requeued.');
        this.refresh();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected async cancel(j: Job, ev: Event): Promise<void> {
    ev.stopPropagation();
    if (!(await this.confirm.ask({
      title: 'Cancel this job?',
      message: 'A rotation step that is cancelled part-way is retried by the engine, not lost.',
      action: 'Cancel job',
      danger: true,
    }))) return;

    this.busyId.set(j.id);
    this.api.cancelJob(j.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.refresh();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected stateClass(state: string): string {
    if (state === 'succeeded') return 'ok';
    if (state === 'dead' || state === 'failed') return 'bad';
    if (state === 'running') return 'running';
    return '';
  }
}
