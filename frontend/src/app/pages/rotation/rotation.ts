import { ChangeDetectionStrategy, Component, DestroyRef, OnDestroy, OnInit, computed, effect, inject, signal, untracked } from '@angular/core';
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
import { plural } from '../../shared/format';
import { Modal } from '../../shared/modal';
import { Pager } from '../../shared/pager';
import type { Consumer, ManagedKey, Rotation, RotationPolicy, RotationState, RotationTarget } from '../../core/models';

/** States in which a rotation is still doing something. */
const IN_FLIGHT = new Set([
  'planned', 'awaiting_approval', 'staging', 'staged',
  'verifying', 'verified', 'promoting', 'soaking', 'retiring',
]);

/** Phase information for a rotation state. */
interface Phase {
  label: string;
  step: number;
  tone: 'info' | 'ok' | 'warn' | 'danger' | 'neutral';
}

/** Maps rotation states to user-facing phases. */
function phaseOf(state: RotationState): Phase {
  switch (state) {
    case 'planned':
      return { label: 'Planned', step: 0, tone: 'info' };
    case 'awaiting_approval':
      return { label: 'Waiting for approval', step: 0, tone: 'warn' };
    case 'staging':
    case 'staged':
      return { label: 'Staging', step: 1, tone: 'info' };
    case 'verifying':
    case 'verified':
    case 'promoting':
      return { label: 'Verifying', step: 2, tone: 'info' };
    case 'soaking':
      return { label: 'Soaking', step: 3, tone: 'info' };
    case 'retiring':
      return { label: 'Retiring', step: 4, tone: 'info' };
    case 'completed':
      return { label: 'Done', step: 5, tone: 'ok' };
    case 'failed':
      return { label: 'Failed', step: -1, tone: 'danger' };
    case 'aborted':
      return { label: 'Aborted', step: -1, tone: 'neutral' };
    case 'rolled_back':
      return { label: 'Rolled back', step: -1, tone: 'warn' };
  }
}

@Component({
  selector: 'skm-rotation',
  imports: [Alerts, DatePipe, FormsModule, Modal, Pager],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .state { font-size: 0.75rem; padding: 0.1rem 0.45rem; border-radius: 999px;
             border: 1px solid var(--border-soft); white-space: nowrap; }
    .state.running { color: var(--accent); border-color: var(--accent-dim); }
    .state.done { color: var(--ok); border-color: var(--ok); }
    .state.bad { color: var(--danger); border-color: var(--danger); }
    .state.wait { color: var(--warn); border-color: var(--warn); }

    .phase { font-size: 0.75rem; padding: 0.15rem 0.5rem; border-radius: 999px;
             border: 1px solid var(--border-soft); white-space: nowrap; display: inline-block; }
    .phase.info { color: var(--accent); border-color: var(--accent-dim); }
    .phase.ok { color: var(--ok); border-color: var(--ok); }
    .phase.warn { color: var(--warn); border-color: var(--warn); }
    .phase.danger { color: var(--danger); border-color: var(--danger); }
    .phase.neutral { color: var(--text-muted); border-color: var(--border-soft); }

    .phases { display: flex; gap: 0.5rem; align-items: center; margin: 0.6rem 0 1rem; flex-wrap: wrap; }
    .phases span { font-size: 0.85rem; color: var(--text-muted); }

    .progress { display: flex; gap: 2px; margin-top: 0.35rem; }
    .progress i { height: 4px; flex: 1; background: var(--border-soft); border-radius: 2px; }
    .progress i.on { background: var(--accent); }
    .progress i.fail { background: var(--danger); }

    .machine { display: flex; flex-wrap: wrap; gap: 0.35rem; margin: 0.6rem 0 1rem; }
    .machine span { font-size: 0.72rem; padding: 0.15rem 0.5rem; border-radius: 999px;
                    border: 1px solid var(--border-soft); color: var(--text-muted); }
    .machine span.at { border-color: var(--accent); color: var(--accent); font-weight: 600; }
    .machine span.past { color: var(--text-dim); }

    .wave-tag { font-variant-numeric: tabular-nums; color: var(--text-muted); font-size: 0.78rem; }
    .warn-list li { margin-bottom: 0.25rem; }
  `],
  template: `
    <h1>Rotation</h1>

    <skm-alerts [error]="error" [notice]="notice" />

    <div class="tabs" style="margin-bottom: 1.4rem;">
      <button [class.on]="tab() === 'rotations'" (click)="tab.set('rotations')">Rotations</button>
      <button [class.on]="tab() === 'schedules'" (click)="tab.set('schedules')">Schedules</button>
    </div>

    @if (tab() === 'rotations') {
      @if (auth.can('rotation.write')) {
        <div class="card" style="margin-bottom: 1.4rem;">
          <div class="card-header"><h2>Rotate a key</h2></div>
          <div class="card-body">
            <p class="small faint">
              Replace a key everywhere it is deployed, safely: the new key goes on
              first, is proved to work, and only then is the old one removed.
            </p>

          <div class="grid cols-3">
            <label>
              Key
              <select [value]="selectedKeyId()" (change)="onSelectedKeyChange($any($event).target.value)">
                <option value="">Choose a key…</option>
                @for (k of rotatableKeys(); track k.id) {
                  <option [value]="k.id" [selected]="k.id === selectedKeyId()">{{ k.name }} · gen {{ k.generation }} · {{ k.algorithm }}</option>
                }
              </select>
            </label>
          </div>

          @if (selectedKeyId()) {
            <p class="small">
              Deployed on {{ plural(assignmentCount(), 'login') }} across {{ plural(machineCount(), 'server') }}
              @if (assignmentCount() === 0) {
                <span class="notice warn" style="display: inline-block; margin-left: 0.5rem; padding: 0.25rem 0.5rem;">
                  This key is not deployed anywhere; a rotation would only generate a new key.
                </span>
              }
            </p>
          }

          <details style="margin: 1rem 0;">
            <summary class="small" style="cursor: pointer; font-weight: 500;">
              Advanced (soak {{ soakHours }}h, canary {{ canaryPercent }}%, tolerate {{ failureThreshold }}% failures)
            </summary>
            <div class="grid cols-3" style="margin-top: 1rem;">
              <label>
                Soak window (hours)
                <input type="number" min="0" [(ngModel)]="soakHours" />
              </label>
              <label>
                Canary (% of servers first)
                <input type="number" min="0" max="100" [(ngModel)]="canaryPercent" />
              </label>
              <label>
                Failure tolerance (%)
                <input type="number" min="0" max="100" [(ngModel)]="failureThreshold" />
              </label>
              <label class="checkbox">
                <input type="checkbox" [(ngModel)]="approvalRequired" />
                Hold for approval before staging
              </label>
              <label class="checkbox">
                <input type="checkbox" [(ngModel)]="dryRun" />
                Dry run (plan only, change nothing)
              </label>
            </div>
          </details>

          <div class="actions">
            <button class="primary" type="button" (click)="plan()" [disabled]="!selectedKeyId() || busy()">
              @if (busy()) { <span class="spinner"></span> }
              {{ dryRun ? 'Plan a dry run' : (approvalRequired ? 'Plan and hold for approval' : (auth.can('rotation.execute') ? 'Plan and start' : 'Plan rotation')) }}
            </button>
          </div>

          @if (planWarnings().length) {
            <div class="notice warn">
              <strong>Before you proceed:</strong>
              <ul class="warn-list">
                @for (w of planWarnings(); track w) { <li>{{ w }}</li> }
              </ul>
            </div>
          }
        </div>
      </div>
      }

    <div class="card" style="margin-bottom: 1.4rem;">
      <div class="card-header">
        <h2>Rotations</h2>
        <div class="small faint">
          @if (live.connected()) { <span class="dot on"></span> live } @else { <span class="dot"></span> reconnecting… }
        </div>
      </div>

      @if (rotations().length) {
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>State</th><th>Key</th><th>Trigger</th>
                <th>Progress</th><th>Started</th><th></th>
              </tr>
            </thead>
            <tbody>
              @for (r of rotations(); track r.id) {
                <tr (click)="select(r)" style="cursor: pointer;">
                  <td>
                    <span class="phase" [class]="phaseOf(r.state).tone">
                      {{ phaseOf(r.state).label }}
                    </span>
                  </td>
                  <td>
                    {{ keyName(r.old_key_id) }}
                    @if (r.dry_run) { <span class="small faint"> · dry run</span> }
                  </td>
                  <td class="small">{{ r.trigger }}</td>
                  <td>
                    <span class="wave-tag">
                      {{ r.targets_retired }}/{{ r.targets_total }} retired
                      @if (r.targets_failed) { <span style="color: var(--danger);"> · {{ r.targets_failed }} failed</span> }
                    </span>
                    <div class="progress">
                      @for (i of bar(r); track $index) { <i [class]="i"></i> }
                    </div>
                  </td>
                  <td class="small faint">{{ r.created_at | date: 'short' }}</td>
                  <td style="text-align: right;">
                    @if (r.state === 'planned' && auth.can('rotation.execute')) {
                      <button class="sm" type="button" (click)="start(r, $event)"
                              [disabled]="busyId() !== null"
                              title="Begin adding the new key to every server">
                        @if (busyId() === r.id) { <span class="spinner"></span> } Start
                      </button>
                    }
                    @if (r.state === 'awaiting_approval' && auth.can('rotation.approve')) {
                      <button class="sm" type="button" (click)="approve(r, $event)" [disabled]="busyId() !== null">
                        @if (busyId() === r.id) { <span class="spinner"></span> } Approve
                      </button>
                    }
                    @if (inFlight(r) && auth.can('rotation.abort')) {
                      <button class="ghost sm" type="button" (click)="abort(r, $event)" [disabled]="busyId() !== null">
                        @if (busyId() === r.id) { <span class="spinner"></span> } Abort
                      </button>
                    }
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        <skm-pager [total]="rotTotal()" [limit]="rotLimit" [offset]="rotOffset()" (offsetChange)="onRotPageChange($event)" />
      } @else {
        <div class="empty">No rotations yet.</div>
      }
    </div>

    @if (selected(); as r) {
      <div class="card" style="margin-bottom: 1.4rem;">
        <div class="card-header">
          <h2>{{ keyName(r.old_key_id) }} → generation {{ (keyById(r.new_key_id)?.generation) ?? '…' }}</h2>
          <div>
            <span class="phase" [class]="phaseOf(r.state).tone">
              {{ phaseOf(r.state).label }}
            </span>
            <span class="small faint" style="margin-left: 0.75rem;">engine state: {{ r.state }}</span>
          </div>
        </div>
        <div class="card-body">
          @if (phaseOf(r.state).step >= 0) {
            <div class="phases">
              <span class="phase" [class.ok]="phaseOf(r.state).step > 0" [class.info]="phaseOf(r.state).step === 0">Planned</span>
              <span>·</span>
              <span class="phase" [class.ok]="phaseOf(r.state).step > 1" [class.info]="phaseOf(r.state).step === 1">Staging</span>
              <span>·</span>
              <span class="phase" [class.ok]="phaseOf(r.state).step > 2" [class.info]="phaseOf(r.state).step === 2">Verifying</span>
              <span>·</span>
              <span class="phase" [class.ok]="phaseOf(r.state).step > 3" [class.info]="phaseOf(r.state).step === 3">Soaking</span>
              <span>·</span>
              <span class="phase" [class.ok]="phaseOf(r.state).step > 4" [class.info]="phaseOf(r.state).step === 4">Retiring</span>
              <span>·</span>
              <span class="phase" [class.ok]="phaseOf(r.state).step === 5">Done</span>
            </div>
          }

          @if (r.error) { <div class="notice warn">{{ r.error }}</div> }
          @if (r.soak_until && r.state === 'soaking') {
            <p class="small">
              Both keys remain valid until <strong>{{ r.soak_until | date: 'medium' }}</strong>.
            </p>
          }

          <p class="small faint">
            @if (consumers().length) {
              Will also update {{ consumers().length }} client{{ consumers().length === 1 ? '' : 's' }}:
              {{ consumers().map((c) => c.name).join(', ') }}
            } @else {
              No clients are registered for this key.
            }
          </p>

          @if (targets().length) {
            <div class="table-wrap">
              <table>
                <thead><tr><th>Server</th><th>Login</th><th>Wave</th><th>Phase</th><th>Note</th></tr></thead>
                <tbody>
                  @for (t of targets(); track t.target_id + t.principal_id) {
                    <tr>
                      <td>{{ t.target_name }}</td>
                      <td class="small">{{ t.username }}</td>
                      <td class="wave-tag">{{ t.wave }}</td>
                      <td>
                        <span class="phase"
                              [class.info]="t.state === 'pending'"
                              [class.ok]="t.state === 'verified' || t.state === 'retired'"
                              [class.danger]="t.state === 'failed'"
                              [class.neutral]="t.state === 'skipped'">
                          @switch (t.state) {
                            @case ('pending') { waiting }
                            @case ('staged') { new key added }
                            @case ('verified') { new key works }
                            @case ('retired') { old key removed }
                            @case ('failed') { failed }
                            @case ('skipped') { skipped }
                          }
                        </span>
                      </td>
                      <td class="small faint">{{ t.error || '' }}</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }
        </div>
      </div>
    }
    }

    @if (tab() === 'schedules') {
    <div class="card">
      <div class="card-header"><h2>Schedules</h2></div>
      <div class="card-body">
        <p class="small faint">
          A schedule rotates every key carrying the given tags once it reaches the
          maximum age, on the schedule below. Age is checked as well as the
          schedule, so a daily cron does not rotate everything daily.
        </p>

        @if (auth.can('rotation.write')) {
          <div class="grid cols-3">
            <label>Name <input [(ngModel)]="policyName" placeholder="production-quarterly" /></label>
            <label>
              Schedule (cron)
              <input [(ngModel)]="policyCron" (blur)="previewCron()" placeholder="0 3 * * 0" />
            </label>
            <label>Maximum key age (days) <input type="number" min="0" [(ngModel)]="policyMaxAgeDays" /></label>
            <label>Key tags (comma separated) <input [(ngModel)]="policyTags" placeholder="production" /></label>
            <label>Target tags (comma separated) <input [(ngModel)]="policyTargetTags" placeholder="web, edge" /></label>
            <label>
              Successor algorithm
              <select [(ngModel)]="policyAlgorithm" name="policy-alg">
                @for (a of algorithms(); track a) { <option [value]="a">{{ a }}</option> }
              </select>
            </label>
            <label>Soak window (hours) <input type="number" min="0" [(ngModel)]="policySoak" /></label>
            <label>Canary (%) <input type="number" min="0" max="100" [(ngModel)]="policyCanary" /></label>
            <label>Failure tolerance (%) <input type="number" min="0" max="100" [(ngModel)]="policyFailureThreshold" /></label>
            <label class="checkbox">
              <input type="checkbox" [(ngModel)]="policyApproval" /> Require approval
            </label>
            <label class="checkbox">
              <input type="checkbox" [(ngModel)]="policyEnabled" /> Enabled
            </label>
          </div>

          @if (cronPreview().length) {
            <p class="small">Next runs: {{ cronPreview().join(' · ') }}</p>
          }
          @if (cronError(); as ce) { <div class="notice error">{{ ce }}</div> }

          <div class="actions">
            <button class="primary" type="button" (click)="createPolicy()" [disabled]="!policyName || busy()">Create schedule</button>
          </div>
        }

        @if (policies().length) {
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Schedule</th><th>Selector</th><th>Settings</th><th>Next run</th><th></th></tr></thead>
              <tbody>
                @for (p of policies(); track p.id) {
                  <tr>
                    <td>
                      {{ p.name }}
                      @if (!p.enabled) { <span class="small faint"> · disabled</span> }
                    </td>
                    <td class="small"><code>{{ p.cron_expr || 'age only' }}</code></td>
                    <td class="small faint">
                      keys: {{ p.selector.key_tags?.join(', ') || 'any' }}
                      @if (p.selector.target_tags?.length) { · targets: {{ p.selector.target_tags!.join(', ') }} }
                      @if (p.max_age_seconds) { · older than {{ days(p.max_age_seconds) }}d }
                    </td>
                    <td class="small faint">
                      {{ p.algorithm || 'ed25519' }} · soak {{ hours(p.soak_period_seconds) }}h · canary {{ p.canary_percent }}%
                      @if (p.failure_threshold) { · tolerate {{ p.failure_threshold }}% }
                      @if (p.approval_required) { · needs approval }
                    </td>
                    <td class="small faint">{{ p.next_run_at ? (p.next_run_at | date: 'short') : '—' }}</td>
                    <td style="text-align: right; white-space: nowrap;">
                      @if (auth.can('rotation.write')) {
                        <button class="ghost sm" type="button" (click)="openEditPolicy(p)" [disabled]="policyBusyId() !== null">
                          Edit
                        </button>
                        <button class="ghost sm" type="button" (click)="togglePolicy(p)" [disabled]="policyBusyId() !== null">
                          {{ p.enabled ? 'Disable' : 'Enable' }}
                        </button>
                        <button class="ghost sm" type="button" (click)="removePolicy(p)" [disabled]="policyBusyId() !== null">
                          @if (policyBusyId() === p.id) { <span class="spinner"></span> } Delete
                        </button>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>
        } @else {
          <div class="empty">No schedules. Rotations run on demand until one is created.</div>
        }
      </div>
    </div>

    @if (editingPolicy(); as p) {
      <skm-modal [title]="'Edit schedule ' + p.name" [wide]="true" (close)="editingPolicy.set(null)">
        @if (policyFormError(); as msg) { <div class="notice error">{{ msg }}</div> }

        <div class="grid cols-2">
          <label>Name <input [(ngModel)]="editPolicyDraft.name" name="ep-name" /></label>
          <label>
            Schedule (cron)
            <input [(ngModel)]="editPolicyDraft.cron_expr" (blur)="previewEditCron()" name="ep-cron" placeholder="0 3 * * 0" />
          </label>
          <label>Maximum key age (days) <input type="number" min="0" [(ngModel)]="editPolicyDraft.max_age_days" name="ep-age" /></label>
          <label>
            Successor algorithm
            <select [(ngModel)]="editPolicyDraft.algorithm" name="ep-alg">
              @for (a of algorithms(); track a) { <option [value]="a">{{ a }}</option> }
            </select>
          </label>
          <label>Key tags (comma separated) <input [(ngModel)]="editPolicyDraft.key_tags" name="ep-ktags" /></label>
          <label>Target tags (comma separated) <input [(ngModel)]="editPolicyDraft.target_tags" name="ep-ttags" /></label>
          <label>Soak window (hours) <input type="number" min="0" [(ngModel)]="editPolicyDraft.soak_hours" name="ep-soak" /></label>
          <label>Canary (%) <input type="number" min="0" max="100" [(ngModel)]="editPolicyDraft.canary_percent" name="ep-canary" /></label>
          <label>Failure tolerance (%) <input type="number" min="0" max="100" [(ngModel)]="editPolicyDraft.failure_threshold" name="ep-fail" /></label>
        </div>

        <div class="row" style="margin: 0.75rem 0;">
          <label class="checkbox" style="margin: 0;">
            <input type="checkbox" [(ngModel)]="editPolicyDraft.approval_required" name="ep-approval" /> Require approval
          </label>
          <label class="checkbox" style="margin: 0;">
            <input type="checkbox" [(ngModel)]="editPolicyDraft.enabled" name="ep-enabled" /> Enabled
          </label>
        </div>

        @if (editCronPreview().length) {
          <p class="small muted">Next runs: {{ editCronPreview().join(' · ') }}</p>
        }

        <div class="row end" style="margin-top: 1rem;">
          <button type="button" (click)="editingPolicy.set(null)">Cancel</button>
          <button class="primary" type="button" [disabled]="busy() || !editPolicyDraft.name.trim()" (click)="saveEditPolicy(p)">
            @if (busy()) { <span class="spinner"></span> } Save changes
          </button>
        </div>
      </skm-modal>
    }
    }
  `,
})
export class RotationPage implements OnInit, OnDestroy {
  protected readonly plural = plural;
  private readonly api = inject(Api);
  protected readonly auth = inject(Auth);
  protected readonly live = inject(Live);
  private readonly confirm = inject(Confirm);
  private readonly route = inject(ActivatedRoute);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly tab = signal<'rotations' | 'schedules'>('rotations');
  protected readonly rotations = signal<Rotation[]>([]);
  protected readonly rotLimit = 25;
  protected readonly rotOffset = signal(0);
  protected readonly rotTotal = signal(0);
  protected readonly policies = signal<RotationPolicy[]>([]);
  protected readonly keys = signal<ManagedKey[]>([]);
  protected readonly targets = signal<RotationTarget[]>([]);
  protected readonly selected = signal<Rotation | null>(null);
  protected readonly planWarnings = signal<string[]>([]);
  protected readonly cronPreview = signal<string[]>([]);
  protected readonly cronError = signal('');
  protected readonly error = signal('');
  protected readonly notice = signal('');
  protected readonly busy = signal(false);
  protected readonly busyId = signal<string | null>(null);
  protected readonly policyBusyId = signal<string | null>(null);
  protected readonly editingPolicy = signal<RotationPolicy | null>(null);
  protected readonly policyFormError = signal('');
  protected readonly editCronPreview = signal<string[]>([]);
  protected readonly algorithms = signal<string[]>(['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa-3072', 'rsa-4096']);
  protected readonly assignmentCount = signal(0);
  protected readonly machineCount = signal(0);
  protected readonly consumers = signal<Consumer[]>([]);

  protected readonly selectedKeyId = signal('');
  protected soakHours = 24;
  protected canaryPercent = 10;
  protected failureThreshold = 10;
  protected approvalRequired = false;
  protected dryRun = false;

  private lastLoadedKeyId = '';

  protected onSelectedKeyChange(id: string): void {
    this.selectedKeyId.set(id);
    this.loadAssignmentInfo();
  }

  protected loadAssignmentInfo(): void {
    const keyId = this.selectedKeyId();
    if (keyId === this.lastLoadedKeyId) return;
    this.lastLoadedKeyId = keyId;

    if (keyId) {
      this.api.listAssignments({ key_id: keyId }).subscribe({
        next: (res) => {
          this.assignmentCount.set(res.items.length);
          const machines = new Set(res.items.map((a) => a.target_id));
          this.machineCount.set(machines.size);
        },
        error: () => {
          this.assignmentCount.set(0);
          this.machineCount.set(0);
        },
      });
    } else {
      this.assignmentCount.set(0);
      this.machineCount.set(0);
    }
  }

  protected policyName = '';
  protected policyCron = '0 3 * * 0';
  protected policyMaxAgeDays = 90;
  protected policyTags = '';
  protected policyTargetTags = '';
  protected policyAlgorithm = 'ed25519';
  protected policySoak = 24;
  protected policyCanary = 10;
  protected policyFailureThreshold = 10;
  protected policyApproval = false;
  protected policyEnabled = true;

  protected editPolicyDraft = {
    name: '', cron_expr: '', max_age_days: 90, algorithm: 'ed25519',
    key_tags: '', target_tags: '', soak_hours: 24, canary_percent: 10,
    failure_threshold: 10, approval_required: false, enabled: true,
  };

  /** Keys SKM can actually rotate: it must hold the private half, and
   *  break-glass keys are excluded by design. */
  protected readonly rotatableKeys = computed(() =>
    this.keys().filter((k) =>
      k.has_private_key &&
      k.key_class !== 'break_glass' &&
      !['retired', 'destroyed', 'revoked'].includes(k.status)));

  private detach?: () => void;
  private poller?: ReturnType<typeof setInterval>;
  private initialized = false;
  private wasLiveConnected = false;

  constructor() {
    effect(() => {
      const liveUp = this.live.connected();
      const hasRunning = this.rotations().some((r) => IN_FLIGHT.has(r.state));
      if (liveUp && !this.wasLiveConnected && this.initialized) {
        untracked(() => this.refreshRotations());
      }
      this.wasLiveConnected = liveUp;
      this.syncPoller(hasRunning && !liveUp);
    });
  }

  ngOnInit(): void {
    this.route.queryParamMap
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe((params) => {
        const keyId = params.get('key') ?? '';
        if (keyId) {
          this.tab.set('rotations');
          this.selectedKeyId.set(keyId);
          this.lastLoadedKeyId = '';
          this.loadAssignmentInfo();
        }
      });

    this.detach = this.live.attach();
    this.live.events$
      .pipe(
        filter((ev) =>
          ev.type.startsWith('rotation.') ||
          ev.type === 'key.created' ||
          ev.type === 'key.revoked' ||
          ev.type === 'job.updated'),
        debounceTime(300),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe((ev) => {
        this.refreshRotations();
        if (ev.type === 'key.created' || ev.type === 'key.revoked') {
          this.api.listKeys().subscribe({ next: (res) => this.keys.set(res.items) });
        }
      });

    if (this.auth.can('key.read')) {
      this.api.keyAlgorithms().subscribe({
        next: (r) => {
          if (r.algorithms.length) this.algorithms.set(r.algorithms);
        },
        error: () => { /* keep built-in algorithm fallback */ },
      });
    }
    this.initialized = true;
    this.refresh();
  }

  ngOnDestroy(): void {
    this.detach?.();
    if (this.poller) clearInterval(this.poller);
  }

  private syncPoller(active: boolean): void {
    if (active && !this.poller) {
      this.poller = setInterval(() => this.refreshRotations(), 5000);
    } else if (!active && this.poller) {
      clearInterval(this.poller);
      this.poller = undefined;
    }
  }

  protected onRotPageChange(nextOffset: number): void {
    this.rotOffset.set(nextOffset);
    this.refreshRotations();
  }

  protected refresh(): void {
    this.refreshRotations();
    this.api.listKeys().subscribe({ next: (res) => this.keys.set(res.items) });
    this.api.listPolicies().subscribe({ next: (res) => this.policies.set(res.items) });
  }

  protected refreshRotations(): void {
    const prevSelected = this.selected();
    this.api.listRotations({ limit: this.rotLimit, offset: this.rotOffset() }).subscribe({
      next: (res) => {
        this.rotations.set(res.items);
        this.rotTotal.set(res.total);
        if (res.items.length === 0 && this.rotOffset() > 0 && res.total > 0) {
          this.rotOffset.set(Math.max(0, this.rotOffset() - this.rotLimit));
          this.refreshRotations();
          return;
        }
        const current = this.selected();
        if (current) {
          const updated = res.items.find((r) => r.id === current.id);
          if (updated) this.selected.set(updated);
        }
      },
      error: (err: Error) => this.error.set(err.message),
    });

    if (prevSelected && IN_FLIGHT.has(prevSelected.state)) {
      this.loadTargets(prevSelected.id);
    }
  }

  protected select(r: Rotation): void {
    this.selected.set(r);
    this.loadTargets(r.id);
    if (r.old_key_id) {
      this.api.listConsumers(r.old_key_id).subscribe({
        next: (res) => this.consumers.set(res.items),
        error: (err: Error) => this.error.set(err.message),
      });
    } else {
      this.consumers.set([]);
    }
  }

  private loadTargets(id: string): void {
    this.api.getRotation(id).subscribe({
      next: (res) => {
        this.targets.set(res.targets);
        this.selected.set(res.rotation);
      },
      error: (err: Error) => this.error.set(err.message),
    });
  }

  protected plan(): void {
    this.busy.set(true);
    this.error.set('');
    this.notice.set('');
    this.planWarnings.set([]);

    this.api.planRotation({
      key_id: this.selectedKeyId(),
      soak_hours: this.soakHours,
      canary_percent: this.canaryPercent,
      failure_threshold: this.failureThreshold,
      approval_required: this.approvalRequired,
      dry_run: this.dryRun,
      start: !this.approvalRequired && this.auth.can('rotation.execute'),
    }).subscribe({
      next: (plan) => {
        this.busy.set(false);
        this.consumers.set(plan.consumers ?? []);
        this.planWarnings.set(plan.warnings ?? []);
        this.notice.set(
          this.approvalRequired
            ? `Planned across ${plural(plan.targets.length, 'server')}; waiting for approval.`
            : `Rotating across ${plural(plan.targets.length, 'server')}.`);
        this.selected.set(plan.rotation);
        this.targets.set(plan.targets);
        this.selectedKeyId.set('');
        this.lastLoadedKeyId = '';
        this.soakHours = 24;
        this.canaryPercent = 10;
        this.failureThreshold = 10;
        this.approvalRequired = false;
        this.dryRun = false;
        this.refresh();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.error.set(err.message);
      },
    });
  }

  /**
   * start runs a rotation that was planned but never begun.
   *
   * Planning and starting are separate so a plan can be read before it moves:
   * "plan and start" covers the common case, and this covers the plan you
   * looked at yesterday and decided to go ahead with today.
   */
  protected async start(r: Rotation, ev: Event): Promise<void> {
    ev.stopPropagation();
    if (!(await this.confirm.ask({
      title: 'Start this rotation?',
      message: 'The new key is added alongside the old one on every server and each is tested by logging in with it. Nothing is removed until the new key has proved it works.',
      action: 'Start',
    }))) {
      return;
    }

    this.busyId.set(r.id);
    this.error.set('');
    this.api.startRotation(r.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set('Rotation started. Watch the progress bar, or the Jobs page for detail.');
        this.refresh();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected approve(r: Rotation, ev: Event): void {
    ev.stopPropagation();
    this.busyId.set(r.id);
    this.error.set('');
    this.api.approveRotation(r.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set('Approved; the rotation is now running.');
        this.refresh();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected async abort(r: Rotation, ev: Event): Promise<void> {
    ev.stopPropagation();
    const reason = await this.confirm.prompt({
      title: 'Abort this rotation',
      label: 'Reason (recorded on the audit trail)',
      action: 'Abort',
      danger: true,
    });
    if (!reason) return;

    this.busyId.set(r.id);
    this.error.set('');
    this.api.abortRotation(r.id, reason).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set('Aborted. Nothing already deployed was removed — both keys remain in place.');
        this.refresh();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected previewCron(): void {
    this.cronError.set('');
    this.cronPreview.set([]);
    if (!this.policyCron) return;

    this.api.previewSchedule(this.policyCron).subscribe({
      next: (res) => this.cronPreview.set(
        res.next_runs.slice(0, 3).map((t) => new Date(t).toLocaleString())),
      error: (err: Error) => this.cronError.set(err.message),
    });
  }

  protected createPolicy(): void {
    this.busy.set(true);
    this.error.set('');

    this.api.createPolicy({
      name: this.policyName,
      enabled: this.policyEnabled,
      cron_expr: this.policyCron,
      max_age_days: this.policyMaxAgeDays,
      algorithm: this.policyAlgorithm,
      soak_hours: this.policySoak,
      canary_percent: this.policyCanary,
      failure_threshold: this.policyFailureThreshold,
      approval_required: this.policyApproval,
      key_tags: this.policyTags.split(',').map((t) => t.trim()).filter(Boolean),
      target_tags: this.policyTargetTags.split(',').map((t) => t.trim()).filter(Boolean),
    }).subscribe({
      next: () => {
        this.busy.set(false);
        this.notice.set(`Schedule "${this.policyName}" created.`);
        this.policyName = '';
        this.policyCron = '0 3 * * 0';
        this.policyMaxAgeDays = 90;
        this.policyTags = '';
        this.policyTargetTags = '';
        this.policyAlgorithm = 'ed25519';
        this.policySoak = 24;
        this.policyCanary = 10;
        this.policyFailureThreshold = 10;
        this.policyApproval = false;
        this.policyEnabled = true;
        this.cronPreview.set([]);
        this.cronError.set('');
        this.refresh();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.error.set(err.message);
      },
    });
  }

  protected openEditPolicy(p: RotationPolicy): void {
    this.policyFormError.set('');
    this.editCronPreview.set([]);
    this.editPolicyDraft = {
      name: p.name,
      cron_expr: p.cron_expr ?? '',
      max_age_days: this.days(p.max_age_seconds),
      algorithm: p.algorithm || 'ed25519',
      key_tags: (p.selector.key_tags ?? []).join(', '),
      target_tags: (p.selector.target_tags ?? []).join(', '),
      soak_hours: this.hours(p.soak_period_seconds),
      canary_percent: p.canary_percent,
      failure_threshold: p.failure_threshold,
      approval_required: p.approval_required,
      enabled: p.enabled,
    };
    this.editingPolicy.set(p);
  }

  protected previewEditCron(): void {
    this.policyFormError.set('');
    this.editCronPreview.set([]);
    const expr = this.editPolicyDraft.cron_expr.trim();
    if (!expr) return;
    this.api.previewSchedule(expr).subscribe({
      next: (res) => this.editCronPreview.set(
        res.next_runs.slice(0, 3).map((t) => new Date(t).toLocaleString())),
      error: (err: Error) => this.policyFormError.set(err.message),
    });
  }

  protected saveEditPolicy(p: RotationPolicy): void {
    const name = this.editPolicyDraft.name.trim();
    if (!name) return;
    this.busy.set(true);
    this.policyFormError.set('');

    this.api.updatePolicy(p.id, {
      name,
      enabled: this.editPolicyDraft.enabled,
      cron_expr: this.editPolicyDraft.cron_expr.trim(),
      max_age_days: this.editPolicyDraft.max_age_days,
      algorithm: this.editPolicyDraft.algorithm,
      soak_hours: this.editPolicyDraft.soak_hours,
      canary_percent: this.editPolicyDraft.canary_percent,
      failure_threshold: this.editPolicyDraft.failure_threshold,
      approval_required: this.editPolicyDraft.approval_required,
      key_tags: this.editPolicyDraft.key_tags.split(',').map((t) => t.trim()).filter(Boolean),
      target_tags: this.editPolicyDraft.target_tags.split(',').map((t) => t.trim()).filter(Boolean),
    }).subscribe({
      next: (updated) => {
        this.busy.set(false);
        this.editingPolicy.set(null);
        this.notice.set(`Schedule "${updated.name}" updated.`);
        this.refresh();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.policyFormError.set(err.message);
      },
    });
  }

  protected togglePolicy(p: RotationPolicy): void {
    this.policyBusyId.set(p.id);
    this.error.set('');
    this.api.updatePolicy(p.id, { enabled: !p.enabled }).subscribe({
      next: (updated) => {
        this.policyBusyId.set(null);
        this.notice.set(updated.enabled
          ? `Schedule "${updated.name}" enabled.`
          : `Schedule "${updated.name}" disabled.`);
        this.refresh();
      },
      error: (err: Error) => {
        this.policyBusyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected async removePolicy(p: RotationPolicy): Promise<void> {
    if (!(await this.confirm.ask({
      title: `Delete the schedule "${p.name}"?`,
      message: 'Rotations it already produced are kept.',
      action: 'Delete',
      danger: true,
    }))) return;

    this.policyBusyId.set(p.id);
    this.error.set('');
    this.api.deletePolicy(p.id).subscribe({
      next: () => {
        this.policyBusyId.set(null);
        this.notice.set(`Schedule "${p.name}" deleted.`);
        this.refresh();
      },
      error: (err: Error) => {
        this.policyBusyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected phaseOf(state: RotationState): Phase {
    return phaseOf(state);
  }

  protected keyById(id?: string): ManagedKey | undefined {
    return id ? this.keys().find((k) => k.id === id) : undefined;
  }

  protected keyName(id?: string): string {
    return this.keyById(id)?.name ?? '—';
  }

  protected inFlight(r: Rotation): boolean {
    return IN_FLIGHT.has(r.state);
  }

  /** bar renders per-target progress as one segment per target. */
  protected bar(r: Rotation): string[] {
    const out: string[] = [];
    for (let i = 0; i < r.targets_total; i++) {
      if (i < r.targets_failed) out.push('fail');
      else if (i < r.targets_failed + r.targets_retired) out.push('on');
      else out.push('');
    }
    return out;
  }

  protected hours(seconds: number): number {

    return Math.round(seconds / 3600);

  }


  protected days(seconds: number): number {
    return Math.round(seconds / 86400);
  }
}
