import { ChangeDetectionStrategy, ChangeDetectorRef, Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { Subject, Subscription } from 'rxjs';
import { debounceTime } from 'rxjs/operators';

import { Api, mfaRequired } from '../../core/api';
import { Auth } from '../../core/auth';
import { Clipboard } from '../../shared/clipboard';
import { Confirm } from '../../shared/confirm';
import { Modal } from '../../shared/modal';
import { Alerts } from '../../shared/alerts';
import { Pager } from '../../shared/pager';
import { StepUp } from '../../shared/stepup';
import type { ApiError } from '../../core/api';
import type { Assignment, ManagedKey } from '../../core/models';

@Component({
  selector: 'skm-keys',
  imports: [FormsModule, DatePipe, Modal, Alerts, Pager, StepUp, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .fingerprint { font-family: var(--mono); font-size: 0.78rem; color: var(--text-muted); }
    .toolbar { display: flex; gap: 0.6rem; align-items: center; margin-bottom: 1rem; flex-wrap: wrap; }
    .toolbar input[type=search] { max-width: 260px; }
    .reveal-box {
      font-family: var(--mono); font-size: 0.75rem;
      background: var(--bg-input); border: 1px solid var(--danger);
      border-radius: var(--radius); padding: 0.7rem; white-space: pre-wrap;
      word-break: break-all; max-height: 260px; overflow-y: auto;
    }
    .pubkey {
      font-family: var(--mono); font-size: 0.74rem; color: var(--text-muted);
      word-break: break-all; background: var(--bg-input);
      border: 1px solid var(--border); border-radius: var(--radius); padding: 0.5rem;
    }
  `],
  template: `
    <div class="card-header">
      <h1>Keys</h1>
      <div class="row">
        @if (auth.can('key.import')) {
          <button type="button" (click)="openImport()">Import key</button>
        }
        @if (auth.can('key.write')) {
          <button class="primary" type="button" (click)="openCreate()">Generate key</button>
        }
      </div>
    </div>

    <p class="muted" style="margin-top: -0.4rem;">
      Every SSH key SKM looks after. Generate a new pair here, or import one you
      already have. To put a key on a server, use Deploy.
    </p>

    <skm-alerts [error]="error" [notice]="notice" />

    <div class="toolbar">
      <input type="search" placeholder="Search name or fingerprint…"
             [ngModel]="search()" (ngModelChange)="onSearchChange($event)" name="q" />
      <select [ngModel]="statusFilter()" (ngModelChange)="onStatusChange($event)" name="status" style="max-width: 170px;">
        <option value="">All statuses</option>
        @for (s of statuses; track s) { <option [value]="s">{{ s }}</option> }
      </select>
      <select [ngModel]="specialFilter()" (ngModelChange)="onSpecialFilterChange($event)" name="filter" style="max-width: 195px;">
        <option value="">All keys</option>
        <option value="expiring">Expiring within 30 days</option>
        <option value="non_compliant">Non-compliant only</option>
      </select>
      @if (hasFilters()) {
        <button class="ghost sm" type="button" (click)="clearFilters()">Clear</button>
      }
      <span class="spacer"></span>
      <span class="muted small">{{ total() }} key(s)</span>
    </div>

    <div class="card">
      @if (loading()) {
        <div class="empty"><span class="spinner"></span> Loading…</div>
      } @else if (keys().length === 0) {
        <div class="empty">
          {{ hasFilters() ? 'No keys match the current filters.' : 'No keys yet. Generate one to get started.' }}
        </div>
      } @else {
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th><th>Algorithm</th><th>Status</th><th>Gen</th>
                <th>Fingerprint</th><th>Tags</th><th>Expires</th><th></th>
              </tr>
            </thead>
            <tbody>
              @for (k of keys(); track k.id) {
                <tr>
                  <td>
                    <strong>{{ k.name }}</strong>
                    @if (!k.compliant) {
                      <span class="badge warn" [title]="k.compliance_notes">non-compliant</span>
                    }
                    @if (k.key_class === 'break_glass') { <span class="badge danger">break-glass</span> }
                  </td>
                  <td class="mono small">{{ k.algorithm }}</td>
                  <td><span class="badge" [class]="statusClass(k)">{{ k.status }}</span></td>
                  <td class="faint">{{ k.generation }}</td>
                  <td class="fingerprint truncate" style="max-width: 260px;"
                      [title]="k.fingerprint_sha256">{{ k.fingerprint_sha256 }}</td>
                  <td>@for (t of k.tags; track t) { <span class="tag">{{ t }}</span> }</td>
                  <td class="small" [class.warn-text]="expiringSoon(k)">
                    {{ k.expires_at ? (k.expires_at | date:'MMM d, y') : '—' }}
                  </td>
                  <td>
                    <div class="row">
                      <button class="ghost sm" type="button" (click)="select(k)">Details</button>
                      @if (auth.can('key.write')) {
                        <a class="ghost sm" [routerLink]="'/deploy'" [queryParams]="{ key: k.id }">Deploy</a>
                      }
                      @if (auth.can('key.reveal') && k.has_private_key) {
                        <button class="ghost sm" type="button" (click)="openReveal(k)">Reveal</button>
                      }
                    </div>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
        <skm-pager [total]="total()" [limit]="pageSize" [offset]="offset()" (offsetChange)="onPageChange($event)" />
      }
    </div>

    <!-- Generate ------------------------------------------------------- -->
    @if (creating()) {
      <skm-modal title="Generate a key" (close)="creating.set(false)">
        @if (formError(); as message) { <div class="notice error">{{ message }}</div> }

        <label>
          <span class="label">Name</span>
          <input [(ngModel)]="draft.name" placeholder="web-fleet-2026" />
        </label>

        <label>
          <span class="label">Algorithm</span>
          <select [(ngModel)]="draft.algorithm">
            @for (a of algorithms(); track a) { <option [value]="a">{{ a }}</option> }
          </select>
          <span class="hint">Ed25519 unless something on the fleet cannot accept it.</span>
        </label>

        <label>
          <span class="label">Comment</span>
          <input [(ngModel)]="draft.comment" placeholder="skm:web-fleet" />
          <span class="hint">Appears at the end of the authorized_keys entry.</span>
        </label>

        <label>
          <span class="label">Tags</span>
          <input [(ngModel)]="draft.tags" placeholder="prod, web" />
        </label>

        <label>
          <span class="label">Rotate after (days)</span>
          <input type="number" min="0" [(ngModel)]="draft.validDays" placeholder="90" />
          <span class="hint">Leave empty for no expiry.</span>
        </label>

        <label class="checkbox">
          <input type="checkbox" [(ngModel)]="draft.breakGlass" />
          <span>Break-glass key (emergency access; gated and alerted on separately)</span>
        </label>

        <div class="row end">
          <button type="button" (click)="creating.set(false)">Cancel</button>
          <button class="primary" type="button" [disabled]="busy() || !draft.name" (click)="create()">
            @if (busy()) { <span class="spinner"></span> } Generate
          </button>
        </div>
      </skm-modal>
    }

    <!-- Import --------------------------------------------------------- -->
    @if (importing()) {
      <skm-modal title="Import a key you already have" [wide]="true" (close)="importing.set(false)">
        @if (formError(); as message) { <div class="notice error">{{ message }}</div> }

        <div class="notice info">
          Paste the <strong>private</strong> key. SKM works out the public half
          by itself, so you do not need a <code>.pub</code> file. This is how
          you bring in a <code>.pem</code> that AWS generated for you, or any
          existing key you want SKM to rotate from now on.
        </div>

        <label>
          <span class="label">Name</span>
          <input [(ngModel)]="importDraft.name" placeholder="aws-ec2-prod" />
          <span class="hint">What you will call it in SKM. Must be unique.</span>
        </label>

        <label>
          <span class="label">Private key file</span>
          <input type="file" accept=".pem,.key,.txt" (change)="pickFile($event)" />
          <span class="hint">Or paste the text below instead.</span>
        </label>

        <label>
          <span class="label">Private key</span>
          <textarea rows="8" class="mono" [(ngModel)]="importDraft.privateKey"
                    placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;…&#10;-----END RSA PRIVATE KEY-----"></textarea>
          <span class="hint">
            The whole file, including the BEGIN and END lines.
          </span>
        </label>

        <label>
          <span class="label">Passphrase</span>
          <input type="password" [(ngModel)]="importDraft.passphrase"
                 placeholder="leave empty if the key has none" />
          <span class="hint">
            Only if the key is encrypted. SKM stores it decrypted under its own
            encryption, so you will not need this passphrase again.
          </span>
        </label>

        <label>
          <span class="label">Tags</span>
          <input [(ngModel)]="importDraft.tags" placeholder="aws, prod" />
          <span class="hint">Optional labels used for grouping and access scoping.</span>
        </label>

        <div class="row end">
          <button type="button" (click)="importing.set(false)">Cancel</button>
          <button class="primary" type="button"
                  [disabled]="busy() || !importDraft.name || !importDraft.privateKey"
                  (click)="importKey()">
            @if (busy()) { <span class="spinner"></span> } Import
          </button>
        </div>
      </skm-modal>
    }

<!-- Details -------------------------------------------------------- -->
    @if (selected(); as k) {
      <skm-modal [title]="k.name" [wide]="true" (close)="selected.set(null)">
          @if (formError(); as message) { <div class="notice error" style="margin-bottom: 1rem;">{{ message }}</div> }

          <div class="grid cols-2" style="margin-bottom: 1rem;">
            <div><span class="label small faint">Algorithm</span><div class="mono">{{ k.algorithm }}</div></div>
            <div><span class="label small faint">Status</span>
                 <div><span class="badge" [class]="statusClass(k)">{{ k.status }}</span></div></div>
            <div><span class="label small faint">Generation</span><div>{{ k.generation }}</div></div>
            @if (k.key_class === 'break_glass') {
              <div><span class="label small faint">Class</span><div><span class="badge danger">break-glass</span></div></div>
            }
            <div><span class="label small faint">Created</span><div>{{ k.created_at | date:'medium' }}</div></div>
            <div><span class="label small faint">Expires</span>
                 <div>{{ k.expires_at ? (k.expires_at | date:'medium') : 'never' }}</div></div>
          </div>

          @if (k.description) {
            <p class="small muted" style="margin: 0 0 0.9rem;">{{ k.description }}</p>
          }

          <div class="row between" style="align-items: center; margin-bottom: 0.25rem;">
            <span class="label small faint" style="margin: 0;">Fingerprint</span>
            <button class="ghost sm" type="button" (click)="copy(k.fingerprint_sha256, 'Fingerprint copied.')">Copy</button>
          </div>
          <div class="pubkey" style="margin-bottom: 0.9rem;">{{ k.fingerprint_sha256 }}</div>

          <div class="row between" style="align-items: center; margin-bottom: 0.25rem;">
            <span class="label small faint" style="margin: 0;">Public key</span>
            <button class="ghost sm" type="button" (click)="copy(k.public_key, 'Public key copied.')">Copy</button>
          </div>
          <div class="pubkey">{{ k.public_key }}</div>

          @if (!k.compliant) {
            <div class="notice warn" style="margin-top: 1rem;">{{ k.compliance_notes }}</div>
          }

          <!-- Where it is deployed -->
          <h3 style="margin-top: 1.4rem;">Deployed on</h3>
          @if (keyAssignments().length === 0) {
            <p class="small faint">
              Not deployed anywhere yet.
            </p>
            @if (auth.can('key.write')) {
              <a [routerLink]="'/deploy'" [queryParams]="{ key: k.id }">Deploy on a server</a>
            }
          } @else {
            <div class="table-wrap">
              <table>
                <thead><tr><th>Server</th><th>Login</th><th>On the server?</th><th>Options</th></tr></thead>
                <tbody>
                  @for (a of keyAssignments(); track a.id) {
                    <tr>
                      <td>{{ a.target_name }}</td>
                      <td class="mono small">{{ a.username }}</td>
                      <td>
                        <span class="badge"
                              [class.ok]="a.actual_state === 'present'"
                              [class.danger]="a.actual_state === 'error'"
                              [class.neutral]="a.actual_state !== 'present' && a.actual_state !== 'error'">
                          {{ actualLabel(a) }}
                        </span>
                      </td>
                      <td>@for (o of a.options; track o) { <span class="tag">{{ o }}</span> }</td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
            @if (auth.can('key.write')) {
              <a [routerLink]="'/deploy'" [queryParams]="{ key: k.id }" style="margin-top: 0.5rem; display: block;">Deploy on another server</a>
            }
          }

          <div class="row end" style="margin-top: 1.2rem;">
            @if (canRotate(k)) {
              <a class="ghost" [routerLink]="'/rotation'" [queryParams]="{ key: k.id }" (click)="selected.set(null)">Rotate this key</a>
            }
            @if (auth.can('key.write')) {
              <button type="button" (click)="openEdit(k)">Edit</button>
            }
            @if (auth.can('key.revoke') && k.status !== 'revoked' && k.status !== 'compromised') {
              <button class="danger" type="button" [disabled]="busy()" (click)="openRevoke(k)">Revoke</button>
            }
            @if (auth.can('key.delete')) {
              <button class="danger" type="button" [disabled]="busy()" (click)="remove(k)">@if (busy()) { <span class="spinner"></span> } Delete</button>
            }
            <button type="button" (click)="selected.set(null)">Close</button>
          </div>
      </skm-modal>
    }

    <!-- Edit key ------------------------------------------------------- -->
    @if (editing(); as k) {
      <skm-modal [title]="'Edit ' + k.name" (close)="editing.set(null)">
        @if (formError(); as message) { <div class="notice error">{{ message }}</div> }

        <label>
          <span class="label">Name</span>
          <input [(ngModel)]="editDraft.name" name="edit-name" />
        </label>

        <label>
          <span class="label">Description</span>
          <input [(ngModel)]="editDraft.description" name="edit-desc" placeholder="Optional note about where this key is used" />
        </label>

        <label>
          <span class="label">Tags</span>
          <input [(ngModel)]="editDraft.tags" name="edit-tags" placeholder="prod, web" />
        </label>

        <label>
          <span class="label">Expires on</span>
          <input type="date" [(ngModel)]="editDraft.expiresDate" name="edit-expires" />
          <span class="hint">Clear the date for no expiry.</span>
        </label>

        <div class="row end" style="margin-top: 1rem;">
          <button type="button" (click)="editing.set(null)">Cancel</button>
          <button class="primary" type="button" [disabled]="busy() || !editDraft.name.trim()" (click)="saveEdit(k)">
            @if (busy()) { <span class="spinner"></span> } Save changes
          </button>
        </div>
      </skm-modal>
    }

    <!-- Revoke key ----------------------------------------------------- -->
    @if (revoking(); as k) {
      <skm-modal [title]="'Revoke ' + k.name + '?'" (close)="revoking.set(null)">
        @if (formError(); as message) { <div class="notice error">{{ message }}</div> }

        <div class="notice warn">
          Revoking marks the key unusable so nothing new deploys it, and the next
          reconcile or deploy removes it from servers.
        </div>

        <label>
          <span class="label">Reason (recorded on the audit trail)</span>
          <input [(ngModel)]="revokeReason" name="revoke-reason" placeholder="Replaced after offboarding" />
        </label>

        <label class="checkbox">
          <input type="checkbox" [(ngModel)]="revokeCompromised" name="revoke-compromised" />
          <span>Mark as compromised (key material may have been exposed or stolen)</span>
        </label>

        <div class="row end" style="margin-top: 1rem;">
          <button type="button" (click)="revoking.set(null)">Cancel</button>
          <button class="danger" type="button" [disabled]="busy() || !revokeReason.trim()" (click)="confirmRevoke(k)">
            @if (busy()) { <span class="spinner"></span> }
            {{ revokeCompromised ? 'Mark compromised' : 'Revoke key' }}
          </button>
        </div>
      </skm-modal>
    }

    <!-- Reveal --------------------------------------------------------- -->
    @if (revealing(); as k) {
      <skm-modal [title]="'Reveal the private key for ' + k.name" [wide]="true" (close)="closeReveal()">
        @if (revealed()) {
          <div class="notice warn">
            This is secret material. It has been recorded on the audit trail.
          </div>
          <div class="reveal-box">{{ revealed() }}</div>
          <div class="row end" style="margin-top: 1rem;">
            <button type="button" (click)="copy(revealed()!, 'Private key copied.')">Copy</button>
            <button type="button" (click)="downloadPrivateKey(k, revealed()!)">Download .pem</button>
            <button class="primary" type="button" (click)="closeReveal()">Done</button>
          </div>
        } @else if (needsStepUp()) {
          <skm-stepup message="Revealing a private key needs a second-factor code verified in the last few minutes."
                      (verified)="needsStepUp.set(false); reveal(k)"
                      (cancelled)="needsStepUp.set(false)" />
        } @else {
          @if (formError(); as message) { <div class="notice error">{{ message }}</div> }
          <div class="notice info">
            Revealing a private key requires a reason and a second factor verified
            within the last five minutes. Both are recorded.
          </div>

          <label>
            <span class="label">Reason</span>
            <input [(ngModel)]="revealReason" placeholder="Break-glass access to web-01" />
          </label>

          <div class="row end">
            <button type="button" (click)="closeReveal()">Cancel</button>
            <button class="danger" type="button" [disabled]="busy() || !revealReason" (click)="reveal(k)">
              @if (busy()) { <span class="spinner"></span> } Reveal
            </button>
          </div>
        }
      </skm-modal>
    }
  `,
})
export class KeysPage implements OnInit {
  private readonly api = inject(Api);
  protected readonly auth = inject(Auth);
  private readonly clipboard = inject(Clipboard);
  private readonly confirm = inject(Confirm);
  private readonly route = inject(ActivatedRoute);
  private readonly destroyRef = inject(DestroyRef);
  private readonly cdr = inject(ChangeDetectorRef);

  private readonly searchChanged = new Subject<void>();
  private listSub?: Subscription;

  protected readonly keys = signal<ManagedKey[]>([]);
  protected readonly pageSize = 25;
  protected readonly offset = signal(0);
  protected readonly total = signal(0);
  protected readonly algorithms = signal<string[]>(['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'ecdsa-p521', 'rsa-3072', 'rsa-4096']);
  protected readonly loading = signal(true);
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly notice = signal<string | null>(null);
  protected readonly formError = signal<string | null>(null);

  protected readonly creating = signal(false);
  protected readonly importing = signal(false);
  protected readonly selected = signal<ManagedKey | null>(null);
  protected readonly editing = signal<ManagedKey | null>(null);
  protected readonly revoking = signal<ManagedKey | null>(null);
  protected readonly revealing = signal<ManagedKey | null>(null);
  protected readonly revealed = signal<string | null>(null);
  protected readonly needsStepUp = signal(false);

  /** Assignments showing where keys are deployed. */
  protected readonly assignments = signal<Assignment[]>([]);

  protected readonly search = signal('');
  protected readonly statusFilter = signal('');
  protected readonly specialFilter = signal<'' | 'expiring' | 'non_compliant'>('');
  protected revealReason = '';
  protected revokeReason = '';
  protected revokeCompromised = false;
  protected readonly statuses = ['pending', 'staged', 'active', 'retiring', 'retired', 'revoked', 'compromised'];

  protected draft = { name: '', algorithm: 'ed25519', comment: '', tags: '', validDays: null as number | null, breakGlass: false };
  protected importDraft = { name: '', privateKey: '', passphrase: '', tags: '' };
  protected editDraft = { name: '', description: '', tags: '', expiresDate: '' };

  protected readonly hasFilters = computed(
    () => Boolean(this.search().trim() || this.statusFilter() || this.specialFilter()),
  );

  /** The assignments of whichever key the details dialog is showing. */
  protected readonly keyAssignments = computed(() => {
    const k = this.selected();
    return k ? this.assignments().filter((a) => a.key_id === k.id) : [];
  });

  ngOnInit(): void {
    this.searchChanged
      .pipe(debounceTime(250), takeUntilDestroyed(this.destroyRef))
      .subscribe(() => {
        this.offset.set(0);
        this.reload();
      });

    this.route.queryParamMap
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe((params) => {
        const f = params.get('filter');
        const st = params.get('status') ?? '';
        this.specialFilter.set(f === 'expiring' || f === 'non_compliant' ? f : '');
        this.statusFilter.set(this.statuses.includes(st) ? st : '');
        this.offset.set(0);
        this.reload();
      });

    if (this.auth.can('key.read')) {
      this.api.keyAlgorithms().subscribe({
        next: (r) => {
          if (r.algorithms.length) this.algorithms.set(r.algorithms);
        },
        error: () => { /* keep built-in algorithm fallback */ },
      });
      this.loadAssignments();
    }
  }

  private loadAssignments(): void {
    this.api.listAssignments().subscribe({
      next: (r) => this.assignments.set(r.items),
      error: (err: Error) => this.error.set(err.message),
    });
  }

  protected onSearchChange(value: string): void {
    this.search.set(value);
    this.searchChanged.next();
  }

  protected onStatusChange(value: string): void {
    this.statusFilter.set(value);
    this.offset.set(0);
    this.reload();
  }

  protected onSpecialFilterChange(value: string): void {
    this.specialFilter.set(value === 'expiring' || value === 'non_compliant' ? value : '');
    this.offset.set(0);
    this.reload();
  }

  protected clearFilters(): void {
    this.search.set('');
    this.statusFilter.set('');
    this.specialFilter.set('');
    this.offset.set(0);
    this.reload();
  }

  protected onPageChange(nextOffset: number): void {
    this.offset.set(nextOffset);
    this.reload();
  }

  protected reload(): void {
    if (!this.auth.can('key.read')) {
      this.keys.set([]);
      this.total.set(0);
      this.loading.set(false);
      return;
    }
    this.listSub?.unsubscribe();
    this.loading.set(true);
    this.listSub = this.api.listKeys({
      q: this.search().trim() || undefined,
      status: this.statusFilter() ? [this.statusFilter()] : undefined,
      expiring_in_days: this.specialFilter() === 'expiring' ? 30 : undefined,
      compliant: this.specialFilter() === 'non_compliant' ? false : undefined,
      limit: this.pageSize,
      offset: this.offset(),
    }).subscribe({
      next: (r) => {
        this.keys.set(r.items);
        this.total.set(r.total);
        this.loading.set(false);
        if (r.items.length === 0 && this.offset() > 0 && r.total > 0) {
          this.offset.set(Math.max(0, this.offset() - this.pageSize));
          this.reload();
        }
      },
      error: (err: Error) => {
        this.error.set(err.message);
        this.loading.set(false);
      },
    });
  }

  protected openCreate(): void {
    this.draft = { name: '', algorithm: 'ed25519', comment: '', tags: '', validDays: null, breakGlass: false };
    this.formError.set(null);
    this.creating.set(true);
  }

  protected create(): void {
    this.busy.set(true);
    this.formError.set(null);

    this.api.createKey({
      name: this.draft.name,
      algorithm: this.draft.algorithm,
      comment: this.draft.comment || undefined,
      tags: splitTags(this.draft.tags),
      valid_days: this.draft.validDays ?? undefined,
      key_class: this.draft.breakGlass ? 'break_glass' : undefined,
    }).subscribe({
      next: (k) => {
        this.busy.set(false);
        this.creating.set(false);
        this.notice.set(`Generated ${k.name} (${k.fingerprint_sha256}).`);
        this.reload();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.formError.set(err.message);
      },
    });
  }

  protected select(k: ManagedKey): void {
    this.formError.set(null);
    this.selected.set(k);
    // The list endpoint does not carry assignments, so refresh them alongside.
    this.loadAssignments();
  }

  // ------------------------------------------------------------- import ---

  protected openImport(): void {
    this.importDraft = { name: '', privateKey: '', passphrase: '', tags: '' };
    this.formError.set(null);
    this.importing.set(true);
  }

  /**
   * pickFile reads a chosen private key into the textarea.
   *
   * Reading it in the browser rather than uploading it means the same request
   * carries the key whether it was pasted or picked, so there is one code path
   * on the server and one place where key material is handled.
   */
  protected pickFile(ev: Event): void {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = () => {
      this.importDraft.privateKey = String(reader.result ?? '');
      if (!this.importDraft.name) {
        this.importDraft.name = file.name.replace(/\.(pem|key|txt)$/i, '');
      }
      this.cdr.markForCheck();
    };
    reader.onerror = () => {
      this.formError.set(`Could not read ${file.name}.`);
      this.cdr.markForCheck();
    };
    reader.readAsText(file);
  }

  protected importKey(): void {
    this.busy.set(true);
    this.formError.set(null);

    this.api.importKey({
      name: this.importDraft.name,
      private_key: this.importDraft.privateKey,
      passphrase: this.importDraft.passphrase || undefined,
      tags: splitTags(this.importDraft.tags),
    }).subscribe({
      next: (k) => {
        this.busy.set(false);
        this.importing.set(false);
        this.notice.set(
          `Imported ${k.name} (${k.algorithm}). SKM worked out the public key ` +
          `from the private one. Use Deploy to put it on a server.`);
        this.reload();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.formError.set(err.message);
      },
    });
  }

  /** actualLabel says what the server really has, in words rather than jargon. */
  protected actualLabel(a: Assignment): string {
    switch (a.actual_state) {
      case 'present': return a.auth_verified_at ? 'yes, verified' : 'yes';
      case 'absent': return 'not yet';
      case 'error': return 'failed';
      default: return 'not checked';
    }
  }

  protected openReveal(k: ManagedKey): void {
    this.revealReason = '';
    this.revealed.set(null);
    this.formError.set(null);
    this.needsStepUp.set(false);
    this.revealing.set(k);
  }

  protected closeReveal(): void {
    // Drop the material from memory as soon as the dialog closes.
    this.revealed.set(null);
    this.revealing.set(null);
    this.revealReason = '';
  }

  protected reveal(k: ManagedKey): void {
    this.busy.set(true);
    this.formError.set(null);

    this.api.revealKey(k.id, this.revealReason).subscribe({
      next: (r) => {
        this.busy.set(false);
        this.revealed.set(r.private_key);
      },
      error: (err: ApiError) => {
        this.busy.set(false);
        if (mfaRequired(err)) {
          this.needsStepUp.set(true);
          return;
        }
        this.formError.set(err.message);
      },
    });
  }

  protected openEdit(k: ManagedKey): void {
    this.formError.set(null);
    this.editDraft = {
      name: k.name,
      description: k.description ?? '',
      tags: (k.tags ?? []).join(', '),
      expiresDate: k.expires_at ? k.expires_at.slice(0, 10) : '',
    };
    this.editing.set(k);
  }

  protected saveEdit(k: ManagedKey): void {
    const name = this.editDraft.name.trim();
    if (!name) return;

    this.busy.set(true);
    this.formError.set(null);
    const expiresAt = this.editDraft.expiresDate.trim()
      ? `${this.editDraft.expiresDate.trim()}T23:59:59Z`
      : null;

    this.api.updateKey(k.id, {
      name,
      description: this.editDraft.description.trim(),
      tags: splitTags(this.editDraft.tags),
      expires_at: expiresAt,
    }).subscribe({
      next: (updated) => {
        this.busy.set(false);
        this.editing.set(null);
        if (this.selected()?.id === updated.id) {
          this.selected.set(updated);
        }
        this.notice.set(`Updated ${updated.name}.`);
        this.reload();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.formError.set(err.message);
      },
    });
  }

  protected openRevoke(k: ManagedKey): void {
    this.formError.set(null);
    this.revokeReason = '';
    this.revokeCompromised = false;
    this.revoking.set(k);
  }

  protected confirmRevoke(k: ManagedKey): void {
    const reason = this.revokeReason.trim();
    if (!reason) return;

    this.busy.set(true);
    this.formError.set(null);
    const compromised = this.revokeCompromised;
    this.api.revokeKey(k.id, compromised, reason).subscribe({
      next: () => {
        this.busy.set(false);
        this.revoking.set(null);
        this.selected.set(null);
        this.notice.set(compromised
          ? `Marked ${k.name} as compromised. Remove it from servers promptly via Deploy or Fleet Health.`
          : `Revoked ${k.name}. It will be removed from servers on the next deploy.`);
        this.reload();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.formError.set(err.message);
      },
    });
  }

  protected copy(text: string, message = 'Copied to clipboard.'): void {
    void this.clipboard.copy(text, message);
  }

  protected downloadPrivateKey(k: ManagedKey, pem: string): void {
    const safe = k.name.replace(/[^a-zA-Z0-9._-]+/g, '-') || 'private-key';
    this.clipboard.downloadText(`${safe}.pem`, pem, 'application/x-pem-file', `Downloaded ${safe}.pem.`);
  }

  protected statusClass(k: ManagedKey): string {
    switch (k.status) {
      case 'active': return 'ok';
      case 'staged': case 'pending': return 'info';
      case 'retiring': return 'warn';
      case 'revoked': case 'compromised': return 'danger';
      default: return 'neutral';
    }
  }

  protected canRotate(k: ManagedKey): boolean {
    return this.auth.can('rotation.write') &&
      k.has_private_key &&
      k.key_class !== 'break_glass' &&
      !['retired', 'destroyed', 'revoked'].includes(k.status);
  }

  protected expiringSoon(k: ManagedKey): boolean {
    if (!k.expires_at) return false;
    const days = (new Date(k.expires_at).getTime() - Date.now()) / 86_400_000;
    return days < 30;
  }

  /**
   * remove destroys the key and its private half.
   *
   * The server refuses while the key is still assigned anywhere, and names the
   * places. That refusal is the useful part of this button: it turns "delete
   * removed my access" into "you have three deployments to retire first".
   */
  protected async remove(k: ManagedKey): Promise<void> {
    if (!(await this.confirm.ask({
      title: `Delete "${k.name}"?`,
      message: `This shreds the private key. It cannot be redeployed, rotated, or used to authenticate anywhere it is still deployed, and there is no undo short of restoring a backup.`,
      action: 'Delete',
      danger: true,
    }))) {
      return;
    }

    this.busy.set(true);
    this.formError.set(null);
    this.api.deleteKey(k.id).subscribe({
      next: () => {
        this.busy.set(false);
        this.notice.set(`Deleted ${k.name} and shredded its private key.`);
        this.selected.set(null);
        this.reload();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.formError.set(err.message);
      },
    });
  }
}

function splitTags(raw: string): string[] {
  return raw.split(',').map((t) => t.trim()).filter(Boolean);
}
