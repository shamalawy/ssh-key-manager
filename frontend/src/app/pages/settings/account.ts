import {
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  OnInit,
  computed,
  effect,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';

import { Api } from '../../core/api';
import { Auth } from '../../core/auth';
import { Alerts } from '../../shared/alerts';
import { Clipboard } from '../../shared/clipboard';
import { Confirm } from '../../shared/confirm';
import type { SessionInfo, TotpEnrolment } from '../../core/models';

@Component({
  selector: 'skm-account-settings',
  imports: [Alerts, DatePipe, FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .secret {
      font-family: var(--mono); font-size: 0.85rem; letter-spacing: 0.05em;
      background: var(--bg-input); border: 1px solid var(--border);
      border-radius: var(--radius); padding: 0.6rem; word-break: break-all;
    }
    .codes {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 0.35rem; font-family: var(--mono); font-size: 0.82rem;
    }
    .codes span {
      background: var(--bg-input); border: 1px solid var(--border);
      border-radius: var(--radius); padding: 0.3rem 0.5rem; text-align: center;
    }
    .enrol { display: flex; gap: 1.5rem; align-items: flex-start; flex-wrap: wrap; }
    .enrol-text { flex: 1; min-width: 16rem; }
    /* The code is rendered as black modules on white and must stay that way in
       a dark theme: inverting it is the one styling choice that stops a camera
       reading it. */
    .qr {
      background: #fff; padding: 0.6rem; border-radius: var(--radius);
      border: 1px solid var(--border);
    }
    .qr img { display: block; image-rendering: pixelated; }
    .rule { border: none; border-top: 1px solid var(--border-soft); margin: 1.3rem 0 1rem; }
    .perm-groups { display: grid; gap: 0.5rem; margin-top: 0.6rem; }
    .perm-group {
      border: 1px solid var(--border-soft);
      border-radius: var(--radius);
      background: var(--bg-input);
      padding: 0.5rem 0.75rem;
    }
    .perm-group summary {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      cursor: pointer;
      font-weight: 500;
      list-style: none;
    }
    .perm-group summary::-webkit-details-marker { display: none; }
    .perm-name { text-transform: capitalize; }
    .perm-list { display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.6rem; }
    .perm-list .tag { margin-right: 0; }
  `],
  template: `
    <p class="muted" style="margin-bottom: 1.2rem;">Your own sign-in: second factor and password.</p>

    <skm-alerts [error]="error" [notice]="notice" />

    <div class="card">
      <div class="card-header"><h2>Second factor</h2></div>

      @if (auth.totpEnrolled()) {
        <p class="muted">
          A second factor is enrolled.
          @if (auth.mfaVerified()) {
            You verified it this session, so sensitive operations are available.
          } @else {
            Verify it below to unlock revealing private keys, full backups and restores, rotating the key-encryption key, and rolling back.
          }
        </p>

        <label style="max-width: 220px;">
          <span class="label">Current code</span>
          <input #stepUpCodeInput inputmode="numeric" maxlength="6" placeholder="000000"
                 autocomplete="one-time-code" [(ngModel)]="stepUpCode" (keydown.enter)="stepUp()" />
        </label>
        <button class="primary" type="button" [disabled]="busy() || stepUpCode.length !== 6" (click)="stepUp()">
          @if (busy()) { <span class="spinner"></span> } Verify
        </button>

        @if (freshCodes(); as codes) {
          <div class="notice warn" style="margin-top: 1.2rem;">
            New recovery codes. The previous set no longer works. Save these now —
            they are shown once.
          </div>
          <div class="codes">@for (c of codes; track c) { <span>{{ c }}</span> }</div>
          <div class="row" style="margin-top: 0.7rem;">
            <button type="button" (click)="copyCodes(codes)">Copy all</button>
            <button type="button" (click)="downloadCodes(codes)">Download</button>
            <button class="ghost" type="button" (click)="freshCodes.set(null)">Done</button>
          </div>
        }

        <hr class="rule" />

        <h3>Managing your second factor</h3>
        <p class="muted small">
          Both of these need a current code, because a live session on its own is
          not proof of possession — and if it were, anyone who walked up to an
          unlocked screen could mint themselves a permanent way around the
          second factor.
        </p>
        <label style="max-width: 220px;">
          <span class="label">Current code</span>
          <input inputmode="numeric" maxlength="6" placeholder="000000"
                 autocomplete="one-time-code" [(ngModel)]="manageCode" name="manage-code" />
        </label>
        <div class="row">
          <button type="button" [disabled]="busy() || manageCode.length !== 6"
                  (click)="regenerateCodes()">New recovery codes</button>
          <button class="danger" type="button" [disabled]="busy() || manageCode.length !== 6"
                  (click)="disableTotp()">Remove the second factor</button>
        </div>

      } @else if (enrolment(); as e) {
        <div class="notice warn">
          Save the recovery codes now. They are shown once and cannot be retrieved again.
        </div>

        <div class="enrol">
          @if (e.qr_code) {
            <div class="qr">
              <img [src]="e.qr_code" alt="Scan this with your authenticator app"
                   width="240" height="240" />
              <p class="muted small" style="text-align: center; margin: 0.4rem 0 0;">
                Scan with your authenticator app
              </p>
            </div>
          }

          <div class="enrol-text">
            <p class="muted small" style="margin-top: 0;">
              @if (e.qr_code) { Or type the secret in by hand: }
              @else { Add this secret to your authenticator app: }
            </p>
            <div class="secret">{{ e.secret }}</div>
            <div class="row" style="margin-top: 0.5rem;">
              <button class="ghost sm" type="button" (click)="copyText(e.secret, 'Secret copied.')">
                Copy secret
              </button>
            </div>
          </div>
        </div>

        <p class="muted small" style="margin-top: 1.2rem;">
          Recovery codes — each works once, and only if you have lost the
          authenticator. Keep them somewhere other than the device generating
          your codes, or they protect against nothing.
        </p>
        <div class="codes">
          @for (code of e.recovery_codes; track code) { <span>{{ code }}</span> }
        </div>
        <div class="row" style="margin: 0.7rem 0 1.2rem;">
          <button type="button" (click)="copyCodes(e.recovery_codes)">Copy all</button>
          <button type="button" (click)="downloadCodes(e.recovery_codes)">Download</button>
        </div>

        <label style="max-width: 220px;">
          <span class="label">Confirm with a generated code</span>
          <input #confirmCodeInput inputmode="numeric" maxlength="6" placeholder="000000"
                 autocomplete="one-time-code" [(ngModel)]="confirmCode" (keydown.enter)="confirm()" />
        </label>
        <button class="primary" type="button" [disabled]="busy() || confirmCode.length !== 6" (click)="confirm()">
          @if (busy()) { <span class="spinner"></span> } Confirm enrolment
        </button>

      } @else {
        <p class="muted">
          No second factor is enrolled. Revealing private keys, full backups and restores,
          rotating the key-encryption key, and rolling back all require one.
        </p>
        <button class="primary" type="button" [disabled]="busy()" (click)="enrol()">
          @if (busy()) { <span class="spinner"></span> } Enrol a second factor
        </button>
      }
    </div>

    <div class="card">
      <div class="card-header"><h2>Password</h2></div>

      <div class="grid cols-3">
        <label>
          <span class="label">Current password</span>
          <input type="password" [(ngModel)]="passwords.current" name="pw-current"
                 autocomplete="current-password" />
        </label>
        <label>
          <span class="label">New password</span>
          <input type="password" [(ngModel)]="passwords.next" name="pw-next"
                 autocomplete="new-password" />
        </label>
        <label>
          <span class="label">Confirm</span>
          <input type="password" [(ngModel)]="passwords.confirm" name="pw-confirm"
                 autocomplete="new-password" />
        </label>
      </div>

      @if (passwords.next && passwords.confirm && passwords.next !== passwords.confirm) {
        <p class="small" style="color: var(--danger);">The new passwords do not match.</p>
      }

      <button class="primary" type="button" [disabled]="busy() || !canChangePassword()"
              (click)="changePassword()">
        @if (busy()) { <span class="spinner"></span> } Change password
      </button>
      <p class="muted small">
        At least 12 characters, and that is the only rule. Length is what costs
        an attacker something; composition rules mostly produce Password1!.
      </p>
    </div>

    <div class="card">
      <div class="card-header"><h2>Active sessions</h2></div>
      @if (sessionsLoading()) {
        <div class="empty"><span class="spinner"></span> Loading…</div>
      } @else if (sessions().length === 0) {
        <div class="empty">No active sessions found.</div>
      } @else {
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>Session</th><th>IP address</th><th>2FA</th><th>Signed in</th><th>Expires</th><th></th></tr>
            </thead>
            <tbody>
              @for (s of sessions(); track s.id) {
                <tr>
                  <td class="small">
                    @if (s.current) {
                      <span class="badge ok">current</span>
                    }
                    <span class="muted" [title]="s.user_agent || ''">{{ s.user_agent || 'Browser / API session' }}</span>
                  </td>
                  <td class="mono small">{{ s.ip_address || '—' }}</td>
                  <td class="small">{{ s.mfa_verified_at ? 'yes' : 'no' }}</td>
                  <td class="small faint">{{ s.created_at | date:'MMM d, HH:mm' }}</td>
                  <td class="small faint">{{ s.expires_at | date:'MMM d, HH:mm' }}</td>
                  <td style="text-align: right;">
                    <button class="ghost sm" type="button" [disabled]="sessionBusyId() !== null" (click)="revokeSession(s)">
                      @if (sessionBusyId() === s.id) { <span class="spinner"></span> } Revoke
                    </button>
                  </td>
                </tr>
              }
            </tbody>
          </table>
        </div>
      }
    </div>

    <div class="card">
      <div class="card-header"><h2>Your access</h2></div>

      @if (auth.identity(); as identity) {
        <p><strong>Username:</strong> {{ identity.user.username }}</p>
        @if (identity.roles && identity.roles.length > 0) {
          <p><strong>Roles:</strong> {{ identity.roles.join(', ') }}</p>
        }
        @if (identity.permissions && identity.permissions.length > 0) {
          <div style="margin-top: 0.8rem;">
            <strong>Permissions</strong>
            <div class="perm-groups">
              @for (g of permissionGroups(); track g.name) {
                <details class="perm-group">
                  <summary>
                    <span class="perm-name">{{ g.name }}</span>
                    <span class="badge neutral">{{ g.items.length }}</span>
                  </summary>
                  <div class="perm-list">
                    @for (p of g.items; track p) {
                      <code class="tag">{{ p }}</code>
                    }
                  </div>
                </details>
              }
            </div>
          </div>
        }
      } @else {
        <p class="muted">Could not load access information.</p>
      }
    </div>
  `,
})
export class AccountSettings implements OnInit {
  private readonly api = inject(Api);
  private readonly clipboard = inject(Clipboard);
  private readonly confirmDialog = inject(Confirm);
  protected readonly auth = inject(Auth);

  protected readonly enrolment = signal<TotpEnrolment | null>(null);
  protected readonly freshCodes = signal<string[] | null>(null);
  protected readonly sessions = signal<SessionInfo[]>([]);
  protected readonly sessionsLoading = signal(true);
  protected readonly sessionBusyId = signal<string | null>(null);
  protected readonly busy = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly notice = signal<string | null>(null);

  protected stepUpCode = '';
  protected confirmCode = '';
  protected manageCode = '';
  protected passwords = { current: '', next: '', confirm: '' };

  private readonly confirmCodeInput = viewChild<ElementRef<HTMLInputElement>>('confirmCodeInput');
  private readonly stepUpCodeInput = viewChild<ElementRef<HTMLInputElement>>('stepUpCodeInput');

  protected readonly permissionGroups = computed(() => {
    const perms = this.auth.identity()?.permissions ?? [];
    const grouped = new Map<string, string[]>();
    for (const p of perms) {
      const dot = p.indexOf('.');
      const group = dot >= 0 ? p.slice(0, dot) : 'other';
      const list = grouped.get(group);
      if (list) list.push(p);
      else grouped.set(group, [p]);
    }
    return [...grouped.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, items]) => ({ name, items: [...items].sort() }));
  });

  constructor() {
    effect(() => {
      const confirmEl = this.confirmCodeInput()?.nativeElement;
      if (confirmEl) {
        setTimeout(() => confirmEl.focus());
        return;
      }
      const stepUpEl = this.stepUpCodeInput()?.nativeElement;
      if (stepUpEl && !this.auth.mfaVerified() && typeof document !== 'undefined' && document.activeElement === document.body) {
        setTimeout(() => stepUpEl.focus());
      }
    });
  }

  ngOnInit(): void {
    this.loadSessions();
  }

  protected loadSessions(): void {
    this.sessionsLoading.set(true);
    this.api.listSessions().subscribe({
      next: (r) => {
        this.sessions.set(r.items);
        this.sessionsLoading.set(false);
      },
      error: () => {
        this.sessionsLoading.set(false);
      },
    });
  }

  protected async revokeSession(s: SessionInfo): Promise<void> {
    const title = s.current ? 'Revoke your current session?' : 'Revoke this session?';
    const message = s.current
      ? 'You will be signed out of this browser immediately.'
      : 'That browser or device will have to sign in again.';
    if (!(await this.confirmDialog.ask({
      title,
      message,
      action: 'Revoke',
      danger: true,
    }))) return;

    this.sessionBusyId.set(s.id);
    this.error.set(null);
    this.api.revokeSession(s.id).subscribe({
      next: () => {
        this.sessionBusyId.set(null);
        if (s.current) {
          this.auth.expireSession();
          return;
        }
        this.notice.set('Session revoked.');
        this.loadSessions();
      },
      error: (err: Error) => {
        this.sessionBusyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected enrol(): void {
    this.busy.set(true);
    this.api.enrolTotp().subscribe({
      next: (e) => {
        this.busy.set(false);
        this.enrolment.set(e);
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.error.set(err.message);
      },
    });
  }

  protected confirm(): void {
    if (this.busy() || this.confirmCode.length !== 6) return;
    this.busy.set(true);
    this.api.confirmTotp(this.confirmCode).subscribe({
      next: () => {
        this.busy.set(false);
        this.enrolment.set(null);
        this.confirmCode = '';
        this.notice.set('Second factor enrolled.');
        this.auth.refresh();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.error.set(err.message);
      },
    });
  }

  protected stepUp(): void {
    if (this.busy() || this.stepUpCode.length !== 6) return;
    this.busy.set(true);
    this.api.stepUp(this.stepUpCode).subscribe({
      next: (r) => {
        this.busy.set(false);
        this.stepUpCode = '';
        this.notice.set(`Verified. Sensitive operations are available until ${new Date(r.valid_until).toLocaleTimeString()}.`);
        this.auth.refresh();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.error.set(err.message);
      },
    });
  }

  protected canChangePassword(): boolean {
    return this.passwords.current.length > 0
      && this.passwords.next.length >= 12
      && this.passwords.next === this.passwords.confirm;
  }

  protected changePassword(): void {
    this.busy.set(true);
    this.error.set(null);
    this.notice.set(null);

    this.api.changeOwnPassword(this.passwords.current, this.passwords.next).subscribe({
      next: () => {
        this.busy.set(false);
        this.passwords = { current: '', next: '', confirm: '' };
        this.notice.set('Password changed. All other sessions have been signed out.');
        this.loadSessions();
      },
      error: (err: Error) => { this.busy.set(false); this.error.set(err.message); },
    });
  }

  protected async regenerateCodes(): Promise<void> {
    if (!(await this.confirmDialog.ask({
      title: 'Issue new recovery codes?',
      message: 'The codes you have now stop working the moment the new ones appear.',
      action: 'Generate',
    }))) return;

    this.busy.set(true);
    this.error.set(null);

    this.api.regenerateRecoveryCodes(this.manageCode).subscribe({
      next: (r) => {
        this.busy.set(false);
        this.manageCode = '';
        this.freshCodes.set(r.recovery_codes);
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.error.set(err.message);
      },
    });
  }

  protected async disableTotp(): Promise<void> {
    if (!(await this.confirmDialog.ask({
      title: 'Remove the second factor?',
      message: 'Revealing private keys, full backups and restores, rotating the key-encryption key, and rolling back will no longer be available until you enrol again.',
      action: 'Remove',
      danger: true,
    }))) return;

    this.busy.set(true);
    this.error.set(null);

    this.api.disableTotp(this.manageCode).subscribe({
      next: () => {
        this.busy.set(false);
        this.manageCode = '';
        this.freshCodes.set(null);
        this.notice.set('The second factor has been removed. Enrol again when you can.');
        this.auth.refresh();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.error.set(err.message);
      },
    });
  }

  protected copyText(text: string, message: string): void {
    void this.clipboard.copy(text, message);
  }

  protected copyCodes(codes: string[]): void {
    this.copyText(codes.join('\n'), 'All recovery codes copied.');
  }

  /**
   * downloadCodes writes the codes to a file the browser saves locally.
   *
   * A blob URL rather than a request to the server: the codes are already in
   * the page, and sending them back so they can be sent forward again would
   * put them through one more system for no reason.
   */
  protected downloadCodes(codes: string[]): void {
    const who = this.auth.identity()?.user.username ?? 'account';
    const body = [
      'SKM recovery codes',
      `Account: ${who}`,
      `Issued:  ${new Date().toISOString()}`,
      '',
      'Each code works once, and only in place of your authenticator app.',
      'Store these somewhere other than the device that generates your codes.',
      '',
      ...codes,
      '',
    ].join('\n');

    this.clipboard.downloadText(`skm-recovery-codes-${who}.txt`, body, 'text/plain', 'Recovery codes downloaded.');
  }
}
