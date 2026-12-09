import { ChangeDetectionStrategy, Component, OnInit, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';

import { Api } from '../../core/api';
import { Auth } from '../../core/auth';
import { Alerts } from '../../shared/alerts';
import { Clipboard } from '../../shared/clipboard';
import { Confirm } from '../../shared/confirm';
import type { Webhook, WebhookDelivery } from '../../core/models';

@Component({
  selector: 'skm-notification-settings',
  imports: [Alerts, DatePipe, FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .secret {
      font-family: var(--mono); font-size: 0.85rem; letter-spacing: 0.05em;
      background: var(--bg-input); border: 1px solid var(--border);
      border-radius: var(--radius); padding: 0.6rem; word-break: break-all;
    }
    .event-tags { display: flex; flex-wrap: wrap; gap: 0.35rem; margin-top: 0.3rem; }
    .tag-toggle {
      padding: 0.2rem 0.55rem;
      margin-right: 0;
      font-size: 0.76rem;
      font-weight: 500;
    }
    .tag-toggle.selected {
      border-color: var(--accent);
      background: var(--accent-bg);
      color: var(--accent);
    }
    .hdr-row { display: grid; grid-template-columns: 1fr 1.5fr auto; gap: 0.5rem; margin-bottom: 0.4rem; align-items: center; }
    .resp-pre {
      font-family: var(--mono); font-size: 0.76rem; color: var(--text-muted);
      margin: 0.4rem 0 0; white-space: pre-wrap; word-break: break-word; max-height: 12rem; overflow-y: auto;
    }
    tr.expandable { cursor: pointer; }
  `],
  template: `
    <p class="muted" style="margin-bottom: 1.2rem;">Send events to a URL.</p>

    <skm-alerts [error]="error" [notice]="notice" />

    <div class="card" style="margin-bottom: 1.4rem;">
      <div class="card-header"><h2>Notifications</h2></div>
      <div class="card-body">
        <p class="small faint">
          Signed notifications for key, rotation, drift, and deployment events.
          Each request carries an <code>X-SKM-Signature</code> header: an HMAC over
          <code>timestamp.body</code>, so a captured request cannot be replayed
          indefinitely. Verify it before trusting the payload.
        </p>

        @if (auth.can('webhook.write')) {
          <div class="grid cols-2">
            <label>Name <input [(ngModel)]="hookName" name="hook-name" placeholder="ops-slack-bridge" /></label>
            <label>URL <input [(ngModel)]="hookUrl" name="hook-url" placeholder="https://hooks.example.com/skm" /></label>
          </div>

          <div style="margin: 0.6rem 0;">
            <span class="label small faint">Events (none selected means every event)</span>
            <div class="event-tags">
              @for (e of eventTypes(); track e) {
                <button type="button" class="tag tag-toggle"
                        [class.selected]="hookEvents.has(e)"
                        [attr.aria-pressed]="hookEvents.has(e)"
                        (click)="toggleEvent(e)">{{ e }}</button>
              }
            </div>
          </div>

          <div style="margin: 0.8rem 0;">
            <div class="row between" style="align-items: center; margin-bottom: 0.35rem;">
              <span class="label small faint" style="margin: 0;">Custom headers (optional)</span>
              <button class="ghost sm" type="button" (click)="addHeaderRow()">+ Add header</button>
            </div>
            @for (h of hookHeaders(); track $index) {
              <div class="hdr-row">
                <input [(ngModel)]="h.key" [name]="'hdr-k-' + $index" [attr.name]="'hdr-k-' + $index" placeholder="Authorization" />
                <input [(ngModel)]="h.value" [name]="'hdr-v-' + $index" [attr.name]="'hdr-v-' + $index" placeholder="Bearer …" />
                <button class="ghost sm" type="button" aria-label="Remove header" (click)="removeHeaderRow($index)">✕</button>
              </div>
            }
          </div>

          <div class="actions">
            <button class="primary" type="button" (click)="createWebhook()" [disabled]="!hookName || !hookUrl || busy()">
              @if (busy()) { <span class="spinner"></span> } Add notification
            </button>
          </div>
        }

        @if (newSecret(); as secret) {
          <div class="notice warn">
            <strong>Signing secret — shown once.</strong>
            <div class="secret">{{ secret }}</div>
            It cannot be retrieved afterwards. Store it where the receiver will read it.
          </div>
          <div class="row" style="margin-top: 0.7rem;">
            <button type="button" (click)="copyText(secret, 'Signing secret copied.')">Copy secret</button>
            <button class="ghost" type="button" (click)="newSecret.set(null)">Done</button>
          </div>
        }

        @if (!auth.can('webhook.read')) {
          <div class="empty">You do not have permission to view notifications.</div>
        } @else if (webhooks().length) {
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>URL</th><th>Events</th><th></th></tr></thead>
              <tbody>
                @for (w of webhooks(); track w.id) {
                  <tr>
                    <td>
                      {{ w.name }}
                      @if (!w.enabled) { <span class="small faint"> · disabled</span> }
                      @if (!w.has_secret) { <span class="small" style="color: var(--warn);"> · unsigned</span> }
                      @if (headerCount(w) > 0) {
                        <span class="small faint"> · {{ headerCount(w) }} header{{ headerCount(w) === 1 ? '' : 's' }}</span>
                      }
                    </td>
                    <td class="small faint" style="max-width: 20rem; overflow: hidden; text-overflow: ellipsis;">{{ w.url }}</td>
                    <td class="small faint">{{ w.events.length ? w.events.length + ' selected' : 'all' }}</td>
                    <td style="text-align: right; white-space: nowrap;">
                      @if (auth.can('webhook.write')) {
                        <button class="ghost sm" type="button" [disabled]="busyId() !== null" (click)="sendTest(w)">
                          @if (busyId() === w.id) { <span class="spinner"></span> } Send test
                        </button>
                        <button class="ghost sm" type="button" [disabled]="busyId() !== null" (click)="toggleWebhook(w)">
                          {{ w.enabled ? 'Disable' : 'Enable' }}
                        </button>
                        <button class="ghost sm" type="button" [disabled]="busyId() !== null" (click)="deleteWebhook(w)">Delete</button>
                      }
                    </td>
                  </tr>
                }
              </tbody>
            </table>
          </div>

          @if (deliveries().length) {
            <h3 class="small" style="margin-top: 1rem;">Recent deliveries</h3>
            <div class="table-wrap">
              <table>
                <thead><tr><th>Event</th><th>Endpoint</th><th>Status</th><th>Time</th><th>Response / error</th><th>Attempts</th><th></th></tr></thead>
                <tbody>
                  @for (d of deliveries(); track d.id) {
                    <tr class="expandable" (click)="toggleDelivery(d.id)">
                      <td class="small"><code>{{ d.event }}</code></td>
                      <td class="small faint">{{ d.webhook_name }}</td>
                      <td class="small" [style.color]="d.state === 'delivered' ? 'var(--ok)' : (d.state === 'dead' || d.state === 'failed') ? 'var(--danger)' : ''">
                        {{ d.state }}@if (d.status_code) { · {{ d.status_code }} }
                      </td>
                      <td class="small faint" style="white-space: nowrap;">
                        {{ (d.delivered_at || d.created_at) | date:'MMM d, HH:mm:ss' }}
                      </td>
                      <td class="small faint truncate" style="max-width: 18rem;" [title]="d.response || ''">
                        {{ d.response || '—' }}
                      </td>
                      <td class="small faint">{{ d.attempts }}</td>
                      <td style="text-align: right;">
                        @if (d.state !== 'delivered' && auth.can('webhook.write')) {
                          <button class="ghost sm" type="button" [disabled]="busyId() !== null" (click)="replay(d); $event.stopPropagation()">
                            @if (busyId() === d.id) { <span class="spinner"></span> } Replay
                          </button>
                        }
                      </td>
                    </tr>
                    @if (expandedDeliveryId() === d.id) {
                      <tr>
                        <td colspan="7" style="background: var(--bg-input);">
                          <div class="small faint">
                            Created: {{ d.created_at | date:'medium' }}
                            @if (d.delivered_at) { · Delivered: {{ d.delivered_at | date:'medium' }} }
                            @if (d.next_retry_at) { · Next retry: {{ d.next_retry_at | date:'medium' }} }
                          </div>
                          <pre class="resp-pre">{{ d.response || '(empty response body)' }}</pre>
                        </td>
                      </tr>
                    }
                  }
                </tbody>
              </table>
            </div>
          }
        } @else {
          <div class="empty">No notifications configured.</div>
        }
      </div>
    </div>
  `,
})
export class NotificationSettings implements OnInit {
  private readonly api = inject(Api);
  protected readonly auth = inject(Auth);
  private readonly clipboard = inject(Clipboard);
  private readonly confirmDialog = inject(Confirm);

  protected readonly webhooks = signal<Webhook[]>([]);
  protected readonly deliveries = signal<WebhookDelivery[]>([]);
  protected readonly eventTypes = signal<string[]>([]);
  protected readonly newSecret = signal<string | null>(null);
  protected readonly expandedDeliveryId = signal<string | null>(null);

  protected readonly busy = signal(false);
  protected readonly busyId = signal<string | null>(null);
  protected readonly error = signal<string | null>(null);
  protected readonly notice = signal<string | null>(null);

  protected hookName = '';
  protected hookUrl = '';
  protected readonly hookEvents = new Set<string>();
  protected readonly hookHeaders = signal<{ key: string; value: string }[]>([]);

  ngOnInit(): void {
    if (this.auth.can('webhook.write')) {
      this.api.eventTypes().subscribe({ next: (res) => this.eventTypes.set(res.events) });
    }
    this.loadWebhooks();
  }

  private loadWebhooks(): void {
    if (!this.auth.can('webhook.read')) return;
    this.api.listWebhooks().subscribe({
      next: (res) => this.webhooks.set(res.items),
      error: () => { /* a missing permission should not blank the page */ },
    });
    this.api.listDeliveries().subscribe({
      next: (res) => this.deliveries.set(res.items),
      error: () => { /* likewise */ },
    });
  }

  protected toggleEvent(e: string): void {
    if (this.hookEvents.has(e)) this.hookEvents.delete(e);
    else this.hookEvents.add(e);
  }

  protected addHeaderRow(): void {
    this.hookHeaders.update((list) => [...list, { key: '', value: '' }]);
  }

  protected removeHeaderRow(index: number): void {
    this.hookHeaders.update((list) => list.filter((_, i) => i !== index));
  }

  protected headerCount(w: Webhook): number {
    return Object.keys(w.headers ?? {}).length;
  }

  protected toggleDelivery(id: string): void {
    this.expandedDeliveryId.set(this.expandedDeliveryId() === id ? null : id);
  }

  protected createWebhook(): void {
    this.busy.set(true);
    this.error.set(null);
    this.notice.set(null);
    this.newSecret.set(null);

    const headers: Record<string, string> = {};
    for (const row of this.hookHeaders()) {
      const k = row.key.trim();
      if (k) headers[k] = row.value;
    }

    this.api.createWebhook({
      name: this.hookName,
      url: this.hookUrl,
      events: [...this.hookEvents],
      headers: Object.keys(headers).length ? headers : undefined,
      enabled: true,
    }).subscribe({
      next: (res) => {
        this.busy.set(false);
        if (res.secret) this.newSecret.set(res.secret);
        this.hookName = '';
        this.hookUrl = '';
        this.hookEvents.clear();
        this.hookHeaders.set([]);
        this.loadWebhooks();
      },
      error: (err: Error) => { this.busy.set(false); this.error.set(err.message); },
    });
  }

  protected sendTest(w: Webhook): void {
    this.busyId.set(w.id);
    this.error.set(null);
    this.notice.set(null);
    this.api.testWebhook(w.id).subscribe({
      next: (d) => {
        this.busyId.set(null);
        if (d.state === 'delivered') {
          this.notice.set(`Test event delivered to ${w.name} (${d.status_code ?? 200}).`);
        } else {
          this.error.set(`Test delivery to ${w.name} failed${d.status_code ? ` (${d.status_code})` : ''}: ${d.response || 'no response'}`);
        }
        this.expandedDeliveryId.set(d.id);
        this.loadWebhooks();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected async deleteWebhook(w: Webhook): Promise<void> {
    if (!(await this.confirmDialog.ask({
      title: `Delete the notification "${w.name}"?`,
      message: 'This removes the notification endpoint and its delivery history.',
      action: 'Delete',
      danger: true,
    }))) return;

    this.busyId.set(w.id);
    this.api.deleteWebhook(w.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set(`Deleted the notification "${w.name}".`);
        this.loadWebhooks();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected replay(d: WebhookDelivery): void {
    this.busyId.set(d.id);
    this.api.replayDelivery(d.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set('Queued for redelivery.');
        this.loadWebhooks();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  /**
   * toggleWebhook pauses deliveries without discarding the subscription.
   *
   * Deleting a webhook to stop a noisy endpoint loses its URL, its event
   * selection, and its signing secret, all of which have to be set up again
   * afterwards — so people leave the noise on instead.
   */
  protected toggleWebhook(w: Webhook): void {
    this.busyId.set(w.id);
    this.api.setWebhookEnabled(w.id, !w.enabled).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set(w.enabled
          ? `Paused deliveries to ${w.name}.`
          : `Deliveries to ${w.name} resumed.`);
        this.loadWebhooks();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected copyText(text: string, message: string): void {
    void this.clipboard.copy(text, message);
  }
}
