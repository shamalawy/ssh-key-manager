import { ChangeDetectionStrategy, Component, OnInit, computed, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';

import { Api } from '../../core/api';
import { Auth } from '../../core/auth';
import { Alerts } from '../../shared/alerts';
import { Confirm } from '../../shared/confirm';
import { Modal } from '../../shared/modal';
import type { Consumer, ManagedKey, Principal, Target } from '../../core/models';

@Component({
  selector: 'skm-clients',
  imports: [FormsModule, DatePipe, Alerts, Modal],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .toolbar { display: flex; gap: 1rem; margin-bottom: 1.2rem; align-items: center; }
    .toolbar input { flex: 1; max-width: 300px; }
    .choices { grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 0.65rem; }
    .modal-step { margin-bottom: 1.2rem; }
    .modal-step h3 { margin: 0 0 0.6rem; font-size: 0.9rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; color: var(--text-muted); }
  `],
  template: `
    <h1>Clients</h1>
    <p class="muted" style="margin-top: -0.4rem;">
      A client is anything that needs the private key: a CI secret store, a Vault path, a Kubernetes Secret, a file on a server. Register them here; Deploy pushes a key to the clients you tick.
    </p>

    <skm-alerts [error]="error" [notice]="notice" />

    <div class="toolbar">
      <input type="text" placeholder="Filter by name…"
             [ngModel]="filterText()" (ngModelChange)="filterText.set($event)"
             class="filter-box" />
      @if (auth.can('key.reveal')) {
        <button class="primary" type="button" (click)="openAddModal()">
          + Add client
        </button>
      }
    </div>

    @if (loading()) {
      <div class="card">
        <div class="empty"><span class="spinner"></span> Loading…</div>
      </div>
    } @else if (filteredClients().length === 0) {
      <div class="card">
        <div class="empty">
          @if (clients().length === 0) {
            No clients yet.
          } @else {
            No clients match the filter.
          }
        </div>
      </div>
    } @else {
      <div class="card table-wrap">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Kind</th>
              <th>Where</th>
              <th>Holds key</th>
              <th>Last delivered</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            @for (c of filteredClients(); track c.id) {
              <tr>
                <td><strong>{{ c.name }}</strong></td>
                <td class="small">{{ consumerKindLabel(c.kind) }}</td>
                <td class="small">{{ consumerWhere(c) }}</td>
                <td class="small">
                  @if (c.key_id) {
                    {{ keyName(c.key_id) }}
                  } @else {
                    <span class="muted">—</span>
                  }
                </td>
                <td class="small faint">
                  @if (c.last_delivered_at) {
                    {{ c.last_delivered_at | date:'MMM d, HH:mm' }}
                  } @else {
                    never
                  }
                </td>
                <td>
                  @if (!c.enabled) {
                    <span class="badge neutral">disabled</span>
                  } @else if (c.last_error) {
                    <span class="badge danger" [title]="c.last_error">error</span>
                    <div class="small danger-text truncate" style="max-width: 240px; margin-top: 0.2rem;" [title]="c.last_error">
                      {{ c.last_error }}
                    </div>
                  } @else if (!c.last_delivered_at) {
                    <span class="badge neutral">never delivered</span>
                  } @else {
                    <span class="badge ok">ok</span>
                  }
                </td>
                <td style="text-align: right; white-space: nowrap;">
                  @if (auth.can('key.reveal')) {
                    <button class="ghost sm" type="button" [disabled]="busyId() === c.id" (click)="deliver(c)"
                            title="Copy the private key to the client right now.">
                      @if (busyId() === c.id) { <span class="spinner"></span> }
                      Deliver now
                    </button>
                    <button class="ghost sm" type="button" [disabled]="busyId() === c.id" (click)="openChangeKey(c)">
                      @if (busyId() === c.id) { <span class="spinner"></span> }
                      Change key
                    </button>
                    <button class="ghost sm" type="button" [disabled]="busyId() === c.id" (click)="openEditModal(c)">
                      Edit
                    </button>
                    <button class="ghost sm" type="button" [disabled]="busyId() === c.id" (click)="toggleEnabled(c)">
                      {{ c.enabled ? 'Disable' : 'Enable' }}
                    </button>
                    <button class="ghost sm" type="button" [disabled]="busyId() === c.id" (click)="removeConsumer(c)">
                      @if (busyId() === c.id) { <span class="spinner"></span> }
                      Delete
                    </button>
                  }
                </td>
              </tr>
            }
          </tbody>
        </table>
      </div>
    }

    <!-- Add / Edit client modal -->
    @if (showAddModal()) {
    <skm-modal [title]="editingClient() ? 'Edit ' + editingClient()!.name : 'Add client'" [wide]="true" (close)="closeAddModal()">
      <div>
        @if (modalError(); as message) { <div class="notice error" style="margin-bottom: 1rem;">{{ message }}</div> }

        <!-- Step 1: Basic info -->
        <div class="modal-step">
          <h3>Basic info</h3>
          <label>
            <span class="label">Name</span>
            <input [ngModel]="consumerDraft().name" (ngModelChange)="updateDraft({ name: $event })" name="c-name" placeholder="ci-deploy-key" />
            <span class="hint">Any label that tells you what this is.</span>
          </label>
          @if (editingClient(); as ec) {
            <div class="row between" style="align-items: center; margin-top: 0.4rem;">
              <span class="small muted">Kind: <strong>{{ consumerKindLabel(ec.kind) }}</strong></span>
              <label class="checkbox" style="margin: 0;">
                <input type="checkbox" [ngModel]="consumerDraft().enabled" (ngModelChange)="updateDraft({ enabled: $event })" name="c-enabled" />
                <span>Enabled</span>
              </label>
            </div>
          }
        </div>

        @if (!editingClient()) {
        <!-- Step 2: Where? -->
        <div class="modal-step">
          <h3>Where should it go?</h3>
          <div class="choices">
            @for (k of consumerKinds(); track k.id) {
              <label class="choice" [class.chosen]="consumerDraft().kind === k.id">
                <input type="radio" [value]="k.id" [ngModel]="consumerDraft().kind" (ngModelChange)="updateDraft({ kind: $event })" name="c-kind" />
                <span>
                  <strong>{{ k.label }}</strong>
                  <div class="blurb">{{ k.blurb }}</div>
                </span>
              </label>
            }
          </div>
        </div>

        <!-- Step 3: Which key? -->
        <div class="modal-step">
          <h3>Which key?</h3>
          <label>
            <span class="label">Key</span>
            <select [ngModel]="consumerDraft().keyId" (ngModelChange)="updateDraft({ keyId: $event })" name="c-key">
              <option value="">— choose a key —</option>
              @for (k of deliverableKeys(); track k.id) {
                <option [value]="k.id">{{ k.name }} ({{ k.algorithm }})</option>
              }
            </select>
            <span class="hint">Its private half is what gets sent.</span>
          </label>
        </div>
        }

        <!-- Step 4: Config -->
        <div class="modal-step">
          <h3>Configuration</h3>
          @switch (consumerDraft().kind) {
            @case ('ssh_file') {
              <div class="grid cols-3">
                <label>
                  <span class="label">Which server?</span>
                  <select [ngModel]="consumerDraft().targetId" (ngModelChange)="updateDraft({ targetId: $event }); onConsumerTargetChange()" name="c-target">
                    <option value="">— choose a server —</option>
                    @for (t of targets(); track t.id) {
                      <option [value]="t.id">{{ t.name }} ({{ t.address }})</option>
                    }
                  </select>
                  @if (targets().length === 0) {
                    <span class="hint">No servers yet. Add one under Servers.</span>
                  }
                </label>
                <label>
                  <span class="label">Login to write as</span>
                  <input [ngModel]="consumerDraft().username" (ngModelChange)="updateDraft({ username: $event })" name="c-user"
                         placeholder="ec2-user" list="consumer-logins" />
                  <datalist id="consumer-logins">
                    @for (p of consumerPrincipals(); track p.id) {
                      <option [value]="p.username"></option>
                    }
                  </datalist>
                  <span class="hint">The account that will own the file.</span>
                </label>
                <label>
                  <span class="label">File to write</span>
                  <input [ngModel]="consumerDraft().path" (ngModelChange)="updateDraft({ path: $event })" name="c-path"
                         placeholder="/home/ec2-user/.ssh/id_ed25519" />
                  <span class="hint">Full path, including the file name.</span>
                </label>
              </div>
              <div class="row">
                <label class="checkbox" style="margin: 0;">
                  <input type="checkbox" [ngModel]="consumerDraft().writePublic" (ngModelChange)="updateDraft({ writePublic: $event })" name="c-pub" />
                  <span>Also write the matching <code>.pub</code> beside it</span>
                </label>
                <label class="checkbox" style="margin: 0;">
                  <input type="checkbox" [ngModel]="consumerDraft().useSudo" (ngModelChange)="updateDraft({ useSudo: $event })" name="c-sudo" />
                  <span>Use sudo (needed if the path is outside that login's home)</span>
                </label>
              </div>
            }
            @case ('file_drop') {
              <label>
                <span class="label">File path on SKM host</span>
                <input [ngModel]="consumerDraft().filePath" (ngModelChange)="updateDraft({ filePath: $event })" name="c-filepath"
                       placeholder="/var/lib/skm/consumers/ci.pem" />
                @if (absPathError(consumerDraft().filePath); as err) {
                  <span class="hint danger-text">{{ err }}</span>
                } @else {
                  <span class="hint">Absolute path where the private key is written with mode 0600.</span>
                }
              </label>
              <label class="checkbox" style="margin: 0;">
                <input type="checkbox" [ngModel]="consumerDraft().writePublic" (ngModelChange)="updateDraft({ writePublic: $event })" name="c-drop-pub" />
                <span>Also write the matching <code>.pub</code> beside it</span>
              </label>
            }
            @case ('vault_kv') {
              <div class="grid cols-2">
                <label>
                  <span class="label">Vault address</span>
                  <input [ngModel]="consumerDraft().vaultAddress" (ngModelChange)="updateDraft({ vaultAddress: $event })" name="c-vaddr"
                         placeholder="https://vault.example.com:8200" />
                  @if (urlFieldError(consumerDraft().vaultAddress, consumerDraft().allowInsecure); as err) {
                    <span class="hint danger-text">{{ err }}</span>
                  }
                </label>
                <label>
                  <span class="label">KV v2 mount</span>
                  <input [ngModel]="consumerDraft().vaultMount" (ngModelChange)="updateDraft({ vaultMount: $event })" name="c-vmount"
                         placeholder="secret" />
                </label>
                <label>
                  <span class="label">Secret path</span>
                  <input [ngModel]="consumerDraft().vaultPath" (ngModelChange)="updateDraft({ vaultPath: $event })" name="c-vpath"
                         placeholder="ssh/ci/deploy-key" />
                </label>
                <label>
                  <span class="label">Vault token</span>
                  <input type="password" autocomplete="off" [ngModel]="consumerDraft().vaultToken" (ngModelChange)="updateDraft({ vaultToken: $event })" name="c-vtok"
                         [placeholder]="editingClient()?.has_secret ? 'Leave blank to keep existing token' : 'hvs.…'" />
                </label>
                <label>
                  <span class="label">Private key field (optional)</span>
                  <input [ngModel]="consumerDraft().privateKeyField" (ngModelChange)="updateDraft({ privateKeyField: $event })" name="c-vpriv"
                         placeholder="private_key" />
                </label>
                <label>
                  <span class="label">Public key field (optional)</span>
                  <input [ngModel]="consumerDraft().publicKeyField" (ngModelChange)="updateDraft({ publicKeyField: $event })" name="c-vpub"
                         placeholder="public_key" />
                </label>
              </div>
              <label class="checkbox" style="margin: 0.4rem 0 0;">
                <input type="checkbox" [ngModel]="consumerDraft().allowInsecure" (ngModelChange)="updateDraft({ allowInsecure: $event })" name="c-vinsecure" />
                <span>Allow plain HTTP (local/dev only; TLS is required by default)</span>
              </label>
            }
            @case ('kubernetes_secret') {
              <div class="grid cols-2">
                <label>
                  <span class="label">API server URL</span>
                  <input [ngModel]="consumerDraft().k8sApiServer" (ngModelChange)="updateDraft({ k8sApiServer: $event })" name="c-kapi"
                         placeholder="https://k8s.example.com:6443" />
                  @if (urlFieldError(consumerDraft().k8sApiServer, consumerDraft().allowInsecure); as err) {
                    <span class="hint danger-text">{{ err }}</span>
                  }
                </label>
                <label>
                  <span class="label">Namespace</span>
                  <input [ngModel]="consumerDraft().k8sNamespace" (ngModelChange)="updateDraft({ k8sNamespace: $event })" name="c-kns"
                         placeholder="default" />
                </label>
                <label>
                  <span class="label">Secret name</span>
                  <input [ngModel]="consumerDraft().k8sSecretName" (ngModelChange)="updateDraft({ k8sSecretName: $event })" name="c-ksec"
                         placeholder="deploy-key" />
                </label>
                <label>
                  <span class="label">Service account token</span>
                  <input type="password" autocomplete="off" [ngModel]="consumerDraft().k8sToken" (ngModelChange)="updateDraft({ k8sToken: $event })" name="c-ktok"
                         [placeholder]="editingClient()?.has_secret ? 'Leave blank to keep existing token' : 'eyJ…'" />
                </label>
                <label>
                  <span class="label">Private key field (optional)</span>
                  <input [ngModel]="consumerDraft().privateKeyField" (ngModelChange)="updateDraft({ privateKeyField: $event })" name="c-kpriv"
                         placeholder="id_ed25519" />
                </label>
                <label>
                  <span class="label">Public key field (optional)</span>
                  <input [ngModel]="consumerDraft().publicKeyField" (ngModelChange)="updateDraft({ publicKeyField: $event })" name="c-kpub"
                         placeholder="id_ed25519.pub" />
                </label>
              </div>
              <label class="checkbox" style="margin: 0.4rem 0 0;">
                <input type="checkbox" [ngModel]="consumerDraft().allowInsecure" (ngModelChange)="updateDraft({ allowInsecure: $event })" name="c-kinsecure" />
                <span>Allow plain HTTP (local/dev only; TLS is required by default)</span>
              </label>
            }
            @case ('webhook') {
              <label>
                <span class="label">Webhook URL</span>
                <input [ngModel]="consumerDraft().webhookUrl" (ngModelChange)="updateDraft({ webhookUrl: $event })" name="c-whurl"
                       placeholder="https://ci.example.com/hooks/rotate-key" />
                @if (urlFieldError(consumerDraft().webhookUrl, consumerDraft().allowInsecure); as err) {
                  <span class="hint danger-text">{{ err }}</span>
                }
              </label>
              <label>
                <span class="label">Bearer token (optional)</span>
                <input type="password" autocomplete="off" [ngModel]="consumerDraft().webhookToken" (ngModelChange)="updateDraft({ webhookToken: $event })" name="c-whtok"
                       [placeholder]="editingClient()?.has_secret ? 'Leave blank to keep existing token' : 'Optional Authorization bearer token'" />
              </label>
              <label class="checkbox" style="margin: 0;">
                <input type="checkbox" [ngModel]="consumerDraft().allowInsecure" (ngModelChange)="updateDraft({ allowInsecure: $event })" name="c-whinsecure" />
                <span>Allow plain HTTP (local/dev only; TLS is required by default)</span>
              </label>
            }
            @case ('env_export') {
              <div class="notice info" style="margin-bottom: 0.8rem;">
                Pull-only client: SKM does not push this key proactively; automation pulls the current bound key on demand.
              </div>
              <label>
                <span class="label">Env file label or path (optional)</span>
                <input [ngModel]="consumerDraft().filePath" (ngModelChange)="updateDraft({ filePath: $event })" name="c-envpath"
                       placeholder="/etc/profile.d/skm-ci.env" />
                <span class="hint">Displayed in the client list for reference.</span>
              </label>
            }
          }
        </div>

        <div class="row" style="margin-top: 1.2rem;">
          <button class="primary" type="button"
                  [disabled]="!consumerReady() || busy()"
                  (click)="createConsumer()">
            @if (busy()) { <span class="spinner"></span> }
            {{ editingClient() ? 'Save changes' : 'Create client' }}
          </button>
          <button class="ghost" type="button" (click)="closeAddModal()">Cancel</button>
        </div>
      </div>
    </skm-modal>
    }

    <!-- Change key modal -->
    @if (showChangeKeyModal()) {
    <skm-modal title="Change key" (close)="closeChangeKeyModal()">
      <div>
        @if (modalError(); as message) { <div class="notice error" style="margin-bottom: 1rem;">{{ message }}</div> }
        <p class="small muted" style="margin-bottom: 0.8rem;">
          Select a new key. It will be delivered to the client immediately.
        </p>
        <label>
          <span class="label">Key</span>
          <select [ngModel]="changeKeyDraftKeyId()" (ngModelChange)="changeKeyDraftKeyId.set($event)" name="change-key">
            <option value="">— choose a key —</option>
            @for (k of deliverableKeys(); track k.id) {
              <option [value]="k.id">{{ k.name }} ({{ k.algorithm }})</option>
            }
          </select>
        </label>
        <div class="row" style="margin-top: 1.2rem;">
          <button class="primary" type="button"
                  [disabled]="!changeKeyDraftKeyId() || busy()"
                  (click)="applyChangeKey()">
            @if (busy()) { <span class="spinner"></span> }
            Change and deliver
          </button>
          <button class="ghost" type="button" (click)="closeChangeKeyModal()">Cancel</button>
        </div>
      </div>
    </skm-modal>
    }
  `,
})
export class ClientsPage implements OnInit {
  private readonly api = inject(Api);
  protected readonly auth = inject(Auth);
  private readonly confirm = inject(Confirm);

  // Data
  protected readonly clients = signal<Consumer[]>([]);
  protected readonly keys = signal<ManagedKey[]>([]);
  protected readonly targets = signal<Target[]>([]);
  protected readonly consumerPrincipals = signal<Principal[]>([]);

  protected readonly deliverableKeys = computed(() =>
    this.keys().filter((k) =>
      k.has_private_key &&
      !['revoked', 'compromised', 'retired', 'destroyed'].includes(k.status)));

  // Filter
  protected readonly filterText = signal('');
  protected readonly filteredClients = computed(() => {
    const filter = this.filterText().toLowerCase();
    if (!filter) return this.clients();
    return this.clients().filter(c => c.name.toLowerCase().includes(filter));
  });

  // Add / Edit modal
  protected readonly showAddModal = signal(false);
  protected readonly editingClient = signal<Consumer | null>(null);
  protected readonly consumerDraft = signal(emptyConsumerDraft());

  // Change key modal
  protected readonly showChangeKeyModal = signal(false);
  protected readonly changeKeyForConsumerId = signal<string>('');
  protected readonly changeKeyDraftKeyId = signal<string>('');

  // Loading states
  protected readonly loading = signal(true);
  protected readonly busy = signal(false);
  protected readonly busyId = signal<string | null>(null);
  protected readonly error = signal<string | null>(null);
  protected readonly notice = signal<string | null>(null);
  protected readonly modalError = signal<string | null>(null);

  protected readonly consumerKinds = signal([
    { id: 'ssh_file', label: 'A file on a server', blurb: 'Over SSH to a login you specify' },
    { id: 'file_drop', label: 'A file on the SKM server', blurb: 'Stored on this machine' },
    { id: 'vault_kv', label: 'HashiCorp Vault', blurb: 'Written to a KV store' },
    { id: 'kubernetes_secret', label: 'A Kubernetes secret', blurb: 'In a namespace and secret name' },
    { id: 'webhook', label: 'POSTed to a URL', blurb: 'Sent to your webhook endpoint' },
    { id: 'env_export', label: 'A shell-sourceable file', blurb: 'Wrapped for shell sourcing' },
  ]);

  ngOnInit(): void {
    this.loadClients();
    this.api.listKeys().subscribe({
      next: (r) => this.keys.set(r.items),
      error: (err: Error) => this.error.set(err.message),
    });
    if (this.auth.can('target.read')) {
      this.api.listTargets().subscribe({
        next: (r) => this.targets.set(r.items),
        error: (err: Error) => this.error.set(err.message),
      });
    }
  }

  private loadClients(): void {
    this.loading.set(true);
    this.api.listConsumers().subscribe({
      next: (r) => {
        this.clients.set(r.items);
        this.loading.set(false);
      },
      error: (err: Error) => {
        this.error.set(err.message);
        this.loading.set(false);
      },
    });
  }

  protected openAddModal(): void {
    this.modalError.set(null);
    this.editingClient.set(null);
    this.consumerDraft.set(emptyConsumerDraft());
    this.consumerPrincipals.set([]);
    this.showAddModal.set(true);
  }

  protected openEditModal(c: Consumer): void {
    this.modalError.set(null);
    this.editingClient.set(c);
    this.consumerDraft.set(draftFromConsumer(c));
    this.consumerPrincipals.set([]);
    if (c.kind === 'ssh_file' && this.consumerDraft().targetId) {
      this.onConsumerTargetChange();
    }
    this.showAddModal.set(true);
  }

  protected closeAddModal(): void {
    this.showAddModal.set(false);
    this.editingClient.set(null);
    this.modalError.set(null);
    this.consumerDraft.set(emptyConsumerDraft());
    this.consumerPrincipals.set([]);
  }

  protected openChangeKey(c: Consumer): void {
    this.modalError.set(null);
    this.changeKeyForConsumerId.set(c.id);
    this.changeKeyDraftKeyId.set('');
    this.showChangeKeyModal.set(true);
  }

  protected closeChangeKeyModal(): void {
    this.showChangeKeyModal.set(false);
    this.modalError.set(null);
    this.changeKeyDraftKeyId.set('');
    this.changeKeyForConsumerId.set('');
  }

  protected updateDraft(patch: Partial<ConsumerDraft>): void {
    this.consumerDraft.update((d) => ({ ...d, ...patch }));
  }

  protected absPathError(value: string): string | null {
    const trimmed = value.trim();
    if (!trimmed) return null;
    return trimmed.startsWith('/') ? null : 'Path must be absolute (start with /).';
  }

  protected urlFieldError(value: string, allowInsecure: boolean): string | null {
    const trimmed = value.trim();
    if (!trimmed) return null;
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return 'Enter a valid URL (for example https://host.example.com).';
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return 'URL must start with https:// or http://.';
    }
    if (!allowInsecure && parsed.protocol !== 'https:') {
      return 'Must use https:// unless "Allow plain HTTP" is checked.';
    }
    return null;
  }

  protected consumerReady(): boolean {
    const d = this.consumerDraft();
    const editing = this.editingClient() !== null;
    if (!d.name.trim() || (!editing && !d.keyId)) return false;
    switch (d.kind) {
      case 'ssh_file':
        return !!d.targetId && !!d.username.trim() && !!d.path.trim();
      case 'file_drop':
        return !!d.filePath.trim() && !this.absPathError(d.filePath);
      case 'vault_kv':
        return !!d.vaultAddress.trim() &&
          !this.urlFieldError(d.vaultAddress, d.allowInsecure) &&
          !!d.vaultPath.trim() &&
          (editing || !!d.vaultToken.trim());
      case 'kubernetes_secret':
        return !!d.k8sApiServer.trim() &&
          !this.urlFieldError(d.k8sApiServer, d.allowInsecure) &&
          !!d.k8sNamespace.trim() &&
          !!d.k8sSecretName.trim() &&
          (editing || !!d.k8sToken.trim());
      case 'webhook':
        return !!d.webhookUrl.trim() && !this.urlFieldError(d.webhookUrl, d.allowInsecure);
      case 'env_export':
        return true;
      default:
        return false;
    }
  }

  protected consumerKindLabel(kind: string): string {
    const k = this.consumerKinds().find(x => x.id === kind);
    return k?.label ?? kind;
  }

  protected consumerWhere(c: Consumer): string {
    const config = c.config as Record<string, unknown> | undefined;
    if (!config) return '—';

    switch (c.kind) {
      case 'ssh_file': {
        const targetId = config['target_id'] as string | undefined;
        const serverName =
          (targetId ? this.targets().find((t) => t.id === targetId)?.name : undefined) ??
          (targetId ? targetId.slice(0, 8) : 'server');
        return `${config['username'] ?? '?'}@${serverName}:${config['path'] ?? '?'}`;
      }
      case 'vault_kv':
        return config['path'] as string ?? '—';
      case 'kubernetes_secret':
        return `${config['namespace'] ?? 'default'}/${config['secret_name'] ?? config['name'] ?? '?'}`;
      case 'webhook':
        return (config['url'] as string ?? '—').replace(/^https?:\/\//, '');
      case 'env_export':
      case 'file_drop':
        return config['path'] as string ?? '—';
      default:
        return JSON.stringify(config).substring(0, 60);
    }
  }

  protected onConsumerTargetChange(): void {
    this.consumerPrincipals.set([]);
    const draft = this.consumerDraft();
    if (!draft.targetId) return;

    this.api.listPrincipals(draft.targetId).subscribe({
      next: (r) => {
        this.consumerPrincipals.set(r.items);
        if (!this.consumerDraft().username && r.items.length) {
          this.updateDraft({ username: r.items[0].username });
        }
      },
      error: (err: Error) => this.modalError.set(err.message),
    });
  }

  protected createConsumer(): void {
    if (!this.consumerReady()) return;
    const d = this.consumerDraft();
    const config: Record<string, unknown> = {};

    switch (d.kind) {
      case 'ssh_file':
        config['target_id'] = d.targetId;
        config['username'] = d.username.trim();
        config['path'] = d.path.trim();
        if (d.writePublic) config['write_public'] = true;
        if (d.useSudo) config['use_sudo'] = true;
        break;
      case 'file_drop':
        config['path'] = d.filePath.trim();
        if (d.writePublic) config['write_public'] = true;
        break;
      case 'vault_kv':
        config['address'] = d.vaultAddress.trim();
        config['mount'] = d.vaultMount.trim() || 'secret';
        config['path'] = d.vaultPath.trim();
        if (d.vaultToken.trim()) config['token'] = d.vaultToken;
        if (d.privateKeyField.trim()) config['private_key_field'] = d.privateKeyField.trim();
        if (d.publicKeyField.trim()) config['public_key_field'] = d.publicKeyField.trim();
        if (d.allowInsecure) config['allow_insecure'] = true;
        break;
      case 'kubernetes_secret':
        config['api_server'] = d.k8sApiServer.trim();
        config['namespace'] = d.k8sNamespace.trim() || 'default';
        config['secret_name'] = d.k8sSecretName.trim();
        if (d.k8sToken.trim()) config['token'] = d.k8sToken;
        if (d.privateKeyField.trim()) config['private_key_field'] = d.privateKeyField.trim();
        if (d.publicKeyField.trim()) config['public_key_field'] = d.publicKeyField.trim();
        if (d.allowInsecure) config['allow_insecure'] = true;
        break;
      case 'webhook':
        config['url'] = d.webhookUrl.trim();
        if (d.webhookToken.trim()) config['token'] = d.webhookToken.trim();
        if (d.allowInsecure) config['allow_insecure'] = true;
        break;
      case 'env_export':
        if (d.filePath.trim()) config['path'] = d.filePath.trim();
        break;
    }

    this.saveConsumer(config);
  }

  private saveConsumer(config: Record<string, unknown>): void {
    const draft = this.consumerDraft();
    const editing = this.editingClient();
    this.busy.set(true);
    this.modalError.set(null);

    if (editing) {
      this.api.updateConsumer(editing.id, {
        name: draft.name.trim(),
        config,
        enabled: draft.enabled,
      }).subscribe({
        next: () => {
          this.busy.set(false);
          this.closeAddModal();
          this.notice.set('Client updated.');
          setTimeout(() => this.notice.set(null), 3000);
          this.loadClients();
        },
        error: (err: Error) => {
          this.busy.set(false);
          this.modalError.set(err.message);
        },
      });
      return;
    }

    this.api.createConsumer({
      name: draft.name.trim(),
      kind: draft.kind,
      key_id: draft.keyId,
      config,
      enabled: true,
    }).subscribe({
      next: () => {
        this.busy.set(false);
        this.closeAddModal();
        this.notice.set('Client created.');
        setTimeout(() => this.notice.set(null), 3000);
        this.loadClients();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.modalError.set(err.message);
      },
    });
  }

  protected toggleEnabled(c: Consumer): void {
    this.busyId.set(c.id);
    this.api.updateConsumer(c.id, { enabled: !c.enabled }).subscribe({
      next: () => {
        this.busyId.set(null);
        this.error.set(null);
        this.notice.set(c.enabled ? `Disabled ${c.name}.` : `Enabled ${c.name}.`);
        setTimeout(() => this.notice.set(null), 3000);
        this.loadClients();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected deliver(c: Consumer): void {
    this.busyId.set(c.id);
    this.api.deliverConsumer(c.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.error.set(null);
        this.notice.set('Delivered.');
        setTimeout(() => this.notice.set(null), 3000);
        this.loadClients();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected applyChangeKey(): void {
    const consumerId = this.changeKeyForConsumerId();
    if (!consumerId || !this.changeKeyDraftKeyId()) return;

    this.busy.set(true);
    this.modalError.set(null);
    this.api.rebindConsumer(consumerId, this.changeKeyDraftKeyId()).subscribe({
      next: () => {
        this.busy.set(false);
        this.closeChangeKeyModal();
        this.notice.set('Key changed and delivered.');
        setTimeout(() => this.notice.set(null), 3000);
        this.loadClients();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.modalError.set(err.message);
      },
    });
  }

  protected async removeConsumer(c: Consumer): Promise<void> {
    if (!(await this.confirm.ask({
      title: `Delete the client "${c.name}"?`,
      message: 'Whatever it already received stays where it was sent. Rotations will simply stop updating it.',
      action: 'Delete',
      danger: true,
    }))) return;

    this.busyId.set(c.id);
    this.api.deleteConsumer(c.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.error.set(null);
        this.notice.set('Client deleted.');
        setTimeout(() => this.notice.set(null), 3000);
        this.loadClients();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected keyName(id: string): string {
    return this.keys().find((k) => k.id === id)?.name ?? id.slice(0, 8);
  }
}

interface ConsumerDraft {
  name: string;
  kind: string;
  keyId: string;
  enabled: boolean;
  targetId: string;
  username: string;
  path: string;
  writePublic: boolean;
  useSudo: boolean;
  filePath: string;
  vaultAddress: string;
  vaultMount: string;
  vaultPath: string;
  vaultToken: string;
  k8sApiServer: string;
  k8sNamespace: string;
  k8sSecretName: string;
  k8sToken: string;
  webhookUrl: string;
  webhookToken: string;
  privateKeyField: string;
  publicKeyField: string;
  allowInsecure: boolean;
}

function emptyConsumerDraft(): ConsumerDraft {
  return {
    name: '',
    kind: 'ssh_file',
    keyId: '',
    enabled: true,
    targetId: '',
    username: '',
    path: '',
    writePublic: true,
    useSudo: false,
    filePath: '',
    vaultAddress: '',
    vaultMount: 'secret',
    vaultPath: '',
    vaultToken: '',
    k8sApiServer: '',
    k8sNamespace: 'default',
    k8sSecretName: '',
    k8sToken: '',
    webhookUrl: '',
    webhookToken: '',
    privateKeyField: '',
    publicKeyField: '',
    allowInsecure: false,
  };
}

function draftFromConsumer(c: Consumer): ConsumerDraft {
  const cfg = (c.config ?? {}) as Record<string, unknown>;
  const str = (k: string, def = '') => (typeof cfg[k] === 'string' ? (cfg[k] as string) : def);
  const bool = (k: string, def = false) =>
    typeof cfg[k] === 'boolean' ? (cfg[k] as boolean) : def;
  const d = emptyConsumerDraft();
  d.name = c.name;
  d.kind = c.kind;
  d.keyId = c.key_id;
  d.enabled = c.enabled;
  d.targetId = str('target_id');
  d.username = str('username');
  d.path = str('path');
  d.filePath = str('path');
  d.writePublic = bool('write_public', c.kind === 'ssh_file');
  d.useSudo = bool('use_sudo', false);
  d.vaultAddress = str('address');
  d.vaultMount = str('mount', 'secret');
  d.vaultPath = str('path');
  d.k8sApiServer = str('api_server');
  d.k8sNamespace = str('namespace', 'default');
  d.k8sSecretName = str('secret_name');
  d.webhookUrl = str('url');
  d.privateKeyField = str('private_key_field');
  d.publicKeyField = str('public_key_field');
  d.allowInsecure = bool('allow_insecure', false);
  return d;
}
