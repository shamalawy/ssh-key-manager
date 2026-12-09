import { ChangeDetectionStrategy, ChangeDetectorRef, Component, DestroyRef, OnInit, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { DatePipe } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { Subject, Subscription } from 'rxjs';
import { debounceTime } from 'rxjs/operators';

import { Api, mfaRequired } from '../../core/api';
import { Auth } from '../../core/auth';
import { Alerts } from '../../shared/alerts';
import { Clipboard } from '../../shared/clipboard';
import { Confirm } from '../../shared/confirm';
import { plural } from '../../shared/format';
import { Modal } from '../../shared/modal';
import { Pager } from '../../shared/pager';
import { StepUp } from '../../shared/stepup';
import type { ConnectorInfo, ConnectorSetting, Credential, DiscoveredKey, Principal, Snapshot, Target } from '../../core/models';

@Component({
  selector: 'skm-server-list',
  imports: [FormsModule, DatePipe, Alerts, Modal, Pager, StepUp],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .toolbar { display: flex; gap: 0.6rem; align-items: center; margin-bottom: 1rem; flex-wrap: wrap; }
    .toolbar input[type=search] { max-width: 260px; }
    .pin { font-family: var(--mono); font-size: 0.74rem; color: var(--text-muted); word-break: break-all; }
    .principal-row {
      display: flex; align-items: center; gap: 0.6rem;
      padding: 0.45rem 0; border-bottom: 1px solid var(--border-soft);
    }
    .principal-row:last-child { border-bottom: none; }
    .keys-preview {
      font-family: var(--mono); font-size: 0.74rem; margin: 0 0 0.4rem;
      background: var(--bg-input); border: 1px solid var(--border);
      border-radius: var(--radius); padding: 0.6rem;
      white-space: pre-wrap; word-break: break-all;
      max-height: 220px; overflow-y: auto;
    }
    textarea.pem {
      font-family: var(--mono); font-size: 0.74rem; min-height: 150px;
      white-space: pre; overflow-wrap: normal; overflow-x: auto;
    }
    .req { color: var(--danger); }
    .spacer { flex: 1; }
  `],
  template: `
    <div class="card-header">
      @if (auth.can('target.write')) {
        <button class="primary" type="button" (click)="openCreate()">Add server</button>
      }
    </div>

    <p class="intro">
      Every server SKM puts keys on. Add one, tell SKM how to connect, and add
      the logins whose authorized_keys it should manage.
    </p>

    <skm-alerts [error]="error" [notice]="notice" />

    <div class="toolbar">
      <input type="search" placeholder="Search name or address…"
             [ngModel]="search()" (ngModelChange)="onSearchChange($event)" name="q" />
      <select [ngModel]="healthFilter()" (ngModelChange)="onHealthChange($event)" name="health" style="max-width: 170px;">
        <option value="">All health</option>
        <option value="healthy">healthy</option>
        <option value="degraded">degraded</option>
        <option value="unreachable">unreachable</option>
        <option value="unknown">unknown</option>
      </select>
      @if (hasFilters()) {
        <button class="ghost sm" type="button" (click)="clearFilters()">Clear</button>
      }
      <span class="spacer"></span>
      <span class="muted small">{{ plural(total(), 'server') }}</span>
    </div>

    <div class="card">
      @if (!auth.can('target.read')) {
        <div class="empty">You do not have permission to view servers.</div>
      } @else if (loading()) {
        <div class="empty"><span class="spinner"></span> Loading…</div>
      } @else if (targets().length === 0) {
        <div class="empty">
          {{ hasFilters()
            ? 'No servers match the current filters.'
            : 'No servers yet. Add a server, tell SKM how to connect, then add the logins whose authorized_keys it should manage.' }}
        </div>
      } @else {
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th><th>Kind</th><th>Address</th><th>Health</th>
                <th>Sync state</th><th>Tags</th><th>Last seen</th><th></th>
              </tr>
            </thead>
            <tbody>
              @for (t of targets(); track t.id) {
                <tr>
                  <td>
                    <strong>{{ t.name }}</strong>
                    @if (t.is_canary) { <span class="badge info">canary</span> }
                    @if (!t.enabled) { <span class="badge neutral">disabled</span> }
                  </td>
                  <td class="mono small">{{ t.kind }}</td>
                  <td class="mono small">{{ t.address }}:{{ t.port }}</td>
                  <td><span class="badge" [class]="healthClass(t)">{{ t.health }}</span></td>
                  <td><span class="badge" [class]="driftClass(t)">{{ syncStateLabel(t.drift_state) }}</span></td>
                  <td>@for (tag of t.tags; track tag) { <span class="tag">{{ tag }}</span> }</td>
                  <td class="small faint">{{ t.last_seen_at ? (t.last_seen_at | date:'MMM d, HH:mm') : '—' }}</td>
                  <td>
                    <div class="row">
                      <button class="ghost sm" type="button" (click)="select(t)">Details</button>
                      <button class="ghost sm" type="button" [disabled]="probing() === t.id" (click)="probe(t)">
                        @if (probing() === t.id) { <span class="spinner"></span> } Check
                      </button>
                      @if (auth.can('target.write')) {
                        <button class="ghost sm" type="button" (click)="openEdit(t)">Edit</button>
                      }
                      @if (auth.can('target.delete')) {
                        <button class="ghost sm" type="button" [disabled]="busyId() === t.id" (click)="remove(t)">
                          @if (busyId() === t.id) { <span class="spinner"></span> } Delete
                        </button>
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


    <!-- Inventory export ----------------------------------------------- -->
    <div class="card" style="margin-top: 1.4rem;">
      <div class="card-header">
        <h2>Use these servers from Ansible or Nornir</h2>
      </div>
      <p class="small faint" style="padding: 0 1rem;">
        SKM can hand its list of servers straight to your automation tool, so
        you keep one list instead of two. Point the tool at the address below and
        it picks up every server here, with its tags as groups. Add
        <code>?tag=prod</code> to narrow it down. You will need an API token —
        make one under Settings → Users &amp; tokens.
      </p>
      <div style="padding: 0 1rem 1rem;">
        <div class="row" style="margin-bottom: 0.5rem;">
          <strong style="min-width: 5rem;">Ansible</strong>
          <code class="mono small">{{ ansibleUrl }}</code>
          <button class="ghost sm" type="button" (click)="copyText(ansibleUrl)">Copy</button>
          <button class="ghost sm" type="button" (click)="previewInventory('ansible')">Preview</button>
        </div>
        <div class="row">
          <strong style="min-width: 5rem;">Nornir</strong>
          <code class="mono small">{{ nornirUrl }}</code>
          <button class="ghost sm" type="button" (click)="copyText(nornirUrl)">Copy</button>
          <button class="ghost sm" type="button" (click)="previewInventory('nornir')">Preview</button>
        </div>

        @if (inventoryPreview(); as text) {
          <p class="small faint" style="margin: 0.9rem 0 0.4rem;">
            Exactly what your automation tool will receive:
          </p>
          <pre class="keys-preview">{{ text }}</pre>
          <button class="ghost sm" type="button" (click)="inventoryPreview.set(null)">Hide</button>
        }
      </div>
    </div>

    <!-- Add server ----------------------------------------------------- -->
    @if (creating()) {
      <skm-modal title="Add a server" (close)="creating.set(false)">
        @if (formError(); as message) { <div class="notice error">{{ message }}</div> }

          <label>
            <span class="label">Name</span>
            <input [(ngModel)]="draft.name" placeholder="web-01" />
          </label>

          <label>
            <span class="label">Connector</span>
            <select [(ngModel)]="draft.connector">
              @for (c of connectors(); track c) { <option [value]="c">{{ c }}</option> }
            </select>
          </label>

          <div class="grid cols-2">
            <label>
              <span class="label">Address</span>
              <input [(ngModel)]="draft.address" placeholder="10.0.0.10" />
            </label>
            <label>
              <span class="label">Port</span>
              <input type="number" [(ngModel)]="draft.port" />
            </label>
          </div>

          <span class="label">How SKM connects</span>
          <div class="choices">
            <label class="choice" [class.chosen]="draft.connectionSource === 'saved'">
              <input type="radio" name="connSource" value="saved" [(ngModel)]="draft.connectionSource" />
              <span>
                <strong>Use a saved connection</strong>
                <div class="blurb">Pick one you have already added.</div>
              </span>
            </label>
            <label class="choice" [class.chosen]="draft.connectionSource === 'new'">
              <input type="radio" name="connSource" value="new" [(ngModel)]="draft.connectionSource" />
              <span>
                <strong>New connection</strong>
                <div class="blurb">Create it now and use it for this server.</div>
              </span>
            </label>
          </div>

          @if (draft.connectionSource === 'saved') {
            <label>
              <span class="label">Saved connection</span>
              <select [(ngModel)]="draft.credentialId">
                <option [ngValue]="null">— none —</option>
                @for (c of credentials(); track c.id) {
                  <option [ngValue]="c.id">{{ c.name }} ({{ c.kind }}, {{ c.username }})</option>
                }
              </select>
              <span class="hint">
                Optional here; without one, you will need to set it in Edit before SKM can connect.
              </span>
            </label>
          } @else {
            <label>
              <span class="label">Username</span>
              <input [(ngModel)]="draft.newConnUsername" placeholder="ec2-user, ubuntu, admin…" />
              <span class="hint">The account SKM logs in as.</span>
            </label>

            <span class="label">Authentication</span>
            <div class="choices">
              <label class="choice" [class.chosen]="draft.newConnAuthType === 'password'">
                <input type="radio" name="authType" value="password" [(ngModel)]="draft.newConnAuthType" />
                <span>
                  <strong>SSH password</strong>
                  <div class="blurb">A username and password.</div>
                </span>
              </label>
              <label class="choice" [class.chosen]="draft.newConnAuthType === 'key'">
                <input type="radio" name="authType" value="key" [(ngModel)]="draft.newConnAuthType" />
                <span>
                  <strong>SSH private key</strong>
                  <div class="blurb">A username and a private key file.</div>
                </span>
              </label>
            </div>

            @if (draft.newConnAuthType === 'password') {
              <label>
                <span class="label">Password</span>
                <input type="password" [(ngModel)]="draft.newConnSecret" />
                <span class="hint">Encrypted before storage and never shown again.</span>
              </label>
            } @else {
              <label>
                <span class="label">Key file</span>
                <input type="file" accept=".pem,.key,.txt" (change)="pickConnFile($event)" />
                <span class="hint">Or paste it below instead.</span>
              </label>
              <label>
                <span class="label">Private key</span>
                <textarea class="pem" [(ngModel)]="draft.newConnSecret"
                          placeholder="-----BEGIN RSA PRIVATE KEY-----&#10;…&#10;-----END RSA PRIVATE KEY-----"></textarea>
                <span class="hint">The whole file, BEGIN and END lines included.</span>
              </label>
            }
          }

          <label>
            <span class="label">Initial login (optional)</span>
            <input [(ngModel)]="draft.initialLogin" name="initialLogin" placeholder="deploy" />
            <span class="hint">Managed authorized_keys login to create immediately. Leave blank to add logins later.</span>
          </label>
          @if (draft.initialLogin.trim()) {
            <label class="checkbox" style="margin: -0.2rem 0 0.4rem;">
              <input type="checkbox" [(ngModel)]="draft.initialLoginSudo" name="initialLoginSudo" />
              <span>Use sudo when editing authorized_keys for this login</span>
            </label>
          }

          <label>
            <span class="label">Tags</span>
            <input [(ngModel)]="draft.tags" placeholder="prod, web" />
          </label>

          <label class="checkbox" style="margin: 0;">
            <input type="checkbox" [(ngModel)]="draft.isCanary" />
            <span>Is a canary (rotations reach it first)</span>
          </label>

          @for (setting of settingsFor(draft.connector); track setting.key) {
            <label>
              <span class="label">{{ setting.label }}@if (setting.required) { <span class="req">*</span> }</span>
              @if (setting.type === 'choice') {
                <select [ngModel]="draft.config[setting.key] ?? setting.default ?? ''"
                        (ngModelChange)="draft.config[setting.key] = $event"
                        [name]="'new-' + setting.key">
                  @for (choice of setting.choices ?? []; track choice) {
                    <option [value]="choice">{{ choice || '— default —' }}</option>
                  }
                </select>
              } @else if (setting.type === 'bool') {
                <label class="checkbox" style="margin: 0;">
                  <input type="checkbox" [ngModel]="!!draft.config[setting.key]"
                         (ngModelChange)="draft.config[setting.key] = $event"
                         [name]="'new-' + setting.key" />
                  <span>enabled</span>
                </label>
              } @else {
                <input [ngModel]="draft.config[setting.key] ?? ''"
                       (ngModelChange)="draft.config[setting.key] = $event"
                       [name]="'new-' + setting.key" [placeholder]="setting.default ?? ''" />
              }
              <span class="hint">{{ setting.description }}</span>
            </label>
          }

        <div class="row end">
          <button type="button" (click)="creating.set(false)">Cancel</button>
          <button class="primary" type="button"
                  [disabled]="busy() || !draft.name || !draft.address" (click)="create()">
            @if (busy()) { <span class="spinner"></span> } Add
          </button>
        </div>

      </skm-modal>
    }


    <!-- Edit server ---------------------------------------------------- -->
    @if (editing(); as t) {
      <skm-modal [title]="'Edit ' + t.name" [wide]="true" (close)="editing.set(null)">
        @if (formError(); as message) { <div class="notice error">{{ message }}</div> }

          <div class="grid cols-2">
            <label>
              <span class="label">Name</span>
              <input [(ngModel)]="edit.name" name="edit-name" />
            </label>
            <label>
              <span class="label">Connector</span>
              <select [(ngModel)]="edit.connector" name="edit-connector">
                @for (c of connectors(); track c) { <option [value]="c">{{ c }}</option> }
              </select>
            </label>
            <label>
              <span class="label">Address</span>
              <input [(ngModel)]="edit.address" name="edit-address" />
            </label>
            <label>
              <span class="label">Port</span>
              <input type="number" [(ngModel)]="edit.port" name="edit-port" />
            </label>
          </div>

          <label>
            <span class="label">Connection</span>
            <select [(ngModel)]="edit.credentialId" name="edit-credential">
              <option [ngValue]="null">— none —</option>
              @for (c of credentials(); track c.id) {
                <option [ngValue]="c.id">{{ c.name }} ({{ c.kind }}, {{ c.username }})</option>
              }
            </select>
          </label>

          <label>
            <span class="label">Tags</span>
            <input [(ngModel)]="edit.tags" name="edit-tags" placeholder="prod, web" />
          </label>

          <label>
            <span class="label">Fix automatically</span>
            <select [(ngModel)]="edit.reconcileMode" name="edit-reconcile">
              <option value="report_only">Report only</option>
              <option value="auto_heal">Fix automatically</option>
              <option value="disabled">Disabled</option>
            </select>
            <span class="hint">
              Fix automatically reapplies the intended state on every check. Report only
              is the default until you trust what SKM finds.
            </span>
          </label>

          @for (setting of settingsFor(edit.connector); track setting.key) {
            <label>
              <span class="label">{{ setting.label }}@if (setting.required) { <span class="req">*</span> }</span>
              @if (setting.type === 'choice') {
                <select [ngModel]="edit.config[setting.key] ?? setting.default ?? ''"
                        (ngModelChange)="edit.config[setting.key] = $event"
                        [name]="'edit-' + setting.key">
                  @for (choice of setting.choices ?? []; track choice) {
                    <option [value]="choice">{{ choice || '— default —' }}</option>
                  }
                </select>
              } @else if (setting.type === 'bool') {
                <label class="checkbox" style="margin: 0;">
                  <input type="checkbox" [ngModel]="!!edit.config[setting.key]"
                         (ngModelChange)="edit.config[setting.key] = $event"
                         [name]="'edit-' + setting.key" />
                  <span>enabled</span>
                </label>
              } @else {
                <input [ngModel]="edit.config[setting.key] ?? ''"
                       (ngModelChange)="edit.config[setting.key] = $event"
                       [name]="'edit-' + setting.key" [placeholder]="setting.default ?? ''" />
              }
              <span class="hint">{{ setting.description }}</span>
            </label>
          }

          <div class="row" style="gap: 1.2rem; margin: 0.8rem 0;">
            <label class="checkbox" style="margin: 0;">
              <input type="checkbox" [(ngModel)]="edit.enabled" name="edit-enabled" />
              <span>Enabled</span>
            </label>
            <label class="checkbox" style="margin: 0;">
              <input type="checkbox" [(ngModel)]="edit.isCanary" name="edit-canary" />
              <span>Canary — reached first in a rotation</span>
            </label>
          </div>

          @if (t.host_key_pin) {
            <label class="checkbox">
              <input type="checkbox" [(ngModel)]="edit.clearHostKeyPin" name="edit-clearpin" />
              <span>Forget the pinned host key</span>
            </label>
            <p class="hint" style="margin-top: -0.3rem;">
              Only after the host has genuinely been rebuilt. Clearing the pin
              means the next connection trusts whatever answers, which is the
              one thing pinning exists to prevent.
            </p>
          }

        <div class="row end" style="margin-top: 1rem;">
          <button type="button" (click)="editing.set(null)">Cancel</button>
          <button class="primary" type="button" [disabled]="busy() || !edit.name || !edit.address"
                  (click)="saveEdit(t)">
            @if (busy()) { <span class="spinner"></span> } Save
          </button>
        </div>
      </skm-modal>
    }

    <!-- Server details ------------------------------------------------- -->
    @if (selected(); as t) {
      <skm-modal [title]="t.name" [wide]="true" (close)="selected.set(null)">
          @if (detailError(); as message) { <div class="notice error" style="margin-bottom: 1rem;">{{ message }}</div> }

          <div class="grid cols-2" style="margin-bottom: 1rem;">
            <div><span class="label small faint">Address</span><div class="mono">{{ t.address }}:{{ t.port }}</div></div>
            <div><span class="label small faint">Connector</span><div class="mono">{{ t.connector }}</div></div>
            <div><span class="label small faint">Health</span>
                 <div><span class="badge" [class]="healthClass(t)">{{ t.health }}</span>
                      <span class="small muted"> {{ t.health_message }}</span></div></div>
            <div><span class="label small faint">Sync state</span>
                 <div><span class="badge" [class]="driftClass(t)">{{ syncStateLabel(t.drift_state) }}</span></div></div>
          </div>

          <span class="label small faint">Pinned host key</span>
          <div class="pin" style="margin-bottom: 1.2rem;">
            {{ t.host_key_pin || 'not yet pinned — run a check' }}
          </div>

          <h3>Logins</h3>
          @if (principals().length === 0) {
            <p class="muted small">No logins on this server yet.</p>
          } @else {
            @for (p of principals(); track p.id) {
              <div class="principal-row">
                @if (editingPrincipal() === p.id) {
                  <input [(ngModel)]="principalEdit.username" [name]="'pu-' + p.id"
                         style="max-width: 140px;" />
                  <input [(ngModel)]="principalEdit.path" [name]="'pp-' + p.id"
                         placeholder="~/.ssh/authorized_keys" style="max-width: 220px;" />
                  <label class="checkbox" style="margin: 0;">
                    <input type="checkbox" [(ngModel)]="principalEdit.useSudo" [name]="'ps-' + p.id" />
                    <span>sudo</span>
                  </label>
                  <label class="checkbox" style="margin: 0;">
                    <input type="checkbox" [(ngModel)]="principalEdit.enabled" [name]="'pe-' + p.id" />
                    <span>enabled</span>
                  </label>
                  <span class="spacer"></span>
                  <button class="ghost sm" type="button" [disabled]="busyId() === p.id" (click)="editingPrincipal.set(null)">Cancel</button>
                  <button class="sm" type="button" [disabled]="busyId() === p.id" (click)="savePrincipal(t, p)">
                    @if (busyId() === p.id) { <span class="spinner"></span> } Save
                  </button>
                } @else {
                  <strong class="mono">{{ p.username }}</strong>
                  @if (p.use_sudo) { <span class="badge neutral">sudo</span> }
                  @if (!p.enabled) { <span class="badge neutral">disabled</span> }
                  <span class="small faint">{{ p.authorized_keys_path || '~/.ssh/authorized_keys' }}</span>
                  <span class="spacer"></span>
                  <button class="ghost sm" type="button" [disabled]="busyId() === p.id" (click)="showKeys(t, p)"
                          title="See the authorized_keys file SKM intends for this login">
                    @if (busyId() === p.id) { <span class="spinner"></span> } View keys
                  </button>
                  @if (auth.can('target.write')) {
                    <button class="ghost sm" type="button" (click)="startEditPrincipal(p)">Edit</button>
                    <button class="ghost sm" type="button" [disabled]="busyId() === p.id" (click)="removePrincipal(t, p)">
                      @if (busyId() === p.id) { <span class="spinner"></span> } Remove
                    </button>
                  }
                }
              </div>

              @if (keysFor() === p.id) {
                <div style="margin: 0 0 0.9rem 0.4rem;">
                  <p class="small faint" style="margin: 0 0 0.4rem;">
                    What SKM wants <code class="mono">{{ p.username }}</code>'s
                    <code>authorized_keys</code> to contain. This is the intended
                    state, not a read of the server.
                  </p>
                  <pre class="keys-preview">{{ keysText() || '(loading…)' }}</pre>
                  <button class="ghost sm" type="button" (click)="copyKeys()">Copy</button>
                </div>
              }
            }
          }

          @if (auth.can('target.write')) {
            <div class="row" style="margin-top: 0.8rem;">
              <input [(ngModel)]="newPrincipal" placeholder="username" style="max-width: 200px;" />
              <label class="checkbox" style="margin: 0;">
                <input type="checkbox" [(ngModel)]="newPrincipalSudo" /> <span>use sudo</span>
              </label>
              <button type="button" [disabled]="busy() || !newPrincipal" (click)="addPrincipal(t)">
                @if (busy()) { <span class="spinner"></span> } Add login
              </button>
            </div>
          }

          <h3 style="margin-top: 1.4rem;">Snapshots</h3>
          @if (snapshots().length === 0) {
            <p class="muted small">No snapshots yet. One is taken before every change.</p>
          } @else {
            <div class="table-wrap">
              <table>
                <thead><tr><th>Taken</th><th>Login</th><th>Keys</th><th>Checksum</th><th></th></tr></thead>
                <tbody>
                  @for (s of snapshots(); track s.id) {
                    <tr>
                      <td class="small">{{ s.taken_at | date:'MMM d, HH:mm:ss' }}</td>
                      <td class="mono small">{{ principalName(s.principal_id) }}</td>
                      <td>{{ s.key_count }}</td>
                      <td class="mono small truncate" style="max-width: 200px;">{{ s.checksum }}</td>
                      <td>
                        @if (auth.can('changeset.rollback')) {
                          <button class="danger sm" type="button" [disabled]="busyId() === s.id" (click)="rollback(s)">
                            @if (busyId() === s.id) { <span class="spinner"></span> } Roll back
                          </button>
                        }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }

          <h3 style="margin-top: 1.4rem;">Keys SKM did not deploy</h3>
          @if (discoveredKeys().length === 0) {
            <p class="muted small">None — everything on this server was put there by SKM.</p>
          } @else {
            <div class="table-wrap">
              <table>
                <thead><tr><th>Fingerprint</th><th>Login</th><th>First seen</th><th></th></tr></thead>
                <tbody>
                  @for (d of discoveredKeys(); track d.id) {
                    <tr>
                      <td class="mono small" style="font-size: 0.72rem;">{{ short(d.fingerprint_sha256) }}</td>
                      <td class="mono small">{{ d.username }}</td>
                      <td class="small faint">{{ d.first_seen_at | date:'MMM d, HH:mm' }}</td>
                      <td style="text-align: right;">
                        @if (auth.can('key.adopt')) {
                          <button class="sm" type="button" (click)="adoptDiscoveredKey(d)" [disabled]="busyId() !== null">
                            @if (busyId() === d.id) { <span class="spinner"></span> } Adopt
                          </button>
                        }
                        @if (auth.can('key.adopt')) {
                          <button class="ghost sm" type="button" (click)="ignoreDiscoveredKey(d)" [disabled]="busyId() !== null">
                            @if (busyId() === d.id) { <span class="spinner"></span> } Ignore
                          </button>
                        }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
          }

        <div class="row end" style="margin-top: 1.2rem;">
          @if (auth.can('target.write')) {
            <button type="button" (click)="selected.set(null); openEdit(t)">Edit server</button>
          }
          <button type="button" (click)="selected.set(null)">Close</button>
        </div>
      </skm-modal>
    }

    @if (needsStepUp()) {
      <skm-modal title="Verify your second factor" (close)="cancelRollbackStepUp()">
        <skm-stepup message="Rolling back a server's authorized_keys needs a second-factor code verified in the last few minutes."
                    (verified)="retryPendingRollback()"
                    (cancelled)="cancelRollbackStepUp()" />
      </skm-modal>
    }
  `,
})
export class ServerListPage implements OnInit {
  private readonly api = inject(Api);
  protected readonly auth = inject(Auth);
  protected readonly plural = plural;
  private readonly clipboard = inject(Clipboard);
  private readonly confirm = inject(Confirm);
  private readonly route = inject(ActivatedRoute);
  private readonly destroyRef = inject(DestroyRef);
  private readonly cdr = inject(ChangeDetectorRef);

  private readonly searchChanged = new Subject<void>();
  private listSub?: Subscription;

  protected readonly targets = signal<Target[]>([]);
  protected readonly pageSize = 25;
  protected readonly offset = signal(0);
  protected readonly total = signal(0);
  protected readonly credentials = signal<Credential[]>([]);
  protected readonly connectors = signal<string[]>(['linux']);
  protected readonly principals = signal<Principal[]>([]);
  protected readonly snapshots = signal<Snapshot[]>([]);
  protected readonly discoveredKeys = signal<DiscoveredKey[]>([]);

  protected readonly loading = signal(true);
  protected readonly busy = signal(false);
  protected readonly busyId = signal<string | null>(null);
  protected readonly probing = signal<string | null>(null);
  protected readonly error = signal<string | null>(null);
  protected readonly notice = signal<string | null>(null);
  protected readonly formError = signal<string | null>(null);
  protected readonly detailError = signal<string | null>(null);

  protected readonly creating = signal(false);
  protected readonly editing = signal<Target | null>(null);
  protected readonly selected = signal<Target | null>(null);
  protected readonly editingPrincipal = signal<string | null>(null);
  protected readonly needsStepUp = signal(false);
  private pendingRollback: Snapshot | null = null;
  /** Which login's rendered authorized_keys is expanded, and its content. */
  protected readonly keysFor = signal<string | null>(null);
  protected readonly keysText = signal<string>('');

  /** Connector settings, indexed by kind, as published by the server. */
  protected readonly connectorSettings = signal<Record<string, ConnectorSetting[]>>({});

  protected readonly search = signal('');
  protected readonly healthFilter = signal('');
  protected readonly hasFilters = computed(() => Boolean(this.search().trim() || this.healthFilter()));
  protected newPrincipal = '';
  protected newPrincipalSudo = false;

  protected draft = {
    name: '', connector: 'linux', address: '', port: 22,
    credentialId: null as string | null, tags: '', isCanary: false,
    config: {} as Record<string, unknown>,
    connectionSource: 'saved' as 'saved' | 'new',
    newConnUsername: '', newConnAuthType: 'password' as 'password' | 'key',
    newConnSecret: '',
    initialLogin: '', initialLoginSudo: false,
  };

  protected edit = {
    name: '', connector: 'linux', address: '', port: 22,
    credentialId: null as string | null, tags: '',
    enabled: true, isCanary: false, reconcileMode: 'report_only',
    clearHostKeyPin: false, config: {} as Record<string, unknown>,
  };

  protected principalEdit = { username: '', path: '', useSudo: false, enabled: true };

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
        const h = params.get('health') ?? '';
        this.healthFilter.set(['healthy', 'degraded', 'unreachable', 'unknown'].includes(h) ? h : '');
        this.offset.set(0);
        this.reload();
      });

    this.loadCredentials();
    if (this.auth.can('target.read')) {
      this.api.connectors().subscribe({
        next: (r) => {
          this.connectors.set(r.connectors.map((c: ConnectorInfo) => c.kind));
          const settings: Record<string, ConnectorSetting[]> = {};
          for (const c of r.connectors as ConnectorInfo[]) {
            if (c.settings?.length) settings[c.kind] = c.settings;
          }
          this.connectorSettings.set(settings);
        },
        error: (err: Error) => this.error.set(err.message),
      });
    }
  }

  protected onSearchChange(value: string): void {
    this.search.set(value);
    this.searchChanged.next();
  }

  protected onHealthChange(value: string): void {
    this.healthFilter.set(value);
    this.offset.set(0);
    this.reload();
  }

  protected clearFilters(): void {
    this.search.set('');
    this.healthFilter.set('');
    this.offset.set(0);
    this.reload();
  }

  protected onPageChange(nextOffset: number): void {
    this.offset.set(nextOffset);
    this.reload();
  }

  protected reload(): void {
    if (!this.auth.can('target.read')) {
      this.targets.set([]);
      this.total.set(0);
      this.loading.set(false);
      return;
    }
    this.listSub?.unsubscribe();
    this.loading.set(true);
    this.listSub = this.api.listTargets({
      q: this.search().trim() || undefined,
      health: this.healthFilter() || undefined,
      limit: this.pageSize,
      offset: this.offset(),
    }).subscribe({
      next: (r) => {
        this.targets.set(r.items);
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

  private loadCredentials(): void {
    if (!this.auth.can('credential.read')) return;
    this.api.listCredentials().subscribe({
      next: (r) => this.credentials.set(r.items),
      error: (err: Error) => this.error.set(err.message),
    });
  }

  /** settingsFor is what turns a connector's declared config into a form. */
  protected settingsFor(connector: string): ConnectorSetting[] {
    return this.connectorSettings()[connector] ?? [];
  }

  protected openCreate(): void {
    this.draft = {
      name: '', connector: 'linux', address: '', port: 22,
      credentialId: null, tags: '', isCanary: false, config: {},
      connectionSource: 'saved', newConnUsername: '', newConnAuthType: 'password',
      newConnSecret: '',
      initialLogin: '', initialLoginSudo: false,
    };
    this.formError.set(null);
    this.creating.set(true);
  }

  protected openEdit(t: Target): void {
    this.edit = {
      name: t.name,
      connector: t.connector,
      address: t.address,
      port: t.port,
      credentialId: t.credential_id ?? null,
      tags: (t.tags ?? []).join(', '),
      enabled: t.enabled,
      isCanary: t.is_canary,
      reconcileMode: t.reconcile_mode || 'report_only',
      clearHostKeyPin: false,
      config: { ...(t.config ?? {}) },
    };
    this.formError.set(null);
    this.editing.set(t);
  }

  protected saveEdit(t: Target): void {
    this.busy.set(true);
    this.formError.set(null);

    this.api.updateTarget(t.id, {
      name: this.edit.name,
      connector: this.edit.connector,
      kind: this.edit.connector,
      address: this.edit.address,
      port: Number(this.edit.port) || 22,
      // A null credential means "unbind"; the API needs that said explicitly,
      // because an absent field means "leave it alone".
      credential_id: this.edit.credentialId ?? undefined,
      clear_credential: this.edit.credentialId === null,
      tags: this.edit.tags.split(',').map((tag) => tag.trim()).filter(Boolean),
      enabled: this.edit.enabled,
      is_canary: this.edit.isCanary,
      reconcile_mode: this.edit.reconcileMode,
      config: this.prune(this.edit.config),
      clear_host_key_pin: this.edit.clearHostKeyPin,
    }).subscribe({
      next: (updated) => {
        this.busy.set(false);
        this.editing.set(null);
        this.notice.set(`Saved ${updated.name}.`);
        this.reload();
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.formError.set(err.message);
      },
    });
  }

  /**
   * prune drops empty settings so an untouched optional field is stored as
   * absent rather than as an empty string. The connectors treat "" as unset
   * anyway, but a config object full of empty keys is unreadable in the audit
   * log and in a backup.
   */
  private prune(config: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(config)) {
      if (value === '' || value === null || value === undefined || value === false) continue;
      out[key] = value;
    }
    return out;
  }

  protected async remove(t: Target): Promise<void> {
    if (!(await this.confirm.ask({
      title: `Delete ${t.name}?`,
      message: 'This removes SKM\'s record of the server, along with its logins and snapshots. Keys already installed on the host are NOT removed — if you meant to withdraw access, remove the logins first.',
      action: 'Delete',
      danger: true,
    }))) return;

    this.busyId.set(t.id);
    this.api.deleteTarget(t.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set(`Deleted ${t.name}. Any keys on the host were left in place.`);
        this.reload();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.error.set(err.message);
      },
    });
  }

  /**
   * showKeys renders the authorized_keys SKM intends for one login.
   *
   * It is desired state rather than a read of the host, which is the point: it
   * is the thing a deployment would write, so it can be checked before one runs
   * or handed to a configuration management tool that writes the file itself.
   */
  protected showKeys(t: Target, p: Principal): void {
    if (this.keysFor() === p.id) {
      this.keysFor.set(null);
      this.busyId.set(null);
      return;
    }

    this.keysText.set('');
    this.keysFor.set(p.id);
    this.busyId.set(p.id);
    this.api.authorizedKeys(t.id, p.username).subscribe({
      next: (text) => {
        this.busyId.set(null);
        this.keysText.set(text.trim() || '# nothing assigned to this login yet');
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.keysText.set(`# could not render: ${err.message}`);
      },
    });
  }

  protected copyKeys(): void {
    void this.clipboard.copy(this.keysText(), 'authorized_keys copied.');
  }

  protected copyText(text: string): void {
    void this.clipboard.copy(text, 'Inventory URL copied.');
  }

  protected pickConnFile(ev: Event): void {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = () => {
      this.draft.newConnSecret = String(reader.result ?? '');
      this.cdr.markForCheck();
    };
    reader.onerror = () => {
      this.formError.set(`Could not read ${file.name}.`);
      this.cdr.markForCheck();
    };
    reader.readAsText(file);
  }

  protected readonly ansibleUrl = this.api.inventoryUrl('ansible');
  protected readonly nornirUrl = this.api.inventoryUrl('nornir');
  protected readonly inventoryPreview = signal<string | null>(null);

  /** previewInventory shows the document the automation tool would fetch. */
  protected previewInventory(kind: 'ansible' | 'nornir'): void {
    this.inventoryPreview.set('loading…');
    const call = kind === 'ansible' ? this.api.ansibleInventory() : this.api.nornirInventory();
    call.subscribe({
      next: (doc) => this.inventoryPreview.set(JSON.stringify(doc, null, 2)),
      error: (err: Error) => this.inventoryPreview.set(`could not load: ${err.message}`),
    });
  }

  protected startEditPrincipal(p: Principal): void {
    this.principalEdit = {
      username: p.username,
      path: p.authorized_keys_path ?? '',
      useSudo: p.use_sudo,
      enabled: p.enabled,
    };
    this.editingPrincipal.set(p.id);
  }

  protected savePrincipal(t: Target, p: Principal): void {
    this.busyId.set(p.id);
    this.api.updatePrincipal(t.id, p.id, {
      username: this.principalEdit.username,
      authorized_keys_path: this.principalEdit.path,
      use_sudo: this.principalEdit.useSudo,
      enabled: this.principalEdit.enabled,
    }).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set('Login updated.');
        this.editingPrincipal.set(null);
        this.select(t);
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.detailError.set(err.message);
      },
    });
  }

  protected async removePrincipal(t: Target, p: Principal): Promise<void> {
    if (!(await this.confirm.ask({
      title: `Stop managing ${p.username} on ${t.name}?`,
      message: 'Keys already in that login\'s authorized_keys stay where they are.',
      action: 'Remove',
      danger: true,
    }))) return;

    this.busyId.set(p.id);
    this.detailError.set(null);
    this.api.deletePrincipal(t.id, p.id).subscribe({
      next: (r) => {
        this.busyId.set(null);
        this.notice.set(r.notice);
        this.select(t);
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.detailError.set(err.message);
      },
    });
  }

  protected create(): void {
    this.busy.set(true);
    this.formError.set(null);

    // If creating a new connection, do that first
    if (this.draft.connectionSource === 'new') {
      const connName = `${this.draft.name} (${this.draft.newConnUsername})`;
      const connKind = this.draft.newConnAuthType === 'password' ? 'ssh_password' : 'ssh_key';

      this.api.createCredential({
        name: connName,
        kind: connKind,
        username: this.draft.newConnUsername,
        secret: this.draft.newConnSecret,
      }).subscribe({
        next: (cred) => {
          this.draftCredentialId = cred.id;
          this.createTargetAfterConnection();
        },
        error: (err: Error) => {
          this.busy.set(false);
          this.formError.set(err.message);
        },
      });
    } else {
      this.createTargetAfterConnection();
    }
  }

  private draftCredentialId: string | null = null;

  private createTargetAfterConnection(): void {
    const credentialId = this.draft.connectionSource === 'new'
      ? this.draftCredentialId
      : this.draft.credentialId;

    this.api.createTarget({
      name: this.draft.name,
      kind: this.draft.connector,
      connector: this.draft.connector,
      address: this.draft.address,
      port: Number(this.draft.port) || 22,
      credential_id: credentialId ?? undefined,
      tags: this.draft.tags.split(',').map((t) => t.trim()).filter(Boolean),
      is_canary: this.draft.isCanary,
      config: this.prune(this.draft.config),
    }).subscribe({
      next: (t) => {
        const login = this.draft.initialLogin.trim();
        const finish = (msg: string, errMsg?: string) => {
          this.busy.set(false);
          this.creating.set(false);
          this.draftCredentialId = null;
          if (errMsg) this.error.set(errMsg);
          else this.notice.set(msg);
          this.loadCredentials();
          this.reload();
        };
        if (!login) {
          finish(`Added ${t.name}. Check it to pin its host key.`);
          return;
        }
        this.api.createPrincipal(t.id, {
          username: login,
          use_sudo: this.draft.initialLoginSudo,
        }).subscribe({
          next: () => finish(`Added ${t.name} with login ${login}. Check it to pin its host key.`),
          error: (err: Error) => finish('', `Added ${t.name}, but adding login "${login}" failed: ${err.message}`),
        });
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.formError.set(err.message);
        this.draftCredentialId = null;
      },
    });
  }

  protected probe(t: Target): void {
    this.probing.set(t.id);
    this.api.probeTarget(t.id).subscribe({
      next: (r) => {
        this.probing.set(null);
        this.notice.set(r.reachable
          ? `${t.name} is reachable.`
          : `${t.name} is unreachable: ${r.message ?? 'no detail'}`);
        this.reload();
      },
      error: (err: Error) => {
        this.probing.set(null);
        this.error.set(err.message);
      },
    });
  }

  protected select(t: Target): void {
    this.selected.set(t);
    this.detailError.set(null);
    this.principals.set([]);
    this.snapshots.set([]);
    this.discoveredKeys.set([]);

    this.api.listPrincipals(t.id).subscribe({
      next: (r) => this.principals.set(r.items),
      error: (err: Error) => this.detailError.set(err.message),
    });
    this.api.listSnapshots(t.id).subscribe({
      next: (r) => this.snapshots.set(r.items),
      error: (err: Error) => this.detailError.set(err.message),
    });
    this.api.listDiscovered({ target_id: t.id }).subscribe({
      next: (r) => this.discoveredKeys.set(r.items),
      error: (err: Error) => this.detailError.set(err.message),
    });
  }

  protected addPrincipal(t: Target): void {
    this.busy.set(true);
    this.detailError.set(null);
    this.api.createPrincipal(t.id, {
      username: this.newPrincipal,
      use_sudo: this.newPrincipalSudo,
    }).subscribe({
      next: () => {
        this.busy.set(false);
        this.notice.set('Login added.');
        this.newPrincipal = '';
        this.newPrincipalSudo = false;
        this.select(t);
      },
      error: (err: Error) => {
        this.busy.set(false);
        this.detailError.set(err.message);
      },
    });
  }

  protected async rollback(s: Snapshot): Promise<void> {
    if (!(await this.confirm.ask({
      title: 'Restore this server?',
      message: `Restore to its state at ${new Date(s.taken_at).toLocaleString()}?`,
      action: 'Roll back',
      danger: true,
    }))) return;

    this.executeRollback(s);
  }

  private executeRollback(s: Snapshot): void {
    this.busyId.set(s.id);
    this.detailError.set(null);
    this.api.rollback(s.id).subscribe({
      next: (r) => {
        this.busyId.set(null);
        this.pendingRollback = null;
        this.notice.set(`Rolled ${r.target_name}/${r.username} back to ${plural(r.key_count, 'key')}.`);
        this.selected.set(null);
        this.reload();
      },
      error: (err: Error) => {
        this.busyId.set(null);
        if (mfaRequired(err)) {
          this.pendingRollback = s;
          this.needsStepUp.set(true);
          return;
        }
        this.detailError.set(err.message);
      },
    });
  }

  protected retryPendingRollback(): void {
    this.needsStepUp.set(false);
    const pending = this.pendingRollback;
    if (pending) {
      this.executeRollback(pending);
    }
  }

  protected cancelRollbackStepUp(): void {
    this.needsStepUp.set(false);
    this.pendingRollback = null;
  }

  protected healthClass(t: Target): string {
    switch (t.health) {
      case 'healthy': return 'ok';
      case 'degraded': return 'warn';
      case 'unreachable': return 'danger';
      default: return 'neutral';
    }
  }

  protected driftClass(t: Target): string {
    switch (t.drift_state) {
      case 'in_sync': return 'ok';
      case 'drifted': return 'warn';
      case 'error': return 'danger';
      default: return 'neutral';
    }
  }

  protected syncStateLabel(state: string): string {
    switch (state) {
      case 'in_sync': return 'in sync';
      case 'drifted': return 'out of sync';
      case 'error': return 'error';
      default: return 'unknown';
    }
  }

  protected principalName(principalId?: string): string {
    if (!principalId) return '—';
    const principal = this.principals().find((p) => p.id === principalId);
    return principal?.username || principalId.substring(0, 8);
  }

  protected adoptDiscoveredKey(d: DiscoveredKey): void {
    this.confirm.prompt({
      title: 'Adopt this key',
      label: 'Name',
      initial: `adopted-${this.short(d.fingerprint_sha256)}`,
      action: 'Adopt',
    }).then((name) => {
      if (name === null) return;

      this.busyId.set(d.id);
      this.detailError.set(null);
      this.api.adoptKey(d.id, name || undefined).subscribe({
        next: () => {
          this.busyId.set(null);
          this.notice.set('Key adopted.');
          const t = this.selected();
          if (t) this.select(t);
        },
        error: (err: Error) => {
          this.busyId.set(null);
          this.detailError.set(err.message);
        },
      });
    });
  }

  protected ignoreDiscoveredKey(d: DiscoveredKey): void {
    this.busyId.set(d.id);
    this.detailError.set(null);
    this.api.ignoreDiscovered(d.id).subscribe({
      next: () => {
        this.busyId.set(null);
        this.notice.set('Key ignored.');
        const t = this.selected();
        if (t) this.select(t);
      },
      error: (err: Error) => {
        this.busyId.set(null);
        this.detailError.set(err.message);
      },
    });
  }

  protected short(fingerprint: string): string {
    return fingerprint.replace(/^SHA256:/, '').slice(0, 16);
  }

}
