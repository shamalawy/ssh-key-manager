import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';

import { Auth } from '../../core/auth';

/**
 * SettingsPage frames everything that is not day-to-day key work: your own
 * account, other people's, backups, the job queue, the audit trail,
 * notifications, the API reference and the vault. Tabs the account cannot
 * use are not shown rather than shown disabled.
 */
@Component({
  selector: 'skm-settings',
  imports: [RouterLink, RouterLinkActive, RouterOutlet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h1>Settings</h1>
    <nav class="tabs" aria-label="Settings sections">
      @for (tab of tabs; track tab.path) {
        @if (canShow(tab)) {
          <a [routerLink]="tab.path" routerLinkActive="active">{{ tab.label }}</a>
        }
      }
    </nav>
    <router-outlet />
  `,
})
export class SettingsPage {
  protected readonly auth = inject(Auth);

  protected readonly tabs: { path: string; label: string; permissions?: string[] }[] = [
    { path: '/settings/account', label: 'Account' },
    { path: '/settings/users', label: 'Users & tokens', permissions: ['user.read', 'role.read', 'api_token.read'] },
    { path: '/settings/backups', label: 'Backups', permissions: ['backup.read'] },
    { path: '/settings/jobs', label: 'Jobs', permissions: ['job.read'] },
    { path: '/settings/audit', label: 'Audit trail', permissions: ['audit.read'] },
    { path: '/settings/notifications', label: 'Notifications', permissions: ['webhook.read'] },
    { path: '/settings/api', label: 'API' },
    { path: '/settings/vault', label: 'Vault', permissions: ['vault.status'] },
  ];

  protected canShow(tab: { permissions?: string[] }): boolean {
    if (!tab.permissions?.length) return true;
    return tab.permissions.some((p) => this.auth.can(p));
  }
}
