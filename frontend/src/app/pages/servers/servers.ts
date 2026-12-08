import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';

import { Auth } from '../../core/auth';

/**
 * ServersPage frames everything about the fleet: the machines themselves,
 * the saved connections SKM uses to reach them, and how healthy they are.
 * Each tab is its own routed component so a link can land on one directly.
 */
@Component({
  selector: 'skm-servers',
  imports: [RouterLink, RouterLinkActive, RouterOutlet],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h1>Servers</h1>
    <nav class="tabs" aria-label="Servers sections">
      @for (tab of tabs; track tab.path) {
        @if (canShow(tab)) {
          <a [routerLink]="tab.path" routerLinkActive="active" [routerLinkActiveOptions]="{ exact: !!tab.exact }">{{ tab.label }}</a>
        }
      }
    </nav>
    <router-outlet />
  `,
})
export class ServersPage {
  protected readonly auth = inject(Auth);

  protected readonly tabs: { path: string; label: string; exact?: boolean; permissions: string[] }[] = [
    { path: '/servers', label: 'Servers', exact: true, permissions: ['target.read'] },
    { path: '/servers/connections', label: 'Connections', permissions: ['credential.read'] },
    { path: '/servers/health', label: 'Fleet health', permissions: ['target.read'] },
  ];

  protected canShow(tab: { permissions: string[] }): boolean {
    return tab.permissions.some((p) => this.auth.can(p));
  }
}
