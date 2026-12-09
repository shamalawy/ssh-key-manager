import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  HostListener,
  OnDestroy,
  computed,
  inject,
  signal,
} from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { filter } from 'rxjs/operators';

import { Auth } from '../core/auth';
import { ConfirmHost } from '../shared/confirm';
import { hasOpenModal, lockBodyScroll, unlockBodyScroll } from '../shared/modal';
import { ToastHost } from '../shared/toast';

type NavIcon = 'overview' | 'servers' | 'clients' | 'keys' | 'deploy' | 'rotation' | 'settings' | 'docs';

interface NavItem {
  path: string;
  label: string;
  icon: NavIcon;
  canShow?: (auth: Auth) => boolean;
}

/** Shell is the signed-in frame: navigation, identity, and the routed page. */
@Component({
  selector: 'skm-shell',
  imports: [RouterLink, RouterLinkActive, RouterOutlet, ConfirmHost, ToastHost],
  changeDetection: ChangeDetectionStrategy.OnPush,
  styleUrl: './shell.scss',
  template: `
    <div class="shell">
      <header class="mobile-bar">
        <a class="mobile-brand" routerLink="/overview" (click)="closeMenu()">
          <span class="mark">SKM</span>
          <span class="mobile-sub">SSH Key Manager</span>
        </a>
        <button class="ghost sm menu-btn" type="button"
                [attr.aria-expanded]="menuOpen()"
                aria-controls="skm-sidebar"
                aria-label="Toggle navigation menu"
                (click)="toggleMenu()">
          @if (menuOpen()) {
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                 stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M18 6 6 18" />
              <path d="m6 6 12 12" />
            </svg>
          } @else {
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                 stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M4 6h16" />
              <path d="M4 12h16" />
              <path d="M4 18h16" />
            </svg>
          }
        </button>
      </header>

      @if (menuOpen()) {
        <div class="drawer-backdrop" aria-hidden="true" (click)="closeMenu()"></div>
      }

      <nav id="skm-sidebar" class="sidebar" [class.open]="menuOpen()" aria-label="Primary navigation">
        <div class="brand">
          <div class="brand-text">
            <span class="mark">SKM</span>
            <span class="brand-sub">SSH Key Manager</span>
          </div>
          <button class="ghost sm drawer-close" type="button" aria-label="Close navigation menu" (click)="closeMenu()">✕</button>
        </div>

        <ul class="nav">
          @for (item of visibleNavigation(); track item.path) {
            <li>
              <a [routerLink]="item.path" routerLinkActive="active" (click)="closeMenu()">
                @switch (item.icon) {
                  @case ('overview') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <rect x="3" y="3" width="7" height="7" rx="1" />
                      <rect x="14" y="3" width="7" height="7" rx="1" />
                      <rect x="3" y="14" width="7" height="7" rx="1" />
                      <rect x="14" y="14" width="7" height="7" rx="1" />
                    </svg>
                  }
                  @case ('servers') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <rect x="3" y="4" width="18" height="6" rx="1.5" />
                      <rect x="3" y="14" width="18" height="6" rx="1.5" />
                      <path d="M7 7h.01" />
                      <path d="M7 17h.01" />
                    </svg>
                  }
                  @case ('clients') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <rect x="3" y="4" width="18" height="12" rx="2" />
                      <path d="M8 20h8" />
                      <path d="M12 16v4" />
                    </svg>
                  }
                  @case ('keys') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <circle cx="7.5" cy="15.5" r="4.5" />
                      <path d="m11 12 9-9" />
                      <path d="m17 6 3 3" />
                      <path d="m14.5 8.5 2.5 2.5" />
                    </svg>
                  }
                  @case ('deploy') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <path d="M12 3v12" />
                      <path d="m7 8 5-5 5 5" />
                      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
                    </svg>
                  }
                  @case ('rotation') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <path d="M21 12a9 9 0 0 0-15.5-6.3L3 8" />
                      <path d="M3 3v5h5" />
                      <path d="M3 12a9 9 0 0 0 15.5 6.3L21 16" />
                      <path d="M16 16h5v5" />
                    </svg>
                  }
                  @case ('settings') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <path d="M4 6h16" />
                      <path d="M4 12h16" />
                      <path d="M4 18h16" />
                      <circle cx="9" cy="6" r="2" fill="var(--bg-raised)" />
                      <circle cx="15" cy="12" r="2" fill="var(--bg-raised)" />
                      <circle cx="10" cy="18" r="2" fill="var(--bg-raised)" />
                    </svg>
                  }
                  @case ('docs') {
                    <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"
                         stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z" />
                      <path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z" />
                    </svg>
                  }
                }
                <span>{{ item.label }}</span>
              </a>
            </li>
          }
        </ul>

        <div class="identity">
          @if (auth.identity(); as me) {
            <div class="who">
              <div class="name">{{ me.user.username }}</div>
              <div class="roles small faint">{{ me.roles.join(', ') || 'no roles' }}</div>
            </div>
            @if (!me.user.totp_enrolled) {
              <a class="mfa-warn small" routerLink="/settings/account" (click)="closeMenu()">Second factor not enrolled</a>
            }
            <button class="ghost sm" type="button" (click)="closeMenu(); auth.logout()">Sign out</button>
          }
        </div>
      </nav>

      <main class="content">
        <router-outlet />
      </main>
      <skm-confirm-host />
      <skm-toast-host />
    </div>
  `,
})
export class Shell implements OnDestroy {
  protected readonly auth = inject(Auth);
  private readonly router = inject(Router);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly menuOpen = signal(false);
  private scrollLocked = false;

  private readonly navigation: NavItem[] = [
    { path: '/overview', label: 'Overview', icon: 'overview' },
    {
      path: '/servers',
      label: 'Servers',
      icon: 'servers',
      canShow: (a) => a.can('target.read') || a.can('credential.read'),
    },
    {
      path: '/clients',
      label: 'Clients',
      icon: 'clients',
      canShow: (a) => a.can('key.read'),
    },
    {
      path: '/keys',
      label: 'Keys',
      icon: 'keys',
      canShow: (a) => a.can('key.read'),
    },
    {
      path: '/deploy',
      label: 'Deploy',
      icon: 'deploy',
      canShow: (a) => (a.can('key.read') && a.can('target.read')) || a.can('deploy.execute') || a.can('deploy.dry_run'),
    },
    {
      path: '/rotation',
      label: 'Rotation',
      icon: 'rotation',
      canShow: (a) => a.can('rotation.read'),
    },
    { path: '/settings', label: 'Settings', icon: 'settings' },
    { path: '/docs', label: 'Docs', icon: 'docs' },
  ];

  protected readonly visibleNavigation = computed(() =>
    this.navigation.filter((item) => !item.canShow || item.canShow(this.auth)),
  );

  constructor() {
    this.router.events
      .pipe(
        filter((ev): ev is NavigationEnd => ev instanceof NavigationEnd),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(() => this.closeMenu());
  }

  ngOnDestroy(): void {
    if (this.scrollLocked) {
      unlockBodyScroll();
      this.scrollLocked = false;
    }
  }

  protected toggleMenu(): void {
    if (this.menuOpen()) {
      this.closeMenu();
    } else {
      this.menuOpen.set(true);
      if (!this.scrollLocked) {
        lockBodyScroll();
        this.scrollLocked = true;
      }
    }
  }

  protected closeMenu(): void {
    if (this.menuOpen()) {
      this.menuOpen.set(false);
    }
    if (this.scrollLocked) {
      unlockBodyScroll();
      this.scrollLocked = false;
    }
  }

  @HostListener('document:keydown.escape')
  protected onEscape(): void {
    if (this.menuOpen() && !hasOpenModal()) {
      this.closeMenu();
    }
  }

  @HostListener('window:resize')
  protected onResize(): void {
    if (typeof window !== 'undefined' && window.innerWidth > 820 && this.menuOpen()) {
      this.closeMenu();
    }
  }
}
