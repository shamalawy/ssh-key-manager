import { Injectable, computed, inject, signal } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { catchError, tap } from 'rxjs/operators';
import { Observable, throwError } from 'rxjs';

import { Api } from './api';
import type { Identity, LoginResponse } from './models';

/** Legacy localStorage key removed when switching strictly to HttpOnly cookies. */
const LEGACY_TOKEN_KEY = 'skm.token';

function clearLegacyToken(): void {
  try {
    localStorage.removeItem(LEGACY_TOKEN_KEY);
  } catch {
    // Ignore storage access errors in locked-down browser contexts.
  }
}

/**
 * Auth holds the signed-in identity.
 *
 * Authentication relies exclusively on the HttpOnly session cookie managed by
 * the server (`skm_session`). No token is written to or read from Web Storage.
 */
@Injectable({ providedIn: 'root' })
export class Auth {
  private readonly api = inject(Api);
  private readonly router = inject(Router);

  readonly identity = signal<Identity | null>(null);
  readonly loading = signal(false);

  readonly isAuthenticated = computed(() => this.identity() !== null);
  readonly username = computed(() => this.identity()?.user.username ?? '');
  readonly roles = computed(() => this.identity()?.roles ?? []);
  readonly mfaVerified = computed(() => this.identity()?.mfa_verified ?? false);
  readonly totpEnrolled = computed(() => this.identity()?.user.totp_enrolled ?? false);

  /** can reports whether the signed-in user holds a permission. */
  can(permission: string): boolean {
    return this.identity()?.permissions?.includes(permission) ?? false;
  }

  login(username: string, password: string, totpCode?: string): Observable<LoginResponse> {
    return this.api.login(username, password, totpCode).pipe(
      tap((res) => {
        clearLegacyToken();
        this.identity.set({
          user: res.user,
          roles: res.roles ?? [],
          permissions: res.permissions ?? [],
          scopes: res.scopes ?? [],
          mfa_verified: res.mfa_verified,
          is_admin: res.is_admin,
        });
      }),
    );
  }

  logout(): void {
    this.api.logout().subscribe({
      complete: () => this.clear(),
      error: () => this.clear(),
    });
  }

  /**
   * restore re-establishes the session on page load via the HttpOnly cookie.
   *
   * It resolves rather than rejects on failure: an absent or stale cookie
   * leaves the user unauthenticated so the route guard lands them on `/login`.
   */
  restore(): Promise<void> {
    clearLegacyToken();
    this.loading.set(true);
    return new Promise((resolve) => {
      this.api.me().subscribe({
        next: (identity) => {
          this.identity.set(normalise(identity));
          this.loading.set(false);
          resolve();
        },
        error: () => {
          this.identity.set(null);
          this.loading.set(false);
          resolve();
        },
      });
    });
  }

  /**
   * reload re-reads the identity and resolves when it is in place — after a
   * password change, the guard must see the cleared flag before navigating.
   * A failed read clears the session rather than rejecting.
   */
  reload(): Promise<void> {
    return new Promise((resolve) => {
      this.api.me().subscribe({
        next: (identity) => {
          this.identity.set(normalise(identity));
          resolve();
        },
        error: () => {
          this.clear();
          resolve();
        },
      });
    });
  }

  /** refresh re-reads the identity, picking up a step-up or a new enrolment. */
  refresh(): void {
    this.api.me().subscribe({
      next: (identity) => this.identity.set(normalise(identity)),
    });
  }

  /**
   * expireSession clears client state and routes to `/login` when an
   * authenticated API call returns 401 (expired or revoked session).
   */
  expireSession(): void {
    if (!this.isAuthenticated()) {
      return;
    }
    this.clear();
  }

  private clear(): void {
    clearLegacyToken();
    this.identity.set(null);
    if (this.router.url !== '/login') {
      void this.router.navigate(['/login']);
    }
  }
}

/** normalise smooths over shape differences from /auth/me. */
function normalise(identity: Identity): Identity {
  return {
    ...identity,
    roles: identity.roles ?? [],
    permissions: identity.permissions ?? [],
    scopes: identity.scopes ?? [],
  };
}

/** authGuard keeps unauthenticated visitors on the sign-in page. */
export const authGuard: CanActivateFn = () => {
  const auth = inject(Auth);
  const router = inject(Router);

  if (auth.isAuthenticated()) {
    return true;
  }
  return router.createUrlTree(['/login']);
};

/**
 * passwordGuard sends an account that must change its password to the page
 * that does that, and nowhere else. The server enforces the same rule on the
 * API, so this is about not showing a wall of 403s rather than about security.
 */
export const passwordGuard: CanActivateFn = () => {
  const auth = inject(Auth);
  const router = inject(Router);

  if (auth.identity()?.user.must_change_password) {
    return router.createUrlTree(['/change-password']);
  }
  return true;
};

/**
 * authInterceptor redirects expired/revoked sessions to `/login` on 401
 * responses while leaving wrong-password and MFA prompts to the caller.
 */
export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const auth = inject(Auth);
  return next(req).pipe(
    catchError((err: unknown) => {
      if (err instanceof HttpErrorResponse && err.status === 401 && req.url.startsWith('/api/')) {
        const code = (err.error as { code?: string } | null)?.code;
        const isLogin = req.url === '/api/v1/auth/login';
        if (!isLogin && code !== 'invalid_credentials' && code !== 'mfa_required') {
          auth.expireSession();
        }
      }
      return throwError(() => err);
    }),
  );
};
