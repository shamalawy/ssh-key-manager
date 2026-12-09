import { HttpClient, HttpErrorResponse, provideHttpClient, withInterceptors } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { EnvironmentInjector, provideZonelessChangeDetection, runInInjectionContext } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { Router, UrlTree, provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { describe, expect, it, vi, beforeEach } from 'vitest';

import { Api } from './api';
import { Auth, authGuard, authInterceptor, passwordGuard } from './auth';
import type { Identity } from './models';

function sampleIdentity(overrides: Partial<Identity['user']> = {}): Identity {
  return {
    user: {
      id: 'u1',
      username: 'alice',
      email: 'alice@example.com',
      display_name: 'Alice',
      active: true,
      must_change_password: false,
      totp_enrolled: false,
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
      ...overrides,
    },
    roles: ['engineer'],
    permissions: ['key.read', 'key.write'],
    scopes: [],
    mfa_verified: false,
    is_admin: false,
  };
}

describe('Auth & guards', () => {
  let apiMock: {
    login: ReturnType<typeof vi.fn>;
    logout: ReturnType<typeof vi.fn>;
    me: ReturnType<typeof vi.fn>;
  };

  beforeEach(() => {
    apiMock = {
      login: vi.fn(),
      logout: vi.fn().mockReturnValue(of({})),
      me: vi.fn(),
    };
  });

  it('restores identity via HttpOnly cookie, clears legacy token, and normalizes null arrays', async () => {
    localStorage.setItem('skm.token', 'stale-token');
    apiMock.me.mockReturnValue(
      of({
        user: sampleIdentity().user,
        roles: null,
        permissions: null,
        scopes: null,
        mfa_verified: false,
      }),
    );

    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([{ path: 'login', children: [] }, { path: 'change-password', children: [] }]),
        { provide: Api, useValue: apiMock },
      ],
    });

    const auth = TestBed.inject(Auth);
    await auth.restore();

    expect(localStorage.getItem('skm.token')).toBeNull();
    expect(auth.isAuthenticated()).toBe(true);
    expect(auth.roles()).toEqual([]);
    expect(auth.can('key.read')).toBe(false);

    apiMock.me.mockReturnValue(throwError(() => new Error('unauthenticated')));
    await auth.restore();
    expect(auth.isAuthenticated()).toBe(false);
    expect(auth.loading()).toBe(false);
  });

  it('sets identity on login without touching localStorage and evaluates can()', () => {
    const id = sampleIdentity();
    apiMock.login.mockReturnValue(
      of({
        token: 'cookie-only',
        expires_at: '2026-01-02T00:00:00Z',
        ...id,
      }),
    );

    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([{ path: 'login', children: [] }, { path: 'change-password', children: [] }]),
        { provide: Api, useValue: apiMock },
      ],
    });

    const auth = TestBed.inject(Auth);
    let completed = false;
    auth.login('alice', 'SecretPassword123').subscribe(() => (completed = true));

    expect(completed).toBe(true);
    expect(localStorage.getItem('skm.token')).toBeNull();
    expect(auth.username()).toBe('alice');
    expect(auth.can('key.write')).toBe(true);
    expect(auth.can('vault.rotate_kek')).toBe(false);
  });

  it('enforces authGuard and passwordGuard redirects', () => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([{ path: 'login', children: [] }, { path: 'change-password', children: [] }]),
        { provide: Api, useValue: apiMock },
      ],
    });

    const auth = TestBed.inject(Auth);
    const router = TestBed.inject(Router);
    const injector = TestBed.inject(EnvironmentInjector);

    const guard1 = runInInjectionContext(injector, () => authGuard({} as never, {} as never));
    expect(guard1 instanceof UrlTree && router.serializeUrl(guard1)).toBe('/login');

    auth.identity.set(sampleIdentity({ must_change_password: true }));
    const guard2 = runInInjectionContext(injector, () => authGuard({} as never, {} as never));
    expect(guard2).toBe(true);

    const pw1 = runInInjectionContext(injector, () => passwordGuard({} as never, {} as never));
    expect(pw1 instanceof UrlTree && router.serializeUrl(pw1)).toBe('/change-password');

    auth.identity.set(sampleIdentity({ must_change_password: false }));
    const pw2 = runInInjectionContext(injector, () => passwordGuard({} as never, {} as never));
    expect(pw2).toBe(true);
  });

  it('expires authenticated session on 401 except for login / mfa prompts', async () => {
    TestBed.configureTestingModule({
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([{ path: 'login', children: [] }]),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        { provide: Api, useValue: apiMock },
      ],
    });

    const auth = TestBed.inject(Auth);
    const http = TestBed.inject(HttpClient);
    const ctrl = TestBed.inject(HttpTestingController);
    const expireSpy = vi.spyOn(auth, 'expireSession');

    auth.identity.set(sampleIdentity());

    http.post('/api/v1/auth/login', {}).subscribe({ error: () => {} });
    ctrl.expectOne('/api/v1/auth/login').flush({ code: 'invalid_credentials' }, { status: 401, statusText: 'Unauthorized' });
    expect(expireSpy).not.toHaveBeenCalled();

    http.get('/api/v1/keys').subscribe({ error: () => {} });
    ctrl.expectOne('/api/v1/keys').flush({ code: 'token_revoked' }, { status: 401, statusText: 'Unauthorized' });
    expect(expireSpy).toHaveBeenCalledTimes(1);
    await new Promise((r) => setTimeout(r, 0));

    ctrl.verify();
  });
});
