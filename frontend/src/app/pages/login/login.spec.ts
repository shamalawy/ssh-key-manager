import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { By } from '@angular/platform-browser';
import { Router, provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { describe, expect, it, vi, beforeEach } from 'vitest';

import { Auth } from '../../core/auth';
import { Login } from './login';

describe('Login page', () => {
  let authMock: { login: ReturnType<typeof vi.fn> };

  beforeEach(() => {
    authMock = { login: vi.fn() };
  });

  it('reveals 2FA prompt on mfa_required and accepts a recovery code', async () => {
    authMock.login
      .mockReturnValueOnce(throwError(() => ({ code: 'mfa_required', message: 'MFA required', status: 401 })))
      .mockReturnValueOnce(of({ token: 'ok', expires_at: '2026-01-02T00:00:00Z' }));

    TestBed.configureTestingModule({
      imports: [Login],
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([{ path: 'overview', children: [] }]),
        { provide: Auth, useValue: authMock },
      ],
    });

    const fixture = TestBed.createComponent(Login);
    const router = TestBed.inject(Router);
    const navSpy = vi.spyOn(router, 'navigate').mockResolvedValue(true);
    fixture.detectChanges();
    await fixture.whenStable();

    const userInput = fixture.nativeElement.querySelector('input[name="username"]') as HTMLInputElement;
    const passInput = fixture.nativeElement.querySelector('input[name="password"]') as HTMLInputElement;
    const formDe = fixture.debugElement.query(By.css('form'));

    userInput.value = 'alice';
    userInput.dispatchEvent(new Event('input'));
    passInput.value = 'Password12345';
    passInput.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    formDe.triggerEventHandler('ngSubmit', {});
    fixture.detectChanges();
    await fixture.whenStable();

    const totpInput = fixture.nativeElement.querySelector('input[name="totp"]') as HTMLInputElement;
    expect(totpInput).not.toBeNull();
    expect(fixture.nativeElement.textContent).not.toContain('MFA required');

    // Accepts 11-character recovery code format (xxxxx-xxxxx)
    totpInput.value = ' abcde-12345 ';
    totpInput.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    const submitBtn = fixture.nativeElement.querySelector('button[type="submit"]') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(false);

    formDe.triggerEventHandler('ngSubmit', {});
    fixture.detectChanges();

    expect(authMock.login).toHaveBeenLastCalledWith('alice', 'Password12345', 'abcde-12345');
    expect(navSpy).toHaveBeenCalledWith(['/overview']);
  });

  it('shows the server error message when a submitted TOTP code is wrong', async () => {
    authMock.login
      .mockReturnValueOnce(throwError(() => ({ code: 'mfa_required', message: 'MFA required', status: 401 })))
      .mockReturnValueOnce(throwError(() => ({ code: 'mfa_required', message: 'Invalid verification code.', status: 401 })));

    TestBed.configureTestingModule({
      imports: [Login],
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([]),
        { provide: Auth, useValue: authMock },
      ],
    });

    const fixture = TestBed.createComponent(Login);
    fixture.detectChanges();
    await fixture.whenStable();

    const userInput = fixture.nativeElement.querySelector('input[name="username"]') as HTMLInputElement;
    const passInput = fixture.nativeElement.querySelector('input[name="password"]') as HTMLInputElement;
    const formDe = fixture.debugElement.query(By.css('form'));

    userInput.value = 'alice';
    userInput.dispatchEvent(new Event('input'));
    passInput.value = 'Password12345';
    passInput.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    formDe.triggerEventHandler('ngSubmit', {});
    fixture.detectChanges();
    await fixture.whenStable();

    const totpInput = fixture.nativeElement.querySelector('input[name="totp"]') as HTMLInputElement;
    totpInput.value = '000000';
    totpInput.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    formDe.triggerEventHandler('ngSubmit', {});
    fixture.detectChanges();

    expect(fixture.nativeElement.querySelector('.notice.error')?.textContent).toContain('Invalid verification code.');
  });
});
