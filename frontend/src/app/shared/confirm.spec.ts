import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { describe, expect, it } from 'vitest';

import { Confirm, ConfirmHost } from './confirm';

describe('Confirm & ConfirmHost', () => {
  it('resolves ask() to true on confirm and false on cancel', async () => {
    TestBed.configureTestingModule({
      imports: [ConfirmHost],
      providers: [provideZonelessChangeDetection()],
    });

    const fixture = TestBed.createComponent(ConfirmHost);
    const confirm = TestBed.inject(Confirm);
    fixture.detectChanges();

    const p1 = confirm.ask({ title: 'Delete web-01?', action: 'Delete', danger: true });
    fixture.detectChanges();

    const buttons = Array.from(fixture.nativeElement.querySelectorAll('button')) as HTMLButtonElement[];
    const deleteBtn = buttons.find((b) => b.textContent?.includes('Delete'))!;
    expect(deleteBtn.classList.contains('danger')).toBe(true);
    deleteBtn.click();
    expect(await p1).toBe(true);

    const p2 = confirm.ask({ title: 'Delete web-02?' });
    fixture.detectChanges();
    const cancelBtn = (
      Array.from(fixture.nativeElement.querySelectorAll('button')) as HTMLButtonElement[]
    ).find((b) => b.textContent?.trim() === 'Cancel')!;
    cancelBtn.click();
    expect(await p2).toBe(false);
  });

  it('enables prompt submit reactively when typing and enforces minLength', async () => {
    TestBed.configureTestingModule({
      imports: [ConfirmHost],
      providers: [provideZonelessChangeDetection()],
    });

    const fixture = TestBed.createComponent(ConfirmHost);
    const confirm = TestBed.inject(Confirm);
    fixture.detectChanges();

    const pending = confirm.prompt({
      title: 'Reveal key',
      label: 'Reason',
      minLength: 4,
      action: 'Continue',
    });
    fixture.detectChanges();

    const input = fixture.nativeElement.querySelector('input[name="confirm-value"]') as HTMLInputElement;
    const submitBtn = (
      Array.from(fixture.nativeElement.querySelectorAll('button')) as HTMLButtonElement[]
    ).find((b) => b.textContent?.includes('Continue'))!;

    expect(submitBtn.disabled).toBe(true);

    input.value = 'abc';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    expect(submitBtn.disabled).toBe(true);

    input.value = 'incident-42';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    expect(submitBtn.disabled).toBe(false);

    submitBtn.click();
    expect(await pending).toBe('incident-42');
  });
});
