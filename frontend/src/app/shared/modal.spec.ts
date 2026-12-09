import { Component, provideZonelessChangeDetection, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { describe, expect, it } from 'vitest';

import { Modal, hasOpenModal } from './modal';

@Component({
  standalone: true,
  imports: [Modal],
  template: `
    @if (showFirst()) {
      <skm-modal title="First" (close)="firstClosed = firstClosed + 1; showFirst.set(false)">
        <button class="inner-btn" type="button">Inside</button>
      </skm-modal>
    }
    @if (showSecond()) {
      <skm-modal title="Second" (close)="secondClosed = secondClosed + 1; showSecond.set(false)">
        <button class="second-btn" type="button">Top</button>
      </skm-modal>
    }
  `,
})
class ModalHost {
  showFirst = signal(false);
  showSecond = signal(false);
  firstClosed = 0;
  secondClosed = 0;
}

describe('Modal', () => {
  it('closes on close button click, locks body scroll, and handles stacked Escape', () => {
    TestBed.configureTestingModule({
      imports: [ModalHost],
      providers: [provideZonelessChangeDetection()],
    });

    const fixture = TestBed.createComponent(ModalHost);
    const host = fixture.componentInstance;
    document.body.style.overflow = '';
    expect(hasOpenModal()).toBe(false);

    host.showFirst.set(true);
    fixture.detectChanges();
    expect(hasOpenModal()).toBe(true);
    expect(document.body.style.overflow).toBe('hidden');

    host.showSecond.set(true);
    fixture.detectChanges();

    // Escape closes only the topmost modal first.
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    fixture.detectChanges();
    expect(host.secondClosed).toBe(1);
    expect(host.firstClosed).toBe(0);
    expect(document.body.style.overflow).toBe('hidden');

    // Top-right X button closes the remaining modal and unlocks scroll.
    const closeBtn = fixture.nativeElement.querySelector('.modal-close') as HTMLButtonElement;
    closeBtn.click();
    fixture.detectChanges();
    expect(host.firstClosed).toBe(1);
    expect(hasOpenModal()).toBe(false);
    expect(document.body.style.overflow).toBe('');
  });

  it('does not close on backdrop click if mousedown originated inside dialog', () => {
    TestBed.configureTestingModule({
      imports: [ModalHost],
      providers: [provideZonelessChangeDetection()],
    });

    const fixture = TestBed.createComponent(ModalHost);
    const host = fixture.componentInstance;
    host.showFirst.set(true);
    fixture.detectChanges();

    const backdrop = fixture.nativeElement.querySelector('.modal-backdrop') as HTMLElement;
    const dialog = fixture.nativeElement.querySelector('.modal') as HTMLElement;

    // Drag starting inside dialog -> released on backdrop: must NOT close.
    dialog.dispatchEvent(new MouseEvent('mousedown', { bubbles: true }));
    backdrop.dispatchEvent(new MouseEvent('click', { bubbles: true }));
    fixture.detectChanges();
    expect(host.firstClosed).toBe(0);

    // Real backdrop click (mousedown + click on backdrop): DOES close.
    backdrop.dispatchEvent(new MouseEvent('mousedown', { bubbles: false }));
    backdrop.dispatchEvent(new MouseEvent('click', { bubbles: false }));
    fixture.detectChanges();
    expect(host.firstClosed).toBe(1);
  });
});
