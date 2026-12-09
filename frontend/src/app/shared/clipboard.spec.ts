import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { describe, expect, it, vi, afterEach } from 'vitest';

import { Clipboard } from './clipboard';
import { Toast } from './toast';

describe('Clipboard', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('rejects empty text with an error toast', async () => {
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection()],
    });
    const clipboard = TestBed.inject(Clipboard);
    const toast = TestBed.inject(Toast);

    const ok = await clipboard.copy('');
    expect(ok).toBe(false);
    expect(toast.items().some((t) => t.tone === 'error' && t.message.includes('Nothing to copy'))).toBe(true);
  });

  it('copies via navigator.clipboard when available', async () => {
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection()],
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    const clipboard = TestBed.inject(Clipboard);
    const toast = TestBed.inject(Toast);

    const ok = await clipboard.copy('ssh-ed25519 AAAATEST', 'Key copied.');
    expect(ok).toBe(true);
    expect(writeText).toHaveBeenCalledWith('ssh-ed25519 AAAATEST');
    expect(toast.items().some((t) => t.tone === 'ok' && t.message === 'Key copied.')).toBe(true);
  });

  it('falls back to execCommand when navigator.clipboard rejects', async () => {
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection()],
    });
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: vi.fn().mockRejectedValue(new Error('not secure context')) },
    });
    const execMock = vi.fn().mockReturnValue(true);
    Object.defineProperty(document, 'execCommand', {
      configurable: true,
      value: execMock,
    });

    const clipboard = TestBed.inject(Clipboard);
    const toast = TestBed.inject(Toast);

    expect(await clipboard.copy('fallback-secret', 'Copied via fallback.')).toBe(true);
    expect(execMock).toHaveBeenCalledWith('copy');
    expect(toast.items().some((t) => t.tone === 'ok' && t.message === 'Copied via fallback.')).toBe(true);

    execMock.mockReturnValue(false);
    expect(await clipboard.copy('fallback-secret')).toBe(false);
    expect(toast.items().some((t) => t.tone === 'error')).toBe(true);
  });

  it('triggers anchor download in downloadText', () => {
    TestBed.configureTestingModule({
      providers: [provideZonelessChangeDetection()],
    });
    const createUrl = vi.fn().mockReturnValue('blob:test');
    const revokeUrl = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: createUrl });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: revokeUrl });

    const origCreateElement = document.createElement.bind(document);
    const clickSpy = vi.fn();
    vi.spyOn(document, 'createElement').mockImplementation((tag: string) => {
      const el = origCreateElement(tag);
      if (tag === 'a') {
        el.click = clickSpy;
      }
      return el;
    });

    const clipboard = TestBed.inject(Clipboard);
    const toast = TestBed.inject(Toast);
    clipboard.downloadText('id_ed25519.pem', 'PRIVATE KEY BODY');

    expect(createUrl).toHaveBeenCalledTimes(1);
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(toast.items().some((t) => t.message === 'Downloaded id_ed25519.pem.')).toBe(true);
  });
});
