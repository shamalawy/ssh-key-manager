import { signal } from '@angular/core';
import { provideZonelessChangeDetection } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of } from 'rxjs';
import { describe, expect, it, vi, afterEach } from 'vitest';

import { Api } from '../../core/api';
import { Auth } from '../../core/auth';
import { KeysPage } from './keys';

describe('KeysPage file import', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('populates importDraft and updates view reactively on FileReader load and error', () => {
    const apiMock = {
      keyAlgorithms: vi.fn().mockReturnValue(of({ algorithms: ['ed25519'] })),
      listKeys: vi.fn().mockReturnValue(of({ items: [], total: 0 })),
      listAssignments: vi.fn().mockReturnValue(of({ items: [], total: 0 })),
    };
    const authMock = {
      can: (perm: string) => perm === 'key.read' || perm === 'key.import',
      identity: signal(null),
    };

    let triggerError = false;
    class MockFileReader {
      result: string | ArrayBuffer | null = null;
      onload: (() => void) | null = null;
      onerror: (() => void) | null = null;
      readAsText(file: File): void {
        if (triggerError) {
          this.onerror?.();
          return;
        }
        this.result = `-----BEGIN OPENSSH PRIVATE KEY-----\n${file.name}\n-----END OPENSSH PRIVATE KEY-----\n`;
        this.onload?.();
      }
    }
    vi.stubGlobal('FileReader', MockFileReader);

    TestBed.configureTestingModule({
      imports: [KeysPage],
      providers: [
        provideZonelessChangeDetection(),
        provideRouter([]),
        { provide: Api, useValue: apiMock },
        { provide: Auth, useValue: authMock },
      ],
    });

    const fixture = TestBed.createComponent(KeysPage);
    fixture.detectChanges();

    const importOpenBtn = (
      Array.from(fixture.nativeElement.querySelectorAll('button')) as HTMLButtonElement[]
    ).find((b) => b.textContent?.trim() === 'Import key')!;
    importOpenBtn.click();
    fixture.detectChanges();

    const comp = fixture.componentInstance as unknown as {
      pickFile: (ev: Event) => void;
      importDraft: { name: string; privateKey: string };
      formError: () => string | null;
    };

    const file1 = new File(['key-bytes'], 'aws-prod.pem', { type: 'application/x-pem-file' });
    comp.pickFile({ target: { files: [file1] } } as unknown as Event);
    fixture.detectChanges();

    const submitBtn = (
      Array.from(fixture.nativeElement.querySelectorAll('skm-modal button.primary')) as HTMLButtonElement[]
    ).find((b) => b.textContent?.includes('Import'));
    expect(submitBtn).toBeDefined();
    expect(submitBtn?.disabled).toBe(false);
    expect(comp.importDraft.name).toBe('aws-prod');
    expect(comp.importDraft.privateKey).toContain('BEGIN OPENSSH PRIVATE KEY');

    // Picking a second file preserves an already-populated name.
    const file2 = new File(['other-bytes'], 'second.pem', { type: 'application/x-pem-file' });
    comp.pickFile({ target: { files: [file2] } } as unknown as Event);
    fixture.detectChanges();
    expect(comp.importDraft.name).toBe('aws-prod');
    expect(comp.importDraft.privateKey).toContain('second.pem');

    // FileReader error populates formError reactively inside modal.
    triggerError = true;
    const badFile = new File(['bad'], 'broken.pem', { type: 'application/x-pem-file' });
    comp.pickFile({ target: { files: [badFile] } } as unknown as Event);
    fixture.detectChanges();
    expect(comp.formError()).toContain('Could not read broken.pem');
  });
});
