import { Injectable, inject } from '@angular/core';

import { Toast } from './toast';

/**
 * Clipboard copies text (with an offscreen fallback for plain HTTP contexts)
 * and downloads text files, surfacing feedback through Toast.
 */
@Injectable({ providedIn: 'root' })
export class Clipboard {
  private readonly toast = inject(Toast);

  async copy(text: string, successMessage = 'Copied to clipboard.'): Promise<boolean> {
    if (!text) {
      this.toast.error('Nothing to copy.');
      return false;
    }
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
        this.toast.ok(successMessage);
        return true;
      }
    } catch {
      // Fall through to execCommand when Clipboard API is restricted (e.g. non-TLS origins).
    }

    const ok = this.legacyCopy(text);
    if (ok) {
      this.toast.ok(successMessage);
      return true;
    }
    this.toast.error('Copy failed. Select the text and copy manually.');
    return false;
  }

  downloadText(
    filename: string,
    content: string,
    mime = 'text/plain',
    successMessage = `Downloaded ${filename}.`,
  ): void {
    this.downloadBlob(filename, new Blob([content], { type: mime }), successMessage);
  }

  downloadBlob(
    filename: string,
    blob: Blob,
    successMessage = `Downloaded ${filename}.`,
  ): void {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (successMessage) {
      this.toast.ok(successMessage);
    }
  }

  private legacyCopy(text: string): boolean {
    if (typeof document === 'undefined') return false;
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.left = '-9999px';
    document.body.appendChild(area);
    area.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch {
      ok = false;
    }
    area.remove();
    return ok;
  }
}
