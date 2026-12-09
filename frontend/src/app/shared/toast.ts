import { ChangeDetectionStrategy, Component, Injectable, inject, signal } from '@angular/core';

export type ToastTone = 'ok' | 'error' | 'info';

export interface ToastItem {
  id: number;
  message: string;
  tone: ToastTone;
}

/**
 * Toast shows brief non-blocking status messages in the bottom-right corner.
 *
 * Unlike inline <skm-error> banners, toasts survive scrolling and modals, so
 * clipboard confirmations and background actions always reach the operator.
 */
@Injectable({ providedIn: 'root' })
export class Toast {
  readonly items = signal<ToastItem[]>([]);
  private nextId = 1;
  private readonly timers = new Map<number, ReturnType<typeof setTimeout>>();

  show(message: string, tone: ToastTone = 'info', durationMs = 3500): number {
    const id = this.nextId++;
    this.items.update((list) => [...list.slice(-3), { id, message, tone }]);
    if (durationMs > 0) {
      const timer = setTimeout(() => this.dismiss(id), durationMs);
      this.timers.set(id, timer);
    }
    return id;
  }

  ok(message: string, durationMs = 3500): number {
    return this.show(message, 'ok', durationMs);
  }

  error(message: string, durationMs = 5000): number {
    return this.show(message, 'error', durationMs);
  }

  info(message: string, durationMs = 3500): number {
    return this.show(message, 'info', durationMs);
  }

  dismiss(id: number): void {
    const timer = this.timers.get(id);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(id);
    }
    this.items.update((list) => list.filter((item) => item.id !== id));
  }
}

/** ToastHost renders active toasts. Mounted once in the shell above modals. */
@Component({
  selector: 'skm-toast-host',
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .toasts {
      position: fixed;
      right: 1.25rem;
      bottom: 1.25rem;
      z-index: 60;
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
      max-width: min(26rem, calc(100vw - 2.5rem));
      pointer-events: none;
    }
    .toast {
      pointer-events: auto;
      display: flex;
      align-items: center;
      gap: 0.65rem;
      padding: 0.65rem 0.85rem;
      border-radius: var(--radius);
      border: 1px solid var(--border);
      background: var(--bg-overlay);
      color: var(--text);
      box-shadow: var(--shadow);
      font-size: 0.9rem;
      line-height: 1.4;
    }
    .toast.ok {
      border-color: var(--ok);
      background: color-mix(in srgb, var(--ok) 14%, var(--bg-overlay));
    }
    .toast.error {
      border-color: var(--danger);
      background: color-mix(in srgb, var(--danger) 14%, var(--bg-overlay));
    }
    .toast.info {
      border-color: var(--accent);
      background: color-mix(in srgb, var(--accent) 12%, var(--bg-overlay));
    }
    .toast .msg {
      flex: 1 1 auto;
      word-break: break-word;
    }
    .toast .close {
      background: none;
      border: none;
      padding: 0.15rem 0.35rem;
      color: var(--text-muted);
      cursor: pointer;
      line-height: 1;
      font-size: 1rem;
    }
    .toast .close:hover {
      color: var(--text);
    }
    @media (max-width: 720px) {
      .toasts {
        left: 1rem;
        right: 1rem;
        bottom: 1rem;
        max-width: none;
      }
    }
  `],
  template: `
    <div class="toasts" role="region" aria-label="Notifications" aria-live="polite">
      @for (item of toast.items(); track item.id) {
        <div class="toast" [class]="item.tone" [attr.role]="item.tone === 'error' ? 'alert' : 'status'">
          <span class="msg">{{ item.message }}</span>
          <button class="close" type="button" aria-label="Dismiss notification" (click)="toast.dismiss(item.id)">✕</button>
        </div>
      }
    </div>
  `,
})
export class ToastHost {
  protected readonly toast = inject(Toast);
}
