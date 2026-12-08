import {
  AfterViewInit,
  ChangeDetectionStrategy,
  Component,
  ElementRef,
  HostListener,
  OnDestroy,
  OnInit,
  input,
  output,
  viewChild,
} from '@angular/core';

/**
 * open is the stack of modals currently on screen, newest last. Escape and Tab
 * trapping apply only to the top one, so a confirm dialog over an edit form
 * takes keyboard input while the form underneath stays put.
 */
const open: Modal[] = [];

let nextModalId = 0;
let bodyScrollLocks = 0;
let savedBodyOverflow = '';

/**
 * lockBodyScroll increments the ref-counted body scroll lock used by modals and
 * the mobile navigation drawer.
 */
export function lockBodyScroll(): void {
  if (typeof document === 'undefined') return;
  if (bodyScrollLocks === 0) {
    savedBodyOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
  }
  bodyScrollLocks++;
}

/** unlockBodyScroll releases one lock acquired by lockBodyScroll. */
export function unlockBodyScroll(): void {
  if (typeof document === 'undefined' || bodyScrollLocks === 0) return;
  bodyScrollLocks--;
  if (bodyScrollLocks === 0) {
    document.body.style.overflow = savedBodyOverflow;
    savedBodyOverflow = '';
  }
}

/** hasOpenModal reports whether any Modal dialog is currently mounted. */
export function hasOpenModal(): boolean {
  return open.length > 0;
}

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'area[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  'summary',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

/**
 * Modal is the one dialog frame every page uses.
 *
 * It owns the backdrop, top-right close button, Escape key, focus trap and
 * restoration, body scroll lock, and mousedown-originated outside-click
 * dismissal, so a page only says what goes inside:
 *
 *   @if (editing()) {
 *     <skm-modal title="Edit target" (close)="editing.set(false)">
 *       …form…
 *     </skm-modal>
 *   }
 */
@Component({
  selector: 'skm-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="modal-backdrop"
         (mousedown)="onBackdropMouseDown($event)"
         (click)="onBackdropClick($event)">
      <div #dialog class="modal" [class.wide]="wide()" role="dialog" aria-modal="true"
           tabindex="-1"
           [attr.aria-labelledby]="title() ? titleId : null"
           [attr.aria-label]="title() ? null : 'Dialog'">
        <div class="modal-header">
          @if (title()) { <h2 [id]="titleId">{{ title() }}</h2> }
          <button class="ghost sm modal-close" type="button" aria-label="Close dialog" (click)="close.emit()">✕</button>
        </div>
        <ng-content />
      </div>
    </div>
  `,
})
export class Modal implements OnInit, AfterViewInit, OnDestroy {
  readonly title = input('');
  readonly wide = input(false);
  readonly close = output<void>();

  protected readonly titleId = `skm-modal-title-${++nextModalId}`;
  private readonly dialog = viewChild<ElementRef<HTMLElement>>('dialog');

  private previouslyFocused: HTMLElement | null = null;
  private backdropMouseDown = false;
  private focusTimer?: ReturnType<typeof setTimeout>;

  ngOnInit(): void {
    if (typeof document !== 'undefined' && document.activeElement instanceof HTMLElement) {
      this.previouslyFocused = document.activeElement;
    }
    open.push(this);
    lockBodyScroll();
  }

  ngAfterViewInit(): void {
    this.focusTimer = setTimeout(() => this.focusInitial());
  }

  ngOnDestroy(): void {
    if (this.focusTimer !== undefined) {
      clearTimeout(this.focusTimer);
    }
    const i = open.lastIndexOf(this);
    if (i >= 0) open.splice(i, 1);
    unlockBodyScroll();

    if (this.previouslyFocused?.isConnected) {
      this.previouslyFocused.focus();
    }
  }

  protected onBackdropMouseDown(ev: MouseEvent): void {
    this.backdropMouseDown = ev.target === ev.currentTarget;
  }

  protected onBackdropClick(ev: MouseEvent): void {
    const shouldClose = this.backdropMouseDown && ev.target === ev.currentTarget;
    this.backdropMouseDown = false;
    if (shouldClose) {
      this.close.emit();
    }
  }

  @HostListener('document:keydown', ['$event'])
  protected onKeyDown(ev: KeyboardEvent): void {
    if (open[open.length - 1] !== this) return;

    if (ev.key === 'Escape') {
      ev.preventDefault();
      this.close.emit();
      return;
    }

    if (ev.key !== 'Tab') return;

    const dialogEl = this.dialog()?.nativeElement;
    if (!dialogEl) return;

    const focusables = this.focusableElements(dialogEl);
    if (focusables.length === 0) {
      ev.preventDefault();
      dialogEl.focus();
      return;
    }

    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null;
    const inside = active ? dialogEl.contains(active) : false;

    if (ev.shiftKey) {
      if (!inside || active === first || active === dialogEl) {
        ev.preventDefault();
        last.focus();
      }
    } else if (!inside || active === last) {
      ev.preventDefault();
      first.focus();
    }
  }

  private focusInitial(): void {
    if (open[open.length - 1] !== this) return;
    const dialogEl = this.dialog()?.nativeElement;
    if (!dialogEl) return;

    const active = typeof document !== 'undefined' ? document.activeElement : null;
    if (active && dialogEl.contains(active) && active !== dialogEl) {
      return;
    }

    const focusables = this.focusableElements(dialogEl);
    const auto = focusables.find((el) => el.hasAttribute('autofocus'));
    const formControl = focusables.find((el) =>
      el.matches('input:not([type="hidden"]):not([disabled]), select:not([disabled]), textarea:not([disabled])'));
    const bodyTarget = focusables.find((el) => !el.classList.contains('modal-close'));
    const target = auto ?? formControl ?? bodyTarget ?? focusables[0] ?? dialogEl;
    target.focus();
  }

  private focusableElements(dialogEl: HTMLElement): HTMLElement[] {
    const hasLayout = dialogEl.getClientRects().length > 0;
    const nodes = Array.from(dialogEl.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
    return nodes.filter((el) => {
      if (el.hasAttribute('disabled') || el.getAttribute('aria-hidden') === 'true') {
        return false;
      }
      if (el.closest('[hidden], [inert]')) {
        return false;
      }
      if (typeof getComputedStyle === 'function') {
        const style = getComputedStyle(el);
        if (style.display === 'none' || style.visibility === 'hidden') {
          return false;
        }
      }
      if (hasLayout && el.getClientRects().length === 0) {
        return false;
      }
      return true;
    });
  }
}
