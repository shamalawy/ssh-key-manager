import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';

@Component({
  selector: 'skm-pager',
  changeDetection: ChangeDetectionStrategy.OnPush,
  styles: [`
    .pager {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      flex-wrap: wrap;
      padding: 0.75rem 1rem;
      border-top: 1px solid var(--border-soft);
      font-size: 0.85rem;
      color: var(--text-muted);
    }
    .pager-controls {
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }
  `],
  template: `
    @if (visible()) {
      <div class="pager">
        <span>Showing {{ start() }}–{{ end() }} of {{ total() }}</span>
        <div class="pager-controls">
          <button class="ghost sm" type="button" [disabled]="!canPrev()" (click)="prev()">
            Previous
          </button>
          <span>Page {{ page() }} of {{ pageCount() }}</span>
          <button class="ghost sm" type="button" [disabled]="!canNext()" (click)="next()">
            Next
          </button>
        </div>
      </div>
    }
  `,
})
export class Pager {
  readonly total = input.required<number>();
  readonly limit = input.required<number>();
  readonly offset = input.required<number>();
  readonly offsetChange = output<number>();

  protected readonly visible = computed(() => this.total() > this.limit() || this.offset() > 0);
  protected readonly pageCount = computed(() => Math.max(1, Math.ceil(this.total() / Math.max(1, this.limit()))));
  protected readonly page = computed(() => Math.floor(this.offset() / Math.max(1, this.limit())) + 1);
  protected readonly start = computed(() => (this.total() === 0 ? 0 : Math.min(this.total(), this.offset() + 1)));
  protected readonly end = computed(() => Math.min(this.total(), this.offset() + this.limit()));
  protected readonly canPrev = computed(() => this.offset() > 0);
  protected readonly canNext = computed(() => this.offset() + this.limit() < this.total());

  protected prev(): void {
    if (!this.canPrev()) return;
    this.offsetChange.emit(Math.max(0, this.offset() - this.limit()));
  }

  protected next(): void {
    if (!this.canNext()) return;
    this.offsetChange.emit(this.offset() + this.limit());
  }
}
