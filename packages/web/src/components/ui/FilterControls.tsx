/**
 * The two buttons a filter bar ends with: the one that opens the folded filters, which says
 * how many of them are set, and the one that clears them all, there only while one is set.
 *
 * On a desktop the common filters are always in sight and the rest wait under "More filters".
 * On a phone they all wait under "Filters", and only the search box stays: rows of selects
 * and chips pushed the first result off the screen (S50b-04).
 */
import { SlidersHorizontal } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { usePhone } from '../../lib/media';
import { Button } from './Button';

export function FiltersButton({
  active,
  open,
  controls,
  size,
  onToggle,
}: {
  /** How many of the folded filters are set. */
  active: number;
  open: boolean;
  /** Id of the element the button opens. */
  controls: string;
  /** `sm` beside chips, on a desktop. */
  size?: 'sm' | 'md';
  onToggle: () => void;
}) {
  const { t } = useTranslation();
  const phone = usePhone();
  const label = phone
    ? active > 0
      ? t('common.filtersActive', { value: active })
      : t('common.filters')
    : active > 0
      ? t('common.moreFiltersActive', { value: active })
      : t('common.moreFilters');
  return (
    <Button
      size={phone ? 'md' : size}
      icon={SlidersHorizontal}
      aria-expanded={open}
      aria-controls={open ? controls : undefined}
      onClick={onToggle}
    >
      {label}
    </Button>
  );
}

export function ResetFilters({ size, onReset }: { size?: 'sm' | 'md'; onReset: () => void }) {
  const { t } = useTranslation();
  const phone = usePhone();
  return (
    <Button variant="quiet" size={phone ? 'md' : size} onClick={onReset}>
      {t('common.reset')}
    </Button>
  );
}

/** The panel the folded filters open into. */
export const FOLDED_FILTERS = 'animate-expand-in rounded-panel border border-line bg-raised p-3';
