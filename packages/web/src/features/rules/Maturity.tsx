import { useTranslation } from 'react-i18next';
import { None } from '../../components/ui/None';

/** Sigma's `status` of a rule: how settled its author holds it to be. */
const MATURITIES = ['stable', 'test', 'experimental', 'deprecated', 'unsupported'] as const;
type MaturityLevel = (typeof MATURITIES)[number];

function isMaturity(value: string): value is MaturityLevel {
  return MATURITIES.some((known) => known === value);
}

/**
 * The rule's maturity in words. Sigma calls it "status", and so did the column next to the
 * one that says whether the rule is on; two columns named "Status" told nobody which was
 * which (S50b-06). A value Sigma does not define is shown as it is.
 */
export function Maturity({ status }: { status: string | null }) {
  const { t } = useTranslation();
  if (!status) return <None feminine />;
  return <span>{isMaturity(status) ? t(`rules.maturity.${status}`) : status}</span>;
}
