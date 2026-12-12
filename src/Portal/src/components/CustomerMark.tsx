/** A stable monogram for the same customer across the queue, reports and directory. */
export function CustomerMark({ name }: { name: string }) {
  const initial = Array.from(name.trim())[0]?.toUpperCase() ?? '';
  let hash = 0;
  for (const letter of name) hash = (hash * 31 + letter.charCodeAt(0)) % 65521;
  return <span aria-hidden="true" className={`customer-mark mark-${hash % 6}`} data-initial={initial} />;
}
