import { useEffect, useRef, useState } from 'react';

/** Preserve line breaks while editing; keep invalid text in the field so native form validation can block saving. */
export function StringListInput({ id, value, onChange, validate, invalidMessage }: {
  id: string; value: string[]; onChange: (next: string[]) => void;
  validate: (next: string[]) => boolean; invalidMessage: string;
}) {
  const snapshot = JSON.stringify(value);
  const input = useRef<HTMLTextAreaElement>(null);
  const [draft, setDraft] = useState({ snapshot, text: value.join('\n') });
  if (draft.snapshot !== snapshot) setDraft({ snapshot, text: value.join('\n') });
  useEffect(() => {
    const entries = draft.text.split('\n').map(line => line.trim()).filter(Boolean);
    input.current?.setCustomValidity(new Set(entries).size === entries.length && validate(entries) ? '' : invalidMessage);
  }, [draft.text, validate, invalidMessage]);
  return <textarea ref={input} id={id} rows={3} value={draft.text} onChange={event => {
    const text = event.target.value;
    const entries = text.split('\n').map(line => line.trim()).filter(Boolean);
    const valid = new Set(entries).size === entries.length && validate(entries);
    event.target.setCustomValidity(valid ? '' : invalidMessage);
    setDraft({ text, snapshot: valid ? JSON.stringify(entries) : snapshot });
    if (valid) onChange(entries);
  }} />;
}
