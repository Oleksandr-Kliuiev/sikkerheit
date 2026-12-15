import { dotted } from '../lib/format';

/** The names of PCs and domains hold hyphens, and a browser ends a line after any of them: half a name at the end of a
 *  line («MacBook-DESIGN-», «2») reads as another one. A longer name may still break: `.whole-long` starts it on a line
 *  of its own where the page has room for that, and a date inside it stays in one piece. */
const hyphenated = /(\S*-\S+(?:\u00a0[·–—→›])?)/;
const longest = 24;
const date = /(\d{4}-\d{2}-\d{2})/;

export function Whole({ text }: { text: string }) {
  const line = dotted(text);
  const parts = line.split(hyphenated);
  if (parts.length === 1) return line;
  // One box around the pieces: straight in a flex box (a button) each piece would be an item of its own and lose its spaces.
  return (
    <span>
      {parts.map((part, index) => (index % 2 === 0 ? part : part.length <= longest
        ? <span key={index} className="whole">{part}</span>
        : <span key={index} className="whole-long">{part.split(date).map((piece, at) => (at % 2 === 1
          ? <span key={at} className="whole">{piece}</span> : piece))}</span>))}
    </span>
  );
}
