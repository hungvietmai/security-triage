import { Fragment } from "react";

/**
 * Code-like text (a path, a sink or role name) with line-break opportunities after "/", "." and
 * "_", so it wraps at a name boundary instead of mid-word. The text itself is unchanged: `<wbr>`
 * adds no characters.
 */
export function BreakableText({ text }: { text: string }) {
  const parts = text.split(/(?<=[/._])/);
  return (
    <>
      {parts.map((part, index) => (
        <Fragment key={index}>
          {index > 0 && <wbr />}
          {part}
        </Fragment>
      ))}
    </>
  );
}
