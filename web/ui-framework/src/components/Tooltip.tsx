import type { ReactNode, SyntheticEvent } from 'react';
import { HoverCard } from './HoverTip';

export interface TooltipProps {
  content: ReactNode;
  children: ReactNode;
}

const stop = (e: SyntheticEvent) => e.stopPropagation();

/** Details of what is hovered: a HoverCard around any content (HoverTip is for the label of a control). */
export function Tooltip({ content, children }: TooltipProps) {
  return (
    <HoverCard className="hy-tooltip" clickKeeps disabled={!content}
      content={<div onClick={stop} onDoubleClick={stop}>{content}</div>}>
      <span className="hy-tooltip-wrap">{children}</span>
    </HoverCard>
  );
}
