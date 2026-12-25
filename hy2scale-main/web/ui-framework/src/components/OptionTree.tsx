import clsx from 'clsx';

/**
 * A dropdown option's place in a tree (an interface, its child interfaces
 * and addresses): drawn as connector lines in the list only — the text a
 * select shows once chosen stays plain.
 */
export interface OptionTree {
  /** 0 = top level */
  depth: number;
  /** the last child of its parent: the vertical line ends here */
  last: boolean;
  /** per ancestor level below the top: whether its line continues past this row */
  guides?: boolean[];
}

/** Connector lines of an option in a dropdown list. */
export function OptionTreeLines({ tree }: { tree?: OptionTree }) {
  if (!tree || tree.depth <= 0) return null;
  const guides = tree.guides ?? [];
  return (
    <span className="hy-opt-tree" aria-hidden="true">
      {Array.from({ length: tree.depth - 1 }, (_, i) => (
        <span key={i} className={clsx('hy-opt-guide', guides[i] && 'on')} />
      ))}
      <span className={clsx('hy-opt-branch', tree.last && 'last')} />
    </span>
  );
}
