import { Component, type ReactNode } from 'react';
import { Button } from '@hy2scale/ui';
import i18n from '@/i18n';

/** Keeps a failing page from blanking the whole UI; resets when `resetKey` changes. */
export default class PageBoundary extends Component<{ resetKey: string; children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  componentDidUpdate(prev: { resetKey: string }) {
    if (prev.resetKey !== this.props.resetKey && this.state.error) this.setState({ error: null });
  }

  componentDidCatch(error: Error) {
    console.error(error);
  }

  render() {
    if (!this.state.error) return this.props.children;
    return (
      <div className="hy-page" data-testid="page-error">
        <div className="hy-empty">
          <p>{i18n.t('app.pageFailed')}</p>
          <p className="mono">{this.state.error.message}</p>
          <Button size="sm" onClick={() => this.setState({ error: null })}>{i18n.t('app.retry')}</Button>
        </div>
      </div>
    );
  }
}
