import { Component, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";

/** Without this, one page that fails to load or to draw would leave the whole window empty. */
export class Boundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="alert bad" role="alert"><AlertTriangle size={18} aria-hidden />
        <div>This page could not be opened. The service may be stopped, or it was updated since you opened this window.</div>
        <button className="btn small" onClick={() => window.location.reload()}>Reload page</button></div>);
  }
}
