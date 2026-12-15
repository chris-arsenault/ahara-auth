import { ArrowUpRight, LogOut } from "lucide-react";
import type { ReactNode } from "react";

export function AccountFrame({
  username,
  onSignOut,
  navigation,
  children,
}: {
  username: string;
  onSignOut: (() => void) | null;
  navigation: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="app-shell">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="topbar">
        <div className="container topbar-inner">
          <div className="brand">
            <img src="/favicon.svg" alt="" width="36" height="36" />
            <strong>Ahara</strong> Account
          </div>
          {navigation}
          {onSignOut && (
            <div className="profile">
              {username && (
                <>
                  <span className="avatar" aria-hidden="true">
                    {Array.from(username)[0].toUpperCase()}
                  </span>
                  <span className="username">{username}</span>
                </>
              )}
              <button className="sign-out" type="button" onClick={onSignOut}>
                <LogOut aria-hidden="true" size={16} />
                Sign out
              </button>
            </div>
          )}
        </div>
      </header>
      <main id="main" className="container content">
        {children}
      </main>
      <footer>
        <div className="container footer-inner">
          <span>© {new Date().getFullYear()} Ahara</span>
          <nav aria-label="Ahara links">
            <a href="https://ahara.io/">Ahara home</a>
            <a href="https://ahara.io/projects">Projects</a>
            <a href="https://ahara.io/contact">
              Contact <ArrowUpRight aria-hidden="true" size={15} />
            </a>
          </nav>
        </div>
      </footer>
    </div>
  );
}

export function PageHeading({
  title,
  children,
}: {
  title: string;
  children: ReactNode;
}) {
  return (
    <div className="page-heading">
      <h1>{title}</h1>
      <p>{children}</p>
    </div>
  );
}
