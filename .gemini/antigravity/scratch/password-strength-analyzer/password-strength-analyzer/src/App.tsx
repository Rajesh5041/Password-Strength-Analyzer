import { useState } from 'react';
import StrengthMeter from './components/StrengthMeter';
import PasswordGenerator from './components/PasswordGenerator';
import CryptoSandbox from './components/CryptoSandbox';
import { registerUser, loginUser, changePassword, getMockUsers } from './utils/dbSimulator';
import type { MockUser } from './utils/dbSimulator';

type TabType = 'analyzer' | 'reuse-demo' | 'sandbox';

export default function App() {
  const [activeTab, setActiveTab] = useState<TabType>('analyzer');
  const [passwordValue, setPasswordValue] = useState('cyberSec_2026!');
  
  // Reuse Demo states
  const [demoUsername, setDemoUsername] = useState('agent_zero');
  const [demoPassword, setDemoPassword] = useState('AlphaShield#1');
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [currentUser, setCurrentUser] = useState<MockUser | null>(null);
  
  const [actionPassword, setActionPassword] = useState('');
  const [alert, setAlert] = useState<{ type: 'success' | 'danger' | 'warning'; message: string } | null>(null);
  const [historyDetail, setHistoryDetail] = useState<{
    matchedHash?: string;
    attemptedHash?: string;
    index?: number;
  } | null>(null);

  const triggerAlert = (type: 'success' | 'danger' | 'warning', message: string, detail: typeof historyDetail = null) => {
    setAlert({ type, message });
    setHistoryDetail(detail);
    setTimeout(() => {
      // Clear alerts after 8 seconds to allow reading hashes
    }, 8000);
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!demoUsername || !demoPassword) {
      triggerAlert('warning', 'Please enter a username and password.');
      return;
    }
    const res = await registerUser(demoUsername, demoPassword);
    if (res.success) {
      triggerAlert('success', res.message);
    } else {
      triggerAlert('danger', res.message);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!demoUsername || !demoPassword) {
      triggerAlert('warning', 'Please enter credentials to login.');
      return;
    }
    const res = await loginUser(demoUsername, demoPassword);
    if (res.success && res.user) {
      setIsLoggedIn(true);
      setCurrentUser(res.user);
      triggerAlert('success', res.message);
    } else {
      triggerAlert('danger', res.message);
    }
  };

  const handleLogout = () => {
    setIsLoggedIn(false);
    setCurrentUser(null);
    setAlert(null);
    setHistoryDetail(null);
    setActionPassword('');
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!currentUser) return;
    if (!actionPassword) {
      triggerAlert('warning', 'Please enter a new password.');
      return;
    }

    // Call change password which checks the history
    const res = await changePassword(currentUser.username, actionPassword);
    if (res.success) {
      triggerAlert('success', res.message);
      // Reload current user state
      const users = getMockUsers();
      setCurrentUser(users[currentUser.username] || null);
      setActionPassword('');
    } else {
      triggerAlert('danger', res.message, {
        matchedHash: res.matchedHash,
        attemptedHash: res.attemptedHash,
        index: res.matchedHistoryIndex
      });
    }
  };

  return (
    <div className="app-container">
      {/* Header */}
      <header className="app-header">
        <div className="app-title-wrapper">
          <span className="app-logo">🛡️</span>
          <h1 className="app-title">GuardLock</h1>
        </div>
        <p className="app-subtitle">
          An interactive cryptographic sandbox evaluating password entropy, complexity rules, and database security policies.
        </p>
      </header>

      {/* Navigation */}
      <nav className="tab-navigation" aria-label="Main Navigation">
        <button
          type="button"
          className={`tab-btn ${activeTab === 'analyzer' ? 'active' : ''}`}
          onClick={() => setActiveTab('analyzer')}
        >
          🔍 Analyzer & Suggestion
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'reuse-demo' ? 'active' : ''}`}
          onClick={() => setActiveTab('reuse-demo')}
        >
          🗄️ Password History Demo
        </button>
        <button
          type="button"
          className={`tab-btn ${activeTab === 'sandbox' ? 'active' : ''}`}
          onClick={() => setActiveTab('sandbox')}
        >
          🧬 Cryptography Lab
        </button>
      </nav>

      {/* Tab Panels */}
      <main className="tab-content">
        {activeTab === 'analyzer' && (
          <div className="grid-2col">
            <StrengthMeter
              passwordValue={passwordValue}
              setPasswordValue={setPasswordValue}
            />
            <PasswordGenerator
              onApplyPassword={(pass) => {
                setPasswordValue(pass);
              }}
            />
          </div>
        )}

        {activeTab === 'reuse-demo' && (
          <div className="cyber-card" style={{ maxWidth: '800px', margin: '0 auto' }}>
            <div className="cyber-card-header">
              <h3 className="card-title">
                <span className="card-icon">🔐</span> Password Reuse Prevention System
              </h3>
              <span className="text-muted text-mono" style={{ fontSize: '0.8rem' }}>Enterprise Database Simulation</span>
            </div>

            <p className="text-muted mb-2" style={{ fontSize: '0.9rem' }}>
              Create an account or login below, then attempt to update your password. The system stores the last 5 passwords cryptographically (as salts & SHA-256 hashes). If you attempt to reuse any of them, it detects the violation!
            </p>

            {alert && (
              <div className={`alert-banner ${alert.type}`}>
                <span>{alert.message}</span>
              </div>
            )}

            {/* Error Detail Display */}
            {historyDetail && (
              <div className="flow-step mb-2" style={{ borderLeftColor: 'var(--color-danger)' }}>
                <span className="flow-step-title" style={{ color: 'var(--color-danger)' }}>
                  Cryptographic Verification Detail
                </span>
                <p className="text-muted" style={{ fontSize: '0.85rem' }}>
                  The database contains hashed password entries. The system salted and hashed your candidate password with history salt #{ (historyDetail.index ?? 0) + 1 } and compared it:
                </p>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginTop: '0.5rem' }}>
                  <div>
                    <strong style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>ATTEMPTED PASSWORD HASH:</strong>
                    <div className="flow-value-display mono-cell" style={{ color: 'var(--color-danger)' }}>
                      {historyDetail.attemptedHash}
                    </div>
                  </div>
                  <div>
                    <strong style={{ fontSize: '0.75rem', color: 'var(--color-text-muted)' }}>STORED HISTORICAL HASH:</strong>
                    <div className="flow-value-display mono-cell" style={{ color: 'var(--color-success)' }}>
                      {historyDetail.matchedHash}
                    </div>
                  </div>
                  <p style={{ color: 'var(--color-danger)', fontSize: '0.8rem', fontWeight: 'bold' }}>
                    Match verified! Access denied: Cannot reuse previous password.
                  </p>
                </div>
              </div>
            )}

            {!isLoggedIn ? (
              <form onSubmit={(e) => e.preventDefault()} className="flex-col-gap" style={{ gap: '1rem' }}>
                <div className="form-group">
                  <label className="form-label" htmlFor="demo-user">Username</label>
                  <input
                    id="demo-user"
                    type="text"
                    className="cyber-input"
                    value={demoUsername}
                    onChange={(e) => setDemoUsername(e.target.value)}
                    placeholder="Enter username..."
                  />
                </div>
                <div className="form-group">
                  <label className="form-label" htmlFor="demo-pass">Password</label>
                  <input
                    id="demo-pass"
                    type="password"
                    className="cyber-input"
                    value={demoPassword}
                    onChange={(e) => setDemoPassword(e.target.value)}
                    placeholder="Enter password..."
                  />
                </div>

                <div className="flex-row-gap" style={{ marginTop: '0.5rem' }}>
                  <button type="button" className="cyber-btn" style={{ flexGrow: 1 }} onClick={handleLogin}>
                    🔑 Sign In
                  </button>
                  <button type="button" className="cyber-btn cyber-btn-secondary" style={{ flexGrow: 1 }} onClick={handleRegister}>
                    📝 Register Account
                  </button>
                </div>
              </form>
            ) : (
              <div className="flex-col-gap" style={{ gap: '1.5rem' }}>
                {/* Logged in state */}
                <div className="suggestion-banner" style={{ borderLeftColor: 'var(--color-success)', margin: 0 }}>
                  <div className="suggestion-info" style={{ width: '100%' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                      <div>
                        <h4>Logged in as: <strong style={{ color: 'var(--color-success)' }}>{currentUser?.username}</strong></h4>
                        <p style={{ fontSize: '0.8rem' }}>Active Salt: <code className="mono-cell">{currentUser?.salt.substring(0, 8)}...</code></p>
                      </div>
                      <button type="button" className="cyber-btn cyber-btn-secondary" style={{ padding: '0.4rem 0.8rem', fontSize: '0.8rem' }} onClick={handleLogout}>
                        🔓 Sign Out
                      </button>
                    </div>
                  </div>
                </div>

                {/* Change password form */}
                <form onSubmit={handleChangePassword} className="flex-col-gap" style={{ gap: '1rem' }}>
                  <div className="form-group">
                    <label className="form-label" htmlFor="change-pass">New Password</label>
                    <input
                      id="change-pass"
                      type="password"
                      className="cyber-input"
                      value={actionPassword}
                      onChange={(e) => setActionPassword(e.target.value)}
                      placeholder="Type a new password..."
                    />
                  </div>
                  <button type="submit" className="cyber-btn" style={{ width: '100%' }}>
                    🔄 Update Password (Check History Policy)
                  </button>
                </form>

                {/* Show active history size */}
                <div style={{ marginTop: '0.5rem' }}>
                  <h4 style={{ fontSize: '0.9rem', marginBottom: '0.5rem' }}>
                    Password History Log (Last { currentUser?.history.length } / 5 stored hashes)
                  </h4>
                  <div className="db-table-wrapper">
                    <table className="db-table">
                      <thead>
                        <tr>
                          <th>Index</th>
                          <th>Recorded Salt</th>
                          <th>Salted SHA-256 Hash</th>
                          <th>Timestamp</th>
                        </tr>
                      </thead>
                      <tbody>
                        {currentUser?.history.map((hist, idx) => (
                          <tr key={idx}>
                            <td>#{idx + 1} {idx === 0 ? ' (Active)' : ''}</td>
                            <td className="mono-cell text-muted">{hist.salt.substring(0, 12)}...</td>
                            <td className="mono-cell" style={{ color: idx === 0 ? 'var(--color-success)' : 'var(--color-text-muted)' }}>
                              {hist.hash.substring(0, 24)}...
                            </td>
                            <td>{new Date(hist.changedAt).toLocaleTimeString()}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {activeTab === 'sandbox' && <CryptoSandbox />}
      </main>

      {/* Educational Cryptography Cards Footer */}
      <footer className="educational-grid">
        <div className="edu-card">
          <h4 className="edu-card-title">Shannon Entropy</h4>
          <p className="edu-card-desc">
            Measures the uncertainty and unpredictability in an information source. Passwords with high Shannon entropy are much less vulnerable to targeted guess and rule-based attacks.
          </p>
        </div>
        <div className="edu-card">
          <h4 className="edu-card-title">Salting & Rotations</h4>
          <p className="edu-card-desc">
            Salting appends unique random keys before hashing. Rotating the salt on every password update isolates old password hashes and invalidates previous precomputations.
          </p>
        </div>
        <div className="edu-card">
          <h4 className="edu-card-title">Brute Force Space</h4>
          <p className="edu-card-desc">
            Calculated as $R^L$, where $R$ is character set pool size and $L$ is length. Adding just one character exponentially grows the combination keyspace, making length the strongest factor in brute-force protection.
          </p>
        </div>
      </footer>
    </div>
  );
}
