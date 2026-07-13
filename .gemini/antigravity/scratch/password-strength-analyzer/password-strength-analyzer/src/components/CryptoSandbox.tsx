import { useState, useEffect, useRef } from 'react';
import { hashSHA256, generateSalt } from '../utils/cryptoUtils';
import { getMockUsers, clearMockDatabase } from '../utils/dbSimulator';
import type { MockUser } from '../utils/dbSimulator';

export default function CryptoSandbox() {
  // 1. Hashing Simulator States
  const [plainInput, setPlainInput] = useState('cyberShield2026');
  const [salt, setSalt] = useState('');
  const [resultingHash, setResultingHash] = useState('');

  // 2. DB Viewer States
  const [usersList, setUsersList] = useState<Record<string, MockUser>>({});

  // 3. Attack Simulator States
  const [attackTarget, setAttackTarget] = useState('password123');
  const [isAttacking, setIsAttacking] = useState(false);
  const [consoleLines, setConsoleLines] = useState<string[]>([]);
  const consoleEndRef = useRef<HTMLDivElement>(null);
  const intervalRef = useRef<number | null>(null);

  // Initialize salt and load users
  useEffect(() => {
    setSalt(generateSalt(8));
    refreshDatabase();
  }, []);

  // Compute live hash in visualizer
  useEffect(() => {
    const updateHash = async () => {
      const h = await hashSHA256(plainInput + salt);
      setResultingHash(h);
    };
    updateHash();
  }, [plainInput, salt]);

  // Scroll terminal to bottom
  useEffect(() => {
    if (consoleEndRef.current) {
      consoleEndRef.current.scrollIntoView({ behavior: 'smooth' });
    }
  }, [consoleLines]);

  const refreshDatabase = () => {
    setUsersList(getMockUsers());
  };

  const handleResetDb = () => {
    clearMockDatabase();
    refreshDatabase();
  };

  const handleRegenerateSalt = () => {
    setSalt(generateSalt(8));
  };

  // Run Dictionary Attack Simulator
  const runAttackSimulation = () => {
    if (isAttacking) return;
    setIsAttacking(true);
    setConsoleLines([]);

    const commonPasswords = [
      '123456', 'password', '123456789', 'qwerty', '12345', '1234567', 'password123',
      '12345678', 'admin', 'letmein', 'welcome', 'security', 'football', 'shadow'
    ];

    let currentStep = 0;
    
    const printLine = (text: string, type: 'info' | 'warning' | 'error' | 'success' | 'cyan' | 'normal' = 'normal') => {
      let formattedText = text;
      if (type === 'info') formattedText = `[INFO] ${text}`;
      else if (type === 'warning') formattedText = `[WARN] ${text}`;
      else if (type === 'error') formattedText = `[FAIL] ${text}`;
      else if (type === 'success') formattedText = `[SUCCESS] ${text}`;
      else if (type === 'cyan') formattedText = `[SYSTEM] ${text}`;

      setConsoleLines(prev => [...prev, `${new Date().toLocaleTimeString()} - ${formattedText}`]);
    };

    printLine("Initializing Password Cracker v4.2...", "cyan");
    printLine(`Target password loaded: "${'*'.repeat(attackTarget.length)}"`, "info");
    printLine("Step 1: Commencing dictionary attack (testing top 1,000 common passwords)...", "info");

    const runLoop = () => {
      if (currentStep < 8) {
        // Test common passwords
        const guess = commonPasswords[currentStep];
        if (guess === attackTarget.toLowerCase()) {
          printLine(`MATCH FOUND in dictionary! Word tried: "${guess}"`, "success");
          printLine(`Password cracked in ${(0.1 * (currentStep + 1)).toFixed(2)}s!`, "success");
          setIsAttacking(false);
          if (intervalRef.current) clearInterval(intervalRef.current);
          return;
        } else {
          printLine(`Testing: "${guess}" -> Hash mismatch.`, "error");
        }
        currentStep++;
      } else if (currentStep === 8) {
        printLine("Dictionary attack completed. No matches found.", "warning");
        printLine("Step 2: Commencing brute force attack analysis...", "info");
        currentStep++;
      } else if (currentStep === 9) {
        const length = attackTarget.length;
        printLine(`Analyzing target complexity... Length: ${length} characters.`, "info");
        
        // Character sets present
        let poolSize = 0;
        if (/[a-z]/.test(attackTarget)) poolSize += 26;
        if (/[A-Z]/.test(attackTarget)) poolSize += 26;
        if (/[0-9]/.test(attackTarget)) poolSize += 10;
        if (/[^a-zA-Z0-9]/.test(attackTarget)) poolSize += 33;
        
        if (poolSize === 0) poolSize = 26; // fallback

        const combinations = Math.pow(poolSize, length);
        printLine(`Detected character set size (R): ${poolSize}.`, "info");
        printLine(`Total key combination space (R^L): ${combinations.toExponential(3)} combinations.`, "info");

        if (combinations < 1e7) {
          printLine("Low search space detected. Running brute force...", "warning");
          // Simulate brute force crack
          setTimeout(() => {
            printLine(`Brute force success! Match found: "${attackTarget}"`, "success");
            setIsAttacking(false);
          }, 1500);
          if (intervalRef.current) clearInterval(intervalRef.current);
        } else {
          printLine("High search space detected. Calculating duration requirements...", "warning");
          const rateGPU = 1e10; // 10 GH/s
          const seconds = (combinations / 2) / rateGPU;
          const years = seconds / (365.25 * 24 * 3600);

          printLine(`At consumer cracking speed of 10 Giga-hashes/sec (10,000,000,000 H/s):`, "info");
          printLine(`Time required to search 50%: ${years.toFixed(1)} years.`, "warning");
          printLine(`STATUS: Cryptographically secure against online & consumer brute force.`, "success");
          printLine("Cracking process terminated: Key complexity exceeds local hardware capabilities.", "error");
          setIsAttacking(false);
          if (intervalRef.current) clearInterval(intervalRef.current);
        }
      }
    };

    intervalRef.current = window.setInterval(runLoop, 450);
  };

  useEffect(() => {
    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, []);

  return (
    <div className="flex-col-gap">
      {/* 1. Hashing / Salting Visualizer */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <h3 className="card-title">
            <span className="card-icon">🔐</span> The Salting & Hashing Flowchart
          </h3>
          <span className="text-muted text-mono" style={{ fontSize: '0.8rem' }}>Interactive Demonstration</span>
        </div>
        <p className="text-muted mb-2" style={{ fontSize: '0.85rem' }}>
          This tool demonstrates what happens inside a secure server before storing a password. In modern cryptography, we never store the plain text password. Instead, we generate a random <strong>Salt</strong>, combine it with the password, and run it through a one-way mathematical function like <strong>SHA-256</strong> to get a secure <strong>Hash</strong>.
        </p>

        <div className="sandbox-split">
          <div className="flex-col-gap" style={{ gap: '1.25rem' }}>
            <div className="form-group" style={{ marginBottom: 0 }}>
              <label className="form-label">1. Enter Plaintext Password</label>
              <input
                type="text"
                className="cyber-input"
                style={{ fontFamily: 'var(--font-mono)' }}
                value={plainInput}
                onChange={(e) => setPlainInput(e.target.value)}
              />
            </div>

            <div className="flow-step">
              <span className="flow-step-title">Step A: Active Salt</span>
              <div className="flex-row-gap" style={{ justifyContent: 'space-between' }}>
                <span className="flow-value-display" style={{ flexGrow: 1 }}>{salt}</span>
                <button
                  type="button"
                  className="cyber-btn cyber-btn-secondary"
                  style={{ padding: '0.5rem 1rem', fontSize: '0.85rem' }}
                  onClick={handleRegenerateSalt}
                >
                  Rotate Salt
                </button>
              </div>
            </div>

            <div className="flow-step">
              <span className="flow-step-title">Step B: Concatenated String (Password + Salt)</span>
              <span className="flow-value-display">{plainInput + salt}</span>
            </div>

            <div className="flow-step">
              <span className="flow-step-title">Step C: Final Cryptographic Hash (SHA-256)</span>
              <span className="flow-value-display" style={{ color: 'var(--color-primary)', borderStyle: 'solid' }}>
                {resultingHash}
              </span>
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem', justifyContent: 'center' }}>
            <div className="suggestion-banner" style={{ borderLeftColor: 'var(--color-info)', margin: 0 }}>
              <div className="suggestion-info">
                <h4>What is a Salt?</h4>
                <p>
                  A salt is a random string of characters added to a password before hashing. It prevents attackers from using pre-computed lists of hashes (called "Rainbow Tables") to easily reverse the passwords, since the same password will have a completely different hash on every account.
                </p>
              </div>
            </div>
            
            <div className="suggestion-banner" style={{ borderLeftColor: 'var(--color-success)', margin: 0 }}>
              <div className="suggestion-info">
                <h4>One-Way Hashing</h4>
                <p>
                  A cryptographic hash is a one-way function. It is easy to compute a hash from a password, but mathematically impossible to reverse the hash back into the password. The server only checks if the hash matches.
                </p>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 2. Mock Database Table Viewer */}
      <div className="grid-2col">
        <div className="cyber-card">
          <div className="cyber-card-header">
            <h3 className="card-title">
              <span className="card-icon">🗄️</span> Simulated Encrypted Database
            </h3>
            <button
              type="button"
              className="cyber-btn cyber-btn-danger"
              style={{ padding: '0.4rem 0.8rem', fontSize: '0.8rem' }}
              onClick={handleResetDb}
            >
              Reset DB
            </button>
          </div>
          <p className="text-muted mb-1" style={{ fontSize: '0.85rem' }}>
            This displays the actual state of stored accounts. Notice there are <strong>no plaintext passwords</strong>. Accounts store only the unique salt, the current active hash, and the historic salted hashes.
          </p>

          <div className="db-table-wrapper">
            {Object.keys(usersList).length === 0 ? (
              <div className="db-empty">
                Database is currently empty. Go to the "Password History Demo" tab and create a user account to see it here!
              </div>
            ) : (
              <table className="db-table">
                <thead>
                  <tr>
                    <th>Username</th>
                    <th>Salt</th>
                    <th>Active Hash (SHA-256)</th>
                    <th>History</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.values(usersList).map((user) => (
                    <tr key={user.username}>
                      <td className="text-bold">{user.username}</td>
                      <td className="mono-cell text-muted">{user.salt.substring(0, 8)}...</td>
                      <td className="mono-cell" style={{ color: 'var(--color-primary)' }}>
                        {user.passwordHash.substring(0, 12)}...
                      </td>
                      <td className="text-center">{user.history.length}/5</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>

        {/* 3. Attack Simulator Console */}
        <div className="cyber-card">
          <div className="cyber-card-header">
            <h3 className="card-title">
              <span className="card-icon">💻</span> Attack Simulator Console
            </h3>
          </div>
          <p className="text-muted mb-1" style={{ fontSize: '0.85rem' }}>
            Test a password in the cracking simulator. A dictionary scan is executed, followed by a simulated brute force estimation.
          </p>

          <div className="form-group">
            <div className="flex-row-gap">
              <input
                type="text"
                className="cyber-input"
                style={{ fontFamily: 'var(--font-mono)', fontSize: '0.9rem' }}
                value={attackTarget}
                onChange={(e) => setAttackTarget(e.target.value)}
                disabled={isAttacking}
                placeholder="Password to test crack..."
              />
              <button
                type="button"
                className="cyber-btn"
                style={{ whiteSpace: 'nowrap' }}
                disabled={isAttacking || !attackTarget}
                onClick={runAttackSimulation}
              >
                Launch Attack
              </button>
            </div>
          </div>

          <div className="terminal-console">
            {consoleLines.length === 0 ? (
              <div className="text-muted text-center" style={{ margin: 'auto' }}>
                Console idle. Enter a target above and click "Launch Attack" to begin simulation.
              </div>
            ) : (
              consoleLines.map((line, idx) => {
                let type: 'info' | 'warning' | 'error' | 'success' | 'cyan' | 'normal' = 'normal';
                if (line.includes('[INFO]')) type = 'info';
                else if (line.includes('[WARN]')) type = 'warning';
                else if (line.includes('[FAIL]')) type = 'error';
                else if (line.includes('[SUCCESS]')) type = 'success';
                else if (line.includes('[SYSTEM]')) type = 'cyan';

                return (
                  <div key={idx} className={`terminal-line terminal-${type}`}>
                    {line}
                  </div>
                );
              })
            )}
            <div ref={consoleEndRef} />
          </div>
        </div>
      </div>
    </div>
  );
}
