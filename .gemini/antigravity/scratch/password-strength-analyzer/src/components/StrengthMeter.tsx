import { useState } from 'react';
import { analyzeEntropy, estimateCrackTimes } from '../utils/cryptoUtils';

interface StrengthMeterProps {
  passwordValue: string;
  setPasswordValue: (val: string) => void;
}

export default function StrengthMeter({ passwordValue, setPasswordValue }: StrengthMeterProps) {
  const [showPassword, setShowPassword] = useState(false);

  // Analyze the password
  const analysis = analyzeEntropy(passwordValue);
  const crackTimes = estimateCrackTimes(analysis.poolEntropy);

  // Requirements checklist checks
  const isMinLength = passwordValue.length >= 8;
  const hasLower = /[a-z]/.test(passwordValue);
  const hasUpper = /[A-Z]/.test(passwordValue);
  const hasNumber = /[0-9]/.test(passwordValue);
  const hasSymbol = /[^a-zA-Z0-9]/.test(passwordValue);
  
  // Pattern check: repetitions (3+ identical characters) or common words
  const commonPatterns = ['password', '123456', 'admin', 'qwerty', 'welcome', 'letmein'];
  const hasCommonWord = commonPatterns.some(word => passwordValue.toLowerCase().includes(word));
  const hasThreeRepeats = /(\w)\1\1/.test(passwordValue);
  const isUnique = passwordValue.length > 0 && !hasCommonWord && !hasThreeRepeats;

  return (
    <div className="flex-col-gap">
      <div className="cyber-card">
        <div className="cyber-card-header">
          <h3 className="card-title">
            <span className="card-icon">⚡</span> Password Analyzer
          </h3>
          <span className="text-muted text-mono" style={{ fontSize: '0.8rem' }}>Live Entropy Analysis</span>
        </div>

        <div className="form-group">
          <label className="form-label" htmlFor="analyzer-password">
            <span>Enter Password</span>
            <span style={{ fontFamily: 'var(--font-mono)', textTransform: 'none' }}>
              Len: {passwordValue.length}
            </span>
          </label>
          <div className="input-wrapper">
            <input
              id="analyzer-password"
              type={showPassword ? 'text' : 'password'}
              className="cyber-input password-input-field"
              value={passwordValue}
              onChange={(e) => setPasswordValue(e.target.value)}
              placeholder="Type a password to analyze..."
              autoComplete="off"
            />
            <button
              type="button"
              className="visibility-btn"
              onClick={() => setShowPassword(!showPassword)}
              aria-label={showPassword ? 'Hide password' : 'Show password'}
            >
              {showPassword ? '👁️' : '👁️‍🗨️'}
            </button>
          </div>
        </div>

        {/* Strength Progress Gauge */}
        <div className="strength-visualizer">
          <div className="strength-meta">
            <span className="text-muted">Strength Status:</span>
            <span className={`strength-badge ${analysis.label.toLowerCase().replace(' ', '-')}`}>
              {analysis.label}
            </span>
          </div>
          <div className="strength-gauge-track" style={{ marginTop: '0.5rem' }}>
            <div
              className="strength-gauge-fill"
              style={{
                width: `${analysis.strengthScore}%`,
                backgroundColor: analysis.color,
                boxShadow: `0 0 10px ${analysis.color}80`
              }}
            />
          </div>
          <div className="strength-meta">
            <span className="strength-score" style={{ color: analysis.color }}>
              Score: {analysis.strengthScore}/100
            </span>
            <span className="text-muted" style={{ fontSize: '0.8rem', fontFamily: 'var(--font-mono)' }}>
              Entropy: {analysis.poolEntropy} bits
            </span>
          </div>
        </div>

        {/* Checklist */}
        <div className="mt-2">
          <h4 className="mb-1" style={{ fontSize: '0.95rem', fontWeight: 700 }}>Complexity Check</h4>
          <div className="checklist-container">
            <div className={`checklist-item ${isMinLength ? 'pass' : ''}`}>
              <span className={`checklist-icon ${isMinLength ? 'pass' : 'fail'}`}>
                {isMinLength ? '✓' : '✗'}
              </span>
              <span>At least 8 characters (Recommended: 12+)</span>
            </div>
            
            <div className={`checklist-item ${hasLower ? 'pass' : ''}`}>
              <span className={`checklist-icon ${hasLower ? 'pass' : 'fail'}`}>
                {hasLower ? '✓' : '✗'}
              </span>
              <span>Lowercase letters (a-z)</span>
            </div>

            <div className={`checklist-item ${hasUpper ? 'pass' : ''}`}>
              <span className={`checklist-icon ${hasUpper ? 'pass' : 'fail'}`}>
                {hasUpper ? '✓' : '✗'}
              </span>
              <span>Uppercase letters (A-Z)</span>
            </div>

            <div className={`checklist-item ${hasNumber ? 'pass' : ''}`}>
              <span className={`checklist-icon ${hasNumber ? 'pass' : 'fail'}`}>
                {hasNumber ? '✓' : '✗'}
              </span>
              <span>Numbers (0-9)</span>
            </div>

            <div className={`checklist-item ${hasSymbol ? 'pass' : ''}`}>
              <span className={`checklist-icon ${hasSymbol ? 'pass' : 'fail'}`}>
                {hasSymbol ? '✓' : '✗'}
              </span>
              <span>Special symbols (!@#$...)</span>
            </div>

            <div className={`checklist-item ${isUnique ? 'pass' : ''}`}>
              <span className={`checklist-icon ${isUnique ? 'pass' : 'fail'}`}>
                {isUnique ? '✓' : '✗'}
              </span>
              <span>
                Pattern Check {passwordValue.length > 0 && !isUnique ? ' (Warning: ' + (hasCommonWord ? 'common word used' : 'character repeats found') + ')' : ''}
              </span>
            </div>
          </div>
        </div>

        {/* Shannon Entropy explanation when typing */}
        {passwordValue.length > 0 && (
          <div className="suggestion-banner">
            <div className="suggestion-info">
              <h4>Shannon Entropy: {analysis.shannonEntropy} bits</h4>
              <p>
                Standard entropy assumes randomly generated passwords. Shannon entropy calculates based on actual character frequency distribution in your input. 
                {analysis.shannonEntropy < analysis.poolEntropy * 0.7 && 
                  " Warning: Repeated characters reduce your password's real unpredictability."
                }
              </p>
            </div>
          </div>
        )}
      </div>

      {/* Cracking time list */}
      <div className="cyber-card">
        <div className="cyber-card-header">
          <h3 className="card-title">
            <span className="card-icon">⏱️</span> Offline Brute-Force Estimates
          </h3>
        </div>
        <p className="text-muted mb-1" style={{ fontSize: '0.85rem' }}>
          Estimated time to scan half the character combination keyspace ($2^{Math.round(analysis.poolEntropy) - 1}$ attempts) by attacker category:
        </p>

        <div className="crack-times-list">
          {crackTimes.map((item, idx) => {
            let speedClass = "instantly";
            if (item.timeText.includes("year") || item.timeText.includes("century")) {
              speedClass = "very-slow";
            } else if (item.timeText.includes("day") || item.timeText.includes("month")) {
              speedClass = "slow";
            } else if (item.timeText.includes("hour") || item.timeText.includes("minute")) {
              speedClass = "fast";
            }

            return (
              <div key={idx} className="crack-time-card">
                <div className="crack-hardware">
                  <span className="hardware-name">{item.hardware}</span>
                  <span className="hardware-rate">{item.rate} • {item.description}</span>
                </div>
                <span className={`crack-duration ${speedClass}`}>
                  {item.timeText}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
