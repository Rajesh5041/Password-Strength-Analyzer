import { useState, useEffect } from 'react';
import { generatePassword, generatePassphrase, analyzeEntropy } from '../utils/cryptoUtils';

interface PasswordGeneratorProps {
  onApplyPassword: (pass: string) => void;
}

export default function PasswordGenerator({ onApplyPassword }: PasswordGeneratorProps) {
  const [genMode, setGenMode] = useState<'random' | 'passphrase'>('random');
  const [length, setLength] = useState(16);
  const [words, setWords] = useState(4);
  const [includeUpper, setIncludeUpper] = useState(true);
  const [includeLower, setIncludeLower] = useState(true);
  const [includeNumbers, setIncludeNumbers] = useState(true);
  const [includeSymbols, setIncludeSymbols] = useState(true);
  
  const [generatedPassword, setGeneratedPassword] = useState('');
  const [copied, setCopied] = useState(false);

  // Trigger generation
  const handleGenerate = () => {
    let result = '';
    if (genMode === 'random') {
      result = generatePassword({
        length,
        upper: includeUpper,
        lower: includeLower,
        numbers: includeNumbers,
        symbols: includeSymbols
      });
    } else {
      result = generatePassphrase(words);
    }
    setGeneratedPassword(result);
    setCopied(false);
  };

  // Generate on load
  useEffect(() => {
    handleGenerate();
  }, [genMode, length, words, includeUpper, includeLower, includeNumbers, includeSymbols]);

  const handleCopy = () => {
    if (!generatedPassword) return;
    navigator.clipboard.writeText(generatedPassword);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  // Analyze generated password strength
  const analysis = analyzeEntropy(generatedPassword);

  return (
    <div className="cyber-card">
      <div className="cyber-card-header">
        <h3 className="card-title">
          <span className="card-icon">🛠️</span> Alternative Suggestion Generator
        </h3>
        <span className="text-muted text-mono" style={{ fontSize: '0.8rem' }}>Cryptographically Secure</span>
      </div>

      {/* Mode selection buttons */}
      <div className="tab-navigation" style={{ width: '100%', marginBottom: '1.5rem', padding: '0.35rem' }}>
        <button
          type="button"
          className={`tab-btn ${genMode === 'random' ? 'active' : ''}`}
          style={{ flexGrow: 1, padding: '0.5rem' }}
          onClick={() => setGenMode('random')}
        >
          🔑 Random Password
        </button>
        <button
          type="button"
          className={`tab-btn ${genMode === 'passphrase' ? 'active' : ''}`}
          style={{ flexGrow: 1, padding: '0.5rem' }}
          onClick={() => setGenMode('passphrase')}
        >
          📚 Memorable Passphrase
        </button>
      </div>

      {/* Generated output box */}
      <div className="generator-row">
        <div className="generated-output-box">
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{generatedPassword}</span>
        </div>
        <button
          type="button"
          className="btn-icon-only"
          onClick={handleCopy}
          title="Copy to Clipboard"
        >
          {copied ? '✅' : '📋'}
        </button>
        <button
          type="button"
          className="btn-icon-only"
          onClick={() => onApplyPassword(generatedPassword)}
          title="Send to Strength Analyzer"
        >
          ⚡
        </button>
      </div>

      {/* Generated password strength summary */}
      {generatedPassword && (
        <div className="strength-visualizer" style={{ marginTop: '0', marginBottom: '1.5rem' }}>
          <div className="strength-meta" style={{ fontSize: '0.85rem' }}>
            <span className="text-muted">Generated Strength:</span>
            <span style={{ color: analysis.color, fontWeight: 700 }}>
              {analysis.label} ({analysis.strengthScore}/100)
            </span>
          </div>
        </div>
      )}

      {/* Settings based on Mode */}
      {genMode === 'random' ? (
        <div className="flex-col-gap" style={{ gap: '1rem' }}>
          <div className="form-group">
            <label className="form-label">
              <span>Password Length</span>
              <span className="slider-val">{length}</span>
            </label>
            <div className="range-slider-wrapper">
              <input
                type="range"
                min="8"
                max="64"
                value={length}
                onChange={(e) => setLength(parseInt(e.target.value))}
                className="range-slider"
              />
            </div>
          </div>

          <div className="generator-settings">
            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={includeUpper}
                onChange={(e) => setIncludeUpper(e.target.checked)}
                className="checkbox-input"
              />
              <span>Uppercase (A-Z)</span>
            </label>

            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={includeLower}
                onChange={(e) => setIncludeLower(e.target.checked)}
                className="checkbox-input"
              />
              <span>Lowercase (a-z)</span>
            </label>

            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={includeNumbers}
                onChange={(e) => setIncludeNumbers(e.target.checked)}
                className="checkbox-input"
              />
              <span>Numbers (0-9)</span>
            </label>

            <label className="checkbox-label">
              <input
                type="checkbox"
                checked={includeSymbols}
                onChange={(e) => setIncludeSymbols(e.target.checked)}
                className="checkbox-input"
              />
              <span>Special Symbols (&*#$)</span>
            </label>
          </div>
        </div>
      ) : (
        <div className="form-group">
          <label className="form-label">
            <span>Number of Words</span>
            <span className="slider-val">{words}</span>
          </label>
          <div className="range-slider-wrapper">
            <input
              type="range"
              min="3"
              max="10"
              value={words}
              onChange={(e) => setWords(parseInt(e.target.value))}
              className="range-slider"
            />
          </div>
          <p className="text-muted" style={{ fontSize: '0.8rem', marginTop: '0.25rem' }}>
            Passphrases use a series of random words. They are easy for humans to remember, but extremely hard for computer algorithms to guess because of the high word-pool entropy.
          </p>
        </div>
      )}

      <button
        type="button"
        className="cyber-btn cyber-btn-secondary"
        style={{ width: '100%', marginTop: '1rem' }}
        onClick={handleGenerate}
      >
        🔄 Regenerate Suggestion
      </button>
    </div>
  );
}
