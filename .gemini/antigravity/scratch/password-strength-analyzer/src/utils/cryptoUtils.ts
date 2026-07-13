/**
 * Cryptographic utility functions for the Password Strength Analyzer
 */

// A friendly list of words for generating secure passphrases (Diceware style)
const SECURITY_WORDLIST = [
  "quantum", "cyber", "shield", "fortress", "matrix", "kernel", "orbit", "pulsar",
  "nebula", "glitch", "beacon", "crypto", "binary", "secure", "vector", "shadow",
  "vertex", "horizon", "entropy", "cipher", "bastion", "phantom", "cobalt", "plasma",
  "nexus", "zenith", "vortex", "aurora", "tundra", "safeguard", "firewall", "sentinel",
  "titan", "cosmos", "galaxy", "magnet", "sonic", "phoenix", "hologram", "paradox",
  "odyssey", "specter", "quartz", "vanguard", "element", "siren", "solace", "tracker",
  "anchor", "garrison", "rampart", "citadel", "bastion", "guardian", "watchtower",
  "haven", "asylum", "refuge", "vault", "outpost", "beacon", "harbor", "sanctuary",
  "apex", "pinnacle", "summit", "crescent", "eclipse", "monolith", "obelisk", "pyramid"
];

/**
 * Calculates entropy based on the size of the character pool used and length of password.
 * Also calculates Shannon entropy which measures the randomness of character distribution.
 */
export function analyzeEntropy(password: string): {
  poolSize: number;
  poolTypes: {
    lowercase: boolean;
    uppercase: boolean;
    numbers: boolean;
    symbols: boolean;
    others: boolean;
  };
  poolEntropy: number;
  shannonEntropy: number;
  strengthScore: number; // 0 to 100 scale
  label: 'Very Weak' | 'Weak' | 'Moderate' | 'Strong' | 'Very Strong';
  color: string;
} {
  const len = password.length;
  if (len === 0) {
    return {
      poolSize: 0,
      poolTypes: { lowercase: false, uppercase: false, numbers: false, symbols: false, others: false },
      poolEntropy: 0,
      shannonEntropy: 0,
      strengthScore: 0,
      label: 'Very Weak',
      color: 'var(--color-danger)'
    };
  }

  // Determine character pools present
  let lowercase = false;
  let uppercase = false;
  let numbers = false;
  let symbols = false;
  let others = false;

  for (let i = 0; i < len; i++) {
    const code = password.charCodeAt(i);
    if (code >= 97 && code <= 122) {
      lowercase = true;
    } else if (code >= 65 && code <= 90) {
      uppercase = true;
    } else if (code >= 48 && code <= 57) {
      numbers = true;
    } else if (
      (code >= 32 && code <= 47) ||
      (code >= 58 && code <= 64) ||
      (code >= 91 && code <= 96) ||
      (code >= 123 && code <= 126)
    ) {
      symbols = true;
    } else {
      others = true;
    }
  }

  let poolSize = 0;
  if (lowercase) poolSize += 26;
  if (uppercase) poolSize += 26;
  if (numbers) poolSize += 10;
  if (symbols) poolSize += 33;
  if (others) poolSize += 30; // estimate for unicode/other sets

  // Pool-based entropy formula: E = L * log2(R)
  const poolEntropy = len * Math.log2(poolSize || 1);

  // Shannon Entropy formula: H = - sum(p_i * log2(p_i))
  const frequencies: { [key: string]: number } = {};
  for (let i = 0; i < len; i++) {
    const char = password[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }

  let shannonEntropy = 0;
  for (const char in frequencies) {
    const p = frequencies[char] / len;
    shannonEntropy -= p * Math.log2(p);
  }
  // Scale Shannon entropy to the length of the string
  shannonEntropy = shannonEntropy * len;

  // Derive a dynamic strength score out of 100 based on standard entropy and length
  // An entropy of 80+ is generally considered very strong (e.g. 12+ chars with mixed types)
  // Let's cap score at 100.
  const targetEntropy = 80;
  let strengthScore = Math.min(100, Math.round((poolEntropy / targetEntropy) * 100));

  // Penalty adjustments for short passwords or extremely repetitive passwords
  if (len < 6) {
    strengthScore = Math.min(strengthScore, len * 10); // severe penalty for very short passwords
  } else if (len < 8) {
    strengthScore = Math.min(strengthScore, 50); // capped if less than 8 chars
  }

  // Shannon entropy check - if Shannon entropy is extremely low compared to pool entropy (meaning high repetition)
  if (poolEntropy > 20 && shannonEntropy < poolEntropy * 0.5) {
    strengthScore = Math.round(strengthScore * 0.6); // penalize repetition (e.g. aaaaaaaaaaa)
  }

  // Set visual levels
  let label: 'Very Weak' | 'Weak' | 'Moderate' | 'Strong' | 'Very Strong';
  let color: string;

  if (strengthScore < 25) {
    label = 'Very Weak';
    color = 'var(--color-danger)';
  } else if (strengthScore < 50) {
    label = 'Weak';
    color = 'var(--color-warning)';
  } else if (strengthScore < 70) {
    label = 'Moderate';
    color = 'var(--color-info)';
  } else if (strengthScore < 85) {
    label = 'Strong';
    color = 'var(--color-success)';
  } else {
    label = 'Very Strong';
    color = 'var(--color-primary)';
  }

  return {
    poolSize,
    poolTypes: { lowercase, uppercase, numbers, symbols, others },
    poolEntropy: Math.round(poolEntropy * 100) / 100,
    shannonEntropy: Math.round(shannonEntropy * 100) / 100,
    strengthScore,
    label,
    color
  };
}

/**
 * Estimates the cracking time for a given pool entropy.
 */
export function estimateCrackTimes(entropy: number): Array<{
  hardware: string;
  rate: string;
  timeText: string;
  description: string;
}> {
  // Combinations is 2^entropy
  const combinations = Math.pow(2, entropy);

  // We assume a brute force attacker needs to search 50% of the key space on average
  const averageAttempts = combinations / 2;

  const hardwareProfiles = [
    {
      hardware: "Standard Online Attack",
      rate: 100, // 100 attempts per second (throttled/network bound)
      rateText: "100 H/s",
      description: "Throttled API calls against a web server"
    },
    {
      hardware: "Consumer PC (CPU/GPU)",
      rate: 1e7, // 10 Million hashes per second
      rateText: "10 MH/s",
      description: "Single graphics card desktop cracking utility"
    },
    {
      hardware: "Dedicated Multi-GPU Rig",
      rate: 1e10, // 10 Billion hashes per second
      rateText: "10 GH/s",
      description: "Custom offline password cracking rig (8+ GPUs)"
    },
    {
      hardware: "Supercomputer / Large Botnet",
      rate: 1e13, // 10 Trillion hashes per second
      rateText: "10 TH/s",
      description: "State-sponsored cluster or massive botnet"
    }
  ];

  return hardwareProfiles.map(profile => {
    const seconds = averageAttempts / profile.rate;
    return {
      hardware: profile.hardware,
      rate: profile.rateText,
      timeText: formatTime(seconds),
      description: profile.description
    };
  });
}

function formatTime(seconds: number): string {
  if (seconds < 0.001) return "Instantly (under 1 millisecond)";
  if (seconds < 1) return "Instantly (under 1 second)";
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  
  const minutes = seconds / 60;
  if (minutes < 60) return `${Math.round(minutes)} minutes`;
  
  const hours = minutes / 60;
  if (hours < 24) return `${Math.round(hours)} hours`;
  
  const days = hours / 24;
  if (days < 30) return `${Math.round(days)} days`;
  
  const months = days / 30.44;
  if (months < 12) return `${Math.round(months)} months`;
  
  const years = months / 12;
  if (years < 100) return `${Math.round(years)} years`;
  if (years < 1000) return `${Math.round(years / 100) * 100} years`;
  if (years < 1e6) return `${Math.round(years / 1000)}k years`;
  if (years < 1e9) return `${Math.round(years / 1e6)} million years`;
  return `${Math.round(years / 1e9)} billion years`;
}

/**
 * Cryptographically hashes a string using the SHA-256 algorithm.
 */
export async function hashSHA256(text: string): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await window.crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Generates a cryptographically secure random hexadecimal salt.
 */
export function generateSalt(length: number = 16): string {
  const arr = new Uint8Array(length);
  window.crypto.getRandomValues(arr);
  return Array.from(arr).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Generates a cryptographically secure random password based on option criteria.
 */
export function generatePassword(options: {
  length: number;
  upper: boolean;
  lower: boolean;
  numbers: boolean;
  symbols: boolean;
}): string {
  const lowerChars = "abcdefghijklmnopqrstuvwxyz";
  const upperChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const numChars = "0123456789";
  const symChars = "!@#$%^&*()_+-=[]{};:',./<>?\\|`~";

  let availableChars = "";
  const guaranteedChars: string[] = [];

  if (options.lower) {
    availableChars += lowerChars;
    guaranteedChars.push(getRandomCharFromString(lowerChars));
  }
  if (options.upper) {
    availableChars += upperChars;
    guaranteedChars.push(getRandomCharFromString(upperChars));
  }
  if (options.numbers) {
    availableChars += numChars;
    guaranteedChars.push(getRandomCharFromString(numChars));
  }
  if (options.symbols) {
    availableChars += symChars;
    guaranteedChars.push(getRandomCharFromString(symChars));
  }

  // Fallback if nothing was checked
  if (availableChars.length === 0) {
    availableChars = lowerChars;
    guaranteedChars.push(getRandomCharFromString(lowerChars));
  }

  const result: string[] = [];
  const remainingLength = options.length - guaranteedChars.length;

  for (let i = 0; i < remainingLength; i++) {
    result.push(getRandomCharFromString(availableChars));
  }

  // Combine guaranteed characters and shuffle using Fisher-Yates and cryptographic random values
  const combined = [...result, ...guaranteedChars];
  shuffleArray(combined);

  return combined.join('');
}

/**
 * Generates a Diceware-style memorable passphrase from a cryptographically secure selection of words.
 */
export function generatePassphrase(numWords: number = 4): string {
  const result: string[] = [];
  const randomValues = new Uint32Array(numWords);
  window.crypto.getRandomValues(randomValues);

  for (let i = 0; i < numWords; i++) {
    const wordIndex = randomValues[i] % SECURITY_WORDLIST.length;
    result.push(SECURITY_WORDLIST[wordIndex]);
  }

  return result.join('-');
}

// Helper to get a random character using secure values
function getRandomCharFromString(str: string): string {
  const randomArr = new Uint32Array(1);
  window.crypto.getRandomValues(randomArr);
  return str[randomArr[0] % str.length];
}

// Secure array shuffle
function shuffleArray(arr: any[]) {
  const randomArr = new Uint32Array(arr.length);
  window.crypto.getRandomValues(randomArr);
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomArr[i] % (i + 1);
    const temp = arr[i];
    arr[i] = arr[j];
    arr[j] = temp;
  }
}
