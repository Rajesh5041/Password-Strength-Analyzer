import { hashSHA256, generateSalt } from './cryptoUtils';

export interface HistoryItem {
  salt: string;
  hash: string;
  changedAt: string;
}

export interface MockUser {
  username: string;
  salt: string;
  passwordHash: string;
  history: HistoryItem[];
}

const STORAGE_KEY = 'mock_password_db_users';
const HISTORY_LIMIT = 5;

// Retrieve users from LocalStorage
export function getMockUsers(): Record<string, MockUser> {
  const data = localStorage.getItem(STORAGE_KEY);
  if (!data) return {};
  try {
    return JSON.parse(data);
  } catch (e) {
    console.error("Failed to parse mock database users", e);
    return {};
  }
}

// Save users to LocalStorage
export function saveMockUsers(users: Record<string, MockUser>): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(users));
}

// Reset mock database
export function clearMockDatabase(): void {
  localStorage.removeItem(STORAGE_KEY);
}

/**
 * Registers a new user with a salted SHA-256 password hash.
 */
export async function registerUser(username: string, passwordPlain: string): Promise<{
  success: boolean;
  message: string;
}> {
  const users = getMockUsers();
  const normalizedUsername = username.trim().toLowerCase();

  if (!normalizedUsername) {
    return { success: false, message: "Username cannot be empty." };
  }

  if (users[normalizedUsername]) {
    return { success: false, message: "User already exists. Choose a different username." };
  }

  // Generate unique salt and hash
  const salt = generateSalt(16);
  const hash = await hashSHA256(passwordPlain + salt);

  const historyItem: HistoryItem = {
    salt,
    hash,
    changedAt: new Date().toISOString()
  };

  users[normalizedUsername] = {
    username: normalizedUsername,
    salt,
    passwordHash: hash,
    history: [historyItem] // First entry in password history
  };

  saveMockUsers(users);

  return {
    success: true,
    message: `User '${normalizedUsername}' successfully registered in database.`
  };
}

/**
 * Validates login credentials by hashing inputs with user's saved salt.
 */
export async function loginUser(username: string, passwordPlain: string): Promise<{
  success: boolean;
  message: string;
  user?: MockUser;
}> {
  const users = getMockUsers();
  const normalizedUsername = username.trim().toLowerCase();

  const user = users[normalizedUsername];
  if (!user) {
    return { success: false, message: "User not found." };
  }

  // Hash input with the user's original salt
  const candidateHash = await hashSHA256(passwordPlain + user.salt);

  if (candidateHash === user.passwordHash) {
    return {
      success: true,
      message: "Authentication successful! Access granted.",
      user
    };
  } else {
    return {
      success: false,
      message: "Incorrect password. Hash verification failed."
    };
  }
}

/**
 * Updates a user's password, verifying that the new password does not match
 * the last 5 password hashes stored in their history.
 */
export async function changePassword(username: string, newPasswordPlain: string): Promise<{
  success: boolean;
  message: string;
  matchedHistoryIndex?: number;
  matchedHash?: string;
  attemptedHash?: string;
}> {
  const users = getMockUsers();
  const normalizedUsername = username.trim().toLowerCase();

  const user = users[normalizedUsername];
  if (!user) {
    return { success: false, message: "User not found." };
  }

  // Check reuse of the last 5 passwords.
  // We must re-hash the new candidate password with the salt used for each history entry
  // and check if the resulting hash matches that history entry's saved hash.
  for (let i = 0; i < user.history.length; i++) {
    const historicalEntry = user.history[i];
    const candidateHash = await hashSHA256(newPasswordPlain + historicalEntry.salt);

    if (candidateHash === historicalEntry.hash) {
      return {
        success: false,
        message: `Security violation: Cannot reuse old passwords. This password matches password history entry #${i + 1} (used on ${new Date(historicalEntry.changedAt).toLocaleString()}).`,
        matchedHistoryIndex: i,
        matchedHash: historicalEntry.hash,
        attemptedHash: candidateHash
      };
    }
  }

  // If no match, we can change the password.
  // In a professional system, we generate a fresh salt and hash for the new active password.
  const newSalt = generateSalt(16);
  const newHash = await hashSHA256(newPasswordPlain + newSalt);

  const newHistoryItem: HistoryItem = {
    salt: newSalt,
    hash: newHash,
    changedAt: new Date().toISOString()
  };

  // Prepend to history, then truncate to the limit (last 5 passwords)
  const updatedHistory = [newHistoryItem, ...user.history].slice(0, HISTORY_LIMIT);

  user.salt = newSalt;
  user.passwordHash = newHash;
  user.history = updatedHistory;
  
  users[normalizedUsername] = user;
  saveMockUsers(users);

  return {
    success: true,
    message: "Password updated successfully! Salt rotated and new hash recorded in history."
  };
}
