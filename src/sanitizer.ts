// A list of keywords that indicate sensitive data.
// We keep it lowercase because we will check it against lowercased object keys.
const SENSITIVE_KEYS = [
  'password',
  'pass',
  'token',
  'authorization',
  'secret',
  'creditcard',
  'cc_number',
  'cvv',
  'api_key',
  'session'
];

/**
 * Recursively scans an object or array and redacts sensitive fields.
 */
export function sanitizePayload(data: any): any {
  // Base case: If it's a primitive (string, number, boolean) or null, return it as is.
  if (typeof data !== 'object' || data === null) {
    return data;
  }

  // If it's an array, sanitize every item inside it.
  if (Array.isArray(data)) {
    return data.map(item => sanitizePayload(item));
  }

  // If it's an object, iterate through its keys.
  const sanitized: Record<string, any> = {};
  
  for (const [key, value] of Object.entries(data)) {
    const lowerKey = key.toLowerCase();
    
    // Check if the current key contains any of our sensitive keywords
    const isSensitive = SENSITIVE_KEYS.some(keyword => lowerKey.includes(keyword));

    if (isSensitive) {
      sanitized[key] = '[REDACTED]';
    } else if (typeof value === 'object' && value !== null) {
      // If the value is a nested object, recursively sanitize it
      sanitized[key] = sanitizePayload(value);
    } else {
      // Otherwise, it's safe! Keep the original value.
      sanitized[key] = value;
    }
  }

  return sanitized;
}