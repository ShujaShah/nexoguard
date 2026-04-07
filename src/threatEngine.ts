// src/threatEngine.ts

// Basic SQL Injection patterns (e.g., UNION SELECT, DROP TABLE, ' OR '1'='1)
const SQLI_REGEX = /(?:\b(?:SELECT|UPDATE|INSERT|DELETE|DROP|ALTER|TRUNCATE|GRANT|REVOKE|UNION)\b)|(?:\b(?:--|#|\/\*|\*\/)\b)|(?:['"]\s*(?:OR|AND)\s*['"]?\d)/i;

// Basic Cross-Site Scripting (XSS) patterns (e.g., <script>, javascript:, onerror=)
const XSS_REGEX = /(?:<script.*?>.*?<\/script>)|(?:javascript:[a-z0-9_]+\()|(?:on[a-z]+\s*=\s*['"][^'"]*['"])/i;

export interface ThreatAssessment {
  isMalicious: boolean;
  tags: string[];
}

export function evaluateThreat(path: string, body: any): ThreatAssessment {
  const tags: string[] = [];
  
  // 1. Check the URL Path
  if (SQLI_REGEX.test(path)) tags.push('sql_injection_attempt');
  if (XSS_REGEX.test(path)) tags.push('xss_attempt');

  // 2. Check the JSON Body (if it exists)
  if (body && typeof body === 'object') {
    const bodyString = JSON.stringify(body);
    if (SQLI_REGEX.test(bodyString)) tags.push('sql_injection_attempt');
    if (XSS_REGEX.test(bodyString)) tags.push('xss_attempt');
  }

  return {
    // If we found any tags, it's malicious
    isMalicious: tags.length > 0,
    // Deduplicate tags in case they triggered in both path and body
    tags: Array.from(new Set(tags)) 
  };
}