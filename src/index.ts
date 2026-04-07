// src/index.ts

import geoip from 'geoip-lite';
import { UAParser } from 'ua-parser-js';
import { sanitizePayload } from './sanitizer';
import { evaluateThreat } from './threatEngine';

// ==========================================
// 1. Configuration Interface
// ==========================================
export interface NexoGuardConfig {
  apiKey: string;
  ingestUrl?: string;
  flushIntervalMs?: number;
  maxRequestsPerMinute?: number;
}

// ==========================================
// 2. The Main NexoGuard Class
// ==========================================
export class NexoGuard {
  // Core config
  private apiKey: string;
  private ingestUrl: string | null;
  private flushIntervalMs: number;
  
  // Telemetry state
  private logBuffer: any[] = [];
  private timer: NodeJS.Timeout | null = null;
  
  // Rate Limiting state
  private maxRequestsPerMinute: number;
  private rateLimits = new Map<string, { count: number; resetTime: number }>();

  constructor(config: NexoGuardConfig) {
    if (!config.apiKey) {
      throw new Error("NexoGuard: apiKey is required.");
    }
    
    this.apiKey = config.apiKey;
    this.ingestUrl = config.ingestUrl || null;
    this.flushIntervalMs = config.flushIntervalMs || 5000;
    this.maxRequestsPerMinute = config.maxRequestsPerMinute || 100;

    console.log(`[NexoGuard] Shield activated. Key: ${this.apiKey.substring(0, 5)}***`);

    // Start background transporter if an ingest URL is provided
    if (this.ingestUrl) {
      this.startBackgroundTransporter();
    } else {
      console.warn('[NexoGuard] No ingestUrl provided. Logs will only print to console.');
    }
  }

  // ==========================================
  // 3. The Background Transporter
  // ==========================================
  private startBackgroundTransporter() {
    this.timer = setInterval(() => this.flushLogs(), this.flushIntervalMs);
    this.timer.unref(); // Allows the Node process to exit gracefully
  }

  private async flushLogs() {
    if (this.logBuffer.length === 0) return;

    // Copy and clear the buffer instantly
    const payload = [...this.logBuffer];
    this.logBuffer = [];

    const requestBody = JSON.stringify({
      apiKey: this.apiKey,
      logs: payload
    });

    try {
      const response = await fetch(this.ingestUrl as string, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: requestBody
      });

      if (!response.ok) {
        console.error(`[NexoGuard] Failed to send telemetry. Status: ${response.status}`);
      } else {
        console.log(`[NexoGuard] Successfully transmitted ${payload.length} logs to HQ.`);
      }
    } catch (error: any) {
      console.error(`[NexoGuard] Network error transmitting logs: ${error.message}`);
    }
  }

  // ==========================================
  // 4. The Rate Limiter Logic
  // ==========================================
  private isRateLimited(ip: string): boolean {
    const now = Date.now();
    const record = this.rateLimits.get(ip);

    // New IP
    if (!record) {
      this.rateLimits.set(ip, { count: 1, resetTime: now + 60000 });
      return false;
    }

    // Existing IP, but their 60-second window has expired (Reset)
    if (now > record.resetTime) {
      this.rateLimits.set(ip, { count: 1, resetTime: now + 60000 });
      return false;
    }

    // Still within the time window, increment their count
    record.count++;
    
    // Check if they breached the limit
    return record.count > this.maxRequestsPerMinute;
  }

  // ==========================================
  // 5. The Core Interceptor Middleware
  // ==========================================
  public protect() {
    return (req: any, res: any, next: Function) => {
      const startTime = process.hrtime();

      // Extract context
      const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
      const cleanIp = Array.isArray(ip) ? ip[0] : ip.split(',')[0].trim();
      const path = req.originalUrl || req.url;

      // --- FIREWALL LAYER 1: RATE LIMITER ---
      if (this.isRateLimited(cleanIp)) {
        res.status(429).json({
          error: "NexoGuard: Too many requests. Please try again later.",
          ref: Date.now()
        });
        console.warn(`[NexoGuard] Blocked IP (Rate Limit): ${cleanIp}`);
        return; // Drop request
      }

      // --- FIREWALL LAYER 2: THREAT ENGINE ---
      const threat = evaluateThreat(path, req.body);
      
      const userAgentString = req.headers['user-agent'] || '';
      const parser = new UAParser(userAgentString);
      const browser = parser.getBrowser();
      const os = parser.getOS();
      const geo = geoip.lookup(cleanIp);

      if (threat.isMalicious) {
        res.status(403).json({
          error: "NexoGuard: Request blocked due to malicious payload.",
          ref: Date.now()
        });

        // Log the blocked attack
        const logEntry = {
          timestamp: new Date().toISOString(),
          request: {
            ip: cleanIp,
            method: req.method,
            path: path,
            browser: browser.name || 'Unknown',
            os: os.name || 'Unknown',
            country: geo ? geo.country : 'Unknown',
          },
          threat_intel: {
            was_blocked: true,
            tags: threat.tags
          },
          payload: {
            headers: sanitizePayload(req.headers),
            body: req.body ? sanitizePayload(req.body) : null,
          },
          response: {
            statusCode: 403,
            latency_ms: 0 // Blocked instantly
          }
        };

        this.logBuffer.push(logEntry);
        if (!this.ingestUrl) console.log('[NexoGuard BLOCKED ATTACK]:', JSON.stringify(logEntry, null, 2));
        
        return; // Drop request
      }

      // --- SAFE TRAFFIC: Log successful response ---
      res.on('finish', () => {
        const diff = process.hrtime(startTime);
        const latencyMs = (diff[0] * 1e3 + diff[1] * 1e-6).toFixed(2);

        const logEntry = {
          timestamp: new Date().toISOString(),
          request: {
            ip: cleanIp,
            method: req.method,
            path: path,
            browser: browser.name || 'Unknown',
            os: os.name || 'Unknown',
            country: geo ? geo.country : 'Unknown',
          },
          threat_intel: {
            was_blocked: false,
            tags: []
          },
          payload: {
            headers: sanitizePayload(req.headers),
            body: req.body ? sanitizePayload(req.body) : null,
          },
          response: {
            statusCode: res.statusCode,
            latency_ms: Number(latencyMs)
          }
        };

        this.logBuffer.push(logEntry);
        if (!this.ingestUrl) console.log('[NexoGuard Traffic Log]:', JSON.stringify(logEntry, null, 2));
      });

      // Passed all checks! Let the app handle it.
      next();
    };
  }
}

// ==========================================
// 6. Factory Export
// ==========================================
export function initNexoGuard(config: NexoGuardConfig) {
  return new NexoGuard(config);
}