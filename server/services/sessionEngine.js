import { v4 as uuidv4 } from 'uuid';

/**
 * Session Engine — Groups raw packets into VoIP sessions.
 *
 * Uses 5-tuple (src_ip, dst_ip, src_port, dst_port, protocol) as session key.
 * Sessions are split when the idle gap between consecutive packets exceeds
 * the configurable timeout (default 30 seconds).
 */

const DEFAULT_IDLE_TIMEOUT_MS = 30000; // 30 seconds

// Known VoIP protocol detection
const VOIP_PROTOCOLS = {
  STUN: { ports: [3478, 3479, 5349], name: 'STUN' },
  SIP:  { ports: [5060, 5061], name: 'SIP' },
  RTP:  { detect: (port) => port >= 1024 && port <= 65535 && port % 2 === 0, name: 'RTP' },
  RTCP: { detect: (port) => port >= 1025 && port <= 65535 && port % 2 === 1, name: 'RTCP' },
};

/**
 * Detect the VoIP protocol for a packet based on ports and transport.
 */
function detectProtocol(srcPort, dstPort, transport) {
  for (const [, proto] of Object.entries(VOIP_PROTOCOLS)) {
    if (proto.ports) {
      if (proto.ports.includes(srcPort) || proto.ports.includes(dstPort)) {
        return `${proto.name}/${transport}`;
      }
    }
  }
  // If on even port and UDP, likely RTP
  if (transport === 'UDP' && VOIP_PROTOCOLS.RTP.detect(dstPort)) {
    return `RTP/${transport}`;
  }
  return transport;
}

/**
 * Generate a canonical session key from a packet's 5-tuple.
 * The key is ordered so that (A→B) and (B→A) map to the same session.
 */
function makeSessionKey(packet) {
  const { srcIp, dstIp, srcPort, dstPort, protocol } = packet;
  // Normalize direction: sort by IP, then port
  const forward = `${srcIp}:${srcPort}`;
  const reverse = `${dstIp}:${dstPort}`;
  if (forward < reverse) {
    return `${srcIp}|${srcPort}|${dstIp}|${dstPort}|${protocol}`;
  }
  return `${dstIp}|${dstPort}|${srcIp}|${srcPort}|${protocol}`;
}

/**
 * Group an array of raw packets into sessions.
 *
 * @param {Array} packets - Array of packet objects:
 *   { timestamp: number (ms), srcIp, dstIp, srcPort, dstPort, protocol: 'UDP'|'TCP', length: number }
 * @param {Object} options
 * @param {number} options.idleTimeoutMs - Max idle gap before splitting a session (default 30s)
 * @param {string} options.localIp - Local IP for direction detection (optional)
 * @param {string} options.captureId - Capture ID to associate sessions with
 * @param {string} options.source - Source type: 'live', 'pcap', 'manual', 'simulate'
 * @param {string} options.sourceFile - Source filename (for PCAP uploads)
 * @returns {Array} Array of session objects ready for DB insertion
 */
export function groupPacketsIntoSessions(packets, options = {}) {
  const {
    idleTimeoutMs = DEFAULT_IDLE_TIMEOUT_MS,
    localIp = null,
    captureId = uuidv4(),
    source = 'unknown',
    sourceFile = null,
  } = options;

  if (!packets || packets.length === 0) return [];

  // Sort packets by timestamp
  const sorted = [...packets].sort((a, b) => a.timestamp - b.timestamp);

  // Group by 5-tuple key, splitting on idle timeout
  const sessionMap = new Map(); // key → array of session builders

  for (const pkt of sorted) {
    const key = makeSessionKey(pkt);
    const ts = pkt.timestamp;

    if (!sessionMap.has(key)) {
      sessionMap.set(key, []);
    }

    const sessions = sessionMap.get(key);
    const lastSession = sessions.length > 0 ? sessions[sessions.length - 1] : null;

    // Check if this packet belongs to the current session or starts a new one
    if (lastSession && (ts - lastSession.lastSeen) <= idleTimeoutMs) {
      // Extend current session
      lastSession.packets.push(pkt);
      lastSession.lastSeen = ts;
      lastSession.byteCount += pkt.length || 0;
    } else {
      // Start new session
      sessions.push({
        packets: [pkt],
        firstSeen: ts,
        lastSeen: ts,
        byteCount: pkt.length || 0,
        srcIp: pkt.srcIp,
        dstIp: pkt.dstIp,
        srcPort: pkt.srcPort,
        dstPort: pkt.dstPort,
        protocol: pkt.protocol,
      });
    }
  }

  // Flatten and compute final session objects
  const results = [];
  for (const [, sessions] of sessionMap) {
    for (const sess of sessions) {
      const detectedProtocol = detectProtocol(sess.srcPort, sess.dstPort, sess.protocol);
      const direction = detectDirection(sess.srcIp, sess.dstIp, localIp);
      const durationMs = sess.lastSeen - sess.firstSeen;

      results.push({
        id: uuidv4(),
        capture_id: captureId,
        source,
        source_file: sourceFile,
        src_ip: sess.srcIp,
        dst_ip: sess.dstIp,
        src_port: sess.srcPort,
        dst_port: sess.dstPort,
        protocol: detectedProtocol,
        packet_count: sess.packets.length,
        byte_count: sess.byteCount,
        first_seen: new Date(sess.firstSeen).toISOString(),
        last_seen: new Date(sess.lastSeen).toISOString(),
        duration_ms: durationMs,
        direction,
      });
    }
  }

  // Sort results by first_seen
  results.sort((a, b) => new Date(a.first_seen) - new Date(b.first_seen));

  return results;
}

/**
 * Detect direction based on local IP.
 */
function detectDirection(srcIp, dstIp, localIp) {
  if (!localIp) return 'unknown';
  if (srcIp === localIp) return 'outbound';
  if (dstIp === localIp) return 'inbound';
  return 'unknown';
}

/**
 * Check if an IP is private/reserved (RFC 1918 + loopback + link-local).
 */
export function isPrivateIp(ip) {
  if (!ip) return true;
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4) return true;
  // 10.0.0.0/8
  if (parts[0] === 10) return true;
  // 172.16.0.0/12
  if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
  // 192.168.0.0/16
  if (parts[0] === 192 && parts[1] === 168) return true;
  // 127.0.0.0/8
  if (parts[0] === 127) return true;
  // 169.254.0.0/16 (link-local)
  if (parts[0] === 169 && parts[1] === 254) return true;
  // 0.0.0.0
  if (parts[0] === 0) return true;
  // 255.255.255.255
  if (parts.every(p => p === 255)) return true;
  return false;
}

/**
 * Generate simulated VoIP sessions for demo/training mode.
 */
export function generateSimulatedSessions(captureId, count = 8) {
  const serverIps = [
    '157.240.1.63', '157.240.3.53', '31.13.72.52', '31.13.72.53',
    '157.240.12.35', '157.240.229.174', '185.60.218.53', '102.132.101.6',
    '157.240.1.18', '157.240.20.53', '31.13.64.51', '157.240.199.63',
  ];
  const protocols = ['STUN/UDP', 'RTP/UDP', 'SIP/TCP', 'STUN/UDP', 'RTP/UDP'];
  const directions = ['outbound', 'inbound', 'outbound', 'inbound', 'unknown'];

  const sessions = [];
  const now = Date.now();

  for (let i = 0; i < count; i++) {
    const startOffset = Math.floor(Math.random() * 600000); // within last 10 min
    const duration = 5000 + Math.floor(Math.random() * 120000); // 5s – 2min
    const serverIp = serverIps[Math.floor(Math.random() * serverIps.length)];
    const protocol = protocols[Math.floor(Math.random() * protocols.length)];

    sessions.push({
      id: uuidv4(),
      capture_id: captureId,
      source: 'simulate',
      source_file: null,
      src_ip: '192.168.1.' + (100 + Math.floor(Math.random() * 50)),
      dst_ip: serverIp,
      src_port: 1024 + Math.floor(Math.random() * 60000),
      dst_port: protocol.includes('STUN') ? 3478 : protocol.includes('SIP') ? 5060 : 1024 + Math.floor(Math.random() * 30000) * 2,
      protocol,
      packet_count: 50 + Math.floor(Math.random() * 2000),
      byte_count: 5000 + Math.floor(Math.random() * 500000),
      first_seen: new Date(now - startOffset).toISOString(),
      last_seen: new Date(now - startOffset + duration).toISOString(),
      duration_ms: duration,
      direction: directions[Math.floor(Math.random() * directions.length)],
    });
  }

  return sessions.sort((a, b) => new Date(a.first_seen) - new Date(b.first_seen));
}
