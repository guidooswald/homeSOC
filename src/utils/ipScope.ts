import { PortInfo } from "../types/network";

export type IpScope = "self" | "lan" | "external" | "none";

function normalizeIpString(rawAddr: string): string {
  let s = rawAddr.trim();
  const zoneIdx = s.indexOf("%");
  if (zoneIdx >= 0) {
    s = s.slice(0, zoneIdx);
  }
  s = s.toLowerCase();
  if (s.startsWith("::ffff:")) {
    const mapped = s.slice(7);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(mapped)) {
      return mapped;
    }
  }
  return s;
}

function parseIpv4(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function parseIpv6FullGroups(ip: string): number[] | null {
  if (!ip.includes(":")) return null;
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const parsePart = (part: string) =>
    part === "" ? [] : part.split(":").map((h) => parseInt(h, 16));
  const left = parsePart(halves[0]);
  const right = halves.length === 2 ? parsePart(halves[1]) : [];
  if (
    left.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff) ||
    right.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)
  ) {
    return null;
  }
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function classifyIpScope(
  rawAddr: string | null | undefined,
  selfIps: ReadonlySet<string>
): IpScope {
  if (!rawAddr) return "none";
  const norm = normalizeIpString(rawAddr);
  if (!norm || norm === "—" || norm === "*") return "none";

  if (selfIps.has(norm)) return "self";

  const v4 = parseIpv4(norm);
  if (v4) {
    const [a, b] = v4;
    if (a === 127 || (a === 0 && b === 0 && v4[2] === 0 && v4[3] === 0)) {
      return "self";
    }
    if (
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      return "lan";
    }
    return "external";
  }

  const v6 = parseIpv6FullGroups(norm);
  if (v6) {
    const isZeroPrefix = v6.slice(0, 7).every((g) => g === 0);
    if (isZeroPrefix && (v6[7] === 0 || v6[7] === 1)) {
      return "self";
    }
    const g0 = v6[0];
    if (
      (g0 & 0xfe00) === 0xfc00 || // ULA fc00::/7
      (g0 & 0xffc0) === 0xfe80 || // Link-local fe80::/10
      (g0 & 0xff00) === 0xff00 // Multicast ff00::/8
    ) {
      return "lan";
    }
    return "external";
  }

  return "external";
}

export function ipScopeClass(scope: IpScope): string {
  switch (scope) {
    case "self":
      return "ip-self";
    case "lan":
      return "ip-lan";
    case "external":
      return "ip-external";
    default:
      return "muted";
  }
}

export function ipScopeLabel(scope: IpScope): string {
  switch (scope) {
    case "self":
      return "This machine / loopback IP";
    case "lan":
      return "Local network (LAN / private) IP";
    case "external":
      return "External / Internet IP";
    default:
      return "";
  }
}

const HTTP_PORT_SET = new Set([
  80, 81, 443, 631, 3000, 4000, 4443, 5000, 5001, 5601, 5800, 7443, 8000, 8001,
  8008, 8080, 8081, 8088, 8096, 8123, 8200, 8443, 8880, 8888, 9000, 9090, 9443,
  10000, 32400,
]);

const HTTPS_PORTS = new Set([443, 4443, 5001, 5986, 6443, 7443, 8443, 9443, 10443]);

export function sanitizeHttpUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

export function buildPortHttpUrl(ip: string, p: PortInfo): string | null {
  const host = ip.trim();
  if (!host || host === "—") return null;

  const svcLower = p.service.toLowerCase();
  const looksWeb =
    p.http_status !== null ||
    p.tls !== null ||
    HTTP_PORT_SET.has(p.port) ||
    svcLower.includes("http") ||
    svcLower.includes("web") ||
    svcLower.includes("admin") ||
    svcLower.includes("plex") ||
    svcLower.includes("jellyfin") ||
    svcLower.includes("home assistant") ||
    svcLower.includes("synology") ||
    svcLower.includes("ipp");

  if (!looksWeb) return null;

  const isHttps =
    p.tls !== null ||
    svcLower.includes("https") ||
    HTTPS_PORTS.has(p.port);
  const scheme = isHttps ? "https" : "http";
  const defaultPort = isHttps ? 443 : 80;
  const portSuffix = p.port === defaultPort ? "" : `:${p.port}`;

  return sanitizeHttpUrl(`${scheme}://${host}${portSuffix}/`);
}

export function buildIpWebUrl(
  rawAddr: string | null | undefined,
  port?: number | null
): string | null {
  if (!rawAddr) return null;
  const norm = normalizeIpString(rawAddr);
  if (!norm || norm === "—" || norm === "*" || norm === "0.0.0.0" || norm === "::") {
    return null;
  }

  const v4 = parseIpv4(norm);
  const v6 = v4 ? null : parseIpv6FullGroups(norm);
  if (!v4 && (!v6 || v6.every((g) => g === 0))) {
    return null;
  }

  const host = norm.includes(":") ? `[${norm}]` : norm;

  if (port != null && Number.isInteger(port) && port > 0 && port <= 65535) {
    const isHttps = HTTPS_PORTS.has(port);
    const scheme = isHttps ? "https" : "http";
    const defaultPort = isHttps ? 443 : 80;
    const portSuffix = port === defaultPort ? "" : `:${port}`;
    return `${scheme}://${host}${portSuffix}`;
  }

  const scope = classifyIpScope(norm, new Set());
  return `${scope === "external" ? "https" : "http"}://${host}`;
}

export function buildShodanHostUrl(
  rawAddr: string | null | undefined,
  port?: number | null
): string | null {
  if (!rawAddr) return null;
  const norm = normalizeIpString(rawAddr);
  if (!norm || norm === "—" || norm === "*" || norm === "0.0.0.0" || norm === "::") {
    return null;
  }

  const v4 = parseIpv4(norm);
  const v6 = v4 ? null : parseIpv6FullGroups(norm);
  if (!v4 && (!v6 || v6.every((g) => g === 0))) {
    return null;
  }

  if (classifyIpScope(norm, new Set()) !== "external") {
    return null;
  }

  const portAnchor =
    port != null && Number.isInteger(port) && port > 0 && port <= 65535
      ? `#${port}`
      : "";
  return `https://www.shodan.io/host/${norm}${portAnchor}`;
}
