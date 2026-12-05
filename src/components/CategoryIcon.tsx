export const DEVICE_CATEGORIES: readonly string[] = [
  "Router / Gateway",
  "Network Device",
  "Windows PC",
  "Linux / Server",
  "Apple Device",
  "Mobile / Randomized",
  "NAS / Storage",
  "Smart Home / IoT",
  "Media / TV",
  "Printer",
  "Camera / NVR",
  "Gaming / Console",
  "VM / Container",
  "Unknown",
];

type IconKind =
  | "router"
  | "network"
  | "windows"
  | "linux"
  | "apple"
  | "mobile"
  | "nas"
  | "iot"
  | "media"
  | "printer"
  | "camera"
  | "gaming"
  | "vm"
  | "unknown";

function resolveIconKind(category: string): IconKind {
  const c = category.trim().toLowerCase();
  if (c === "router / gateway" || c.includes("router") || c.includes("gateway") || c.includes("modem") || c.includes("firewall")) {
    return "router";
  }
  if (c === "network device" || c.includes("switch") || c.includes("access point") || c.includes("mesh") || c.includes("wifi") || c.includes("network")) {
    return "network";
  }
  if (c === "windows pc" || c.includes("windows") || c.includes("workstation") || c.includes("desktop") || c === "pc") {
    return "windows";
  }
  if (c === "linux / server" || c.includes("linux") || c.includes("server") || c.includes("ubuntu") || c.includes("debian") || c.includes("pi")) {
    return "linux";
  }
  if (c === "apple device" || c.includes("apple") || c.includes("mac") || c.includes("iphone") || c.includes("ipad")) {
    return "apple";
  }
  if (c === "mobile / randomized" || c.includes("mobile") || c.includes("phone") || c.includes("android") || c.includes("tablet") || c.includes("laptop")) {
    return "mobile";
  }
  if (c === "nas / storage" || c.includes("nas") || c.includes("storage") || c.includes("synology") || c.includes("disk")) {
    return "nas";
  }
  if (c === "smart home / iot" || c.includes("smart") || c.includes("iot") || c.includes("sensor") || c.includes("hue") || c.includes("light")) {
    return "iot";
  }
  if (c === "media / tv" || c.includes("media") || c.includes("tv") || c.includes("speaker") || c.includes("audio") || c.includes("cast")) {
    return "media";
  }
  if (c === "printer" || c.includes("print") || c.includes("scanner")) {
    return "printer";
  }
  if (c === "camera / nvr" || c.includes("cam") || c.includes("nvr") || c.includes("doorbell")) {
    return "camera";
  }
  if (c === "gaming / console" || c.includes("game") || c.includes("gaming") || c.includes("console") || c.includes("xbox") || c.includes("playstation") || c.includes("nintendo")) {
    return "gaming";
  }
  if (c === "vm / container" || c.includes("vm") || c.includes("docker") || c.includes("container") || c.includes("hyper-v")) {
    return "vm";
  }
  return "unknown";
}

export function categoryIconTone(category: string): string {
  switch (resolveIconKind(category)) {
    case "router":
    case "network":
      return "cat-tone-accent";
    case "iot":
    case "nas":
    case "linux":
      return "cat-tone-safe";
    case "camera":
    case "mobile":
      return "cat-tone-warn";
    case "unknown":
      return "cat-tone-muted";
    default:
      return "cat-tone-primary";
  }
}

export function CategoryIcon({
  category,
  size = 15,
}: {
  category: string;
  size?: number;
}) {
  const kind = resolveIconKind(category);
  const common = {
    width: size,
    height: size,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.4,
    strokeLinecap: "square" as const,
    strokeLinejoin: "miter" as const,
    "aria-hidden": true,
  };

  switch (kind) {
    case "router":
      return (
        <svg {...common}>
          <rect x="2" y="9" width="12" height="5" />
          <path d="M5 9V4M11 9V4" />
          <path d="M3.5 3.5a2.2 2.2 0 0 1 3 0M9.5 3.5a2.2 2.2 0 0 1 3 0" />
          <line x1="4.5" y1="11.5" x2="6.5" y2="11.5" />
          <line x1="9.5" y1="11.5" x2="11.5" y2="11.5" />
        </svg>
      );
    case "network":
      return (
        <svg {...common}>
          <rect x="1.5" y="5.5" width="13" height="5" />
          <line x1="4" y1="8" x2="4" y2="8.2" />
          <line x1="6.5" y1="8" x2="6.5" y2="8.2" />
          <line x1="9" y1="8" x2="9" y2="8.2" />
          <line x1="12" y1="8" x2="12" y2="8.2" />
          <path d="M8 2v3.5M4 10.5V14M12 10.5V14" />
        </svg>
      );
    case "windows":
      return (
        <svg {...common}>
          <rect x="2" y="2.5" width="12" height="9" />
          <line x1="8" y1="2.5" x2="8" y2="11.5" />
          <line x1="2" y1="7" x2="14" y2="7" />
          <line x1="5" y1="14" x2="11" y2="14" />
        </svg>
      );
    case "linux":
      return (
        <svg {...common}>
          <rect x="2" y="2" width="12" height="3.5" />
          <rect x="2" y="6.25" width="12" height="3.5" />
          <rect x="2" y="10.5" width="12" height="3.5" />
          <line x1="4.2" y1="3.75" x2="5.5" y2="3.75" />
          <line x1="4.2" y1="8" x2="5.5" y2="8" />
          <line x1="4.2" y1="12.25" x2="5.5" y2="12.25" />
        </svg>
      );
    case "apple":
      return (
        <svg {...common}>
          <rect x="2" y="2.5" width="12" height="8.5" rx="1" />
          <line x1="6" y1="11" x2="5" y2="14" />
          <line x1="10" y1="11" x2="11" y2="14" />
          <line x1="4" y1="14" x2="12" y2="14" />
        </svg>
      );
    case "mobile":
      return (
        <svg {...common}>
          <rect x="4.5" y="1.5" width="7" height="13" />
          <line x1="6.5" y1="3.5" x2="9.5" y2="3.5" />
          <line x1="7.5" y1="12.5" x2="8.5" y2="12.5" />
        </svg>
      );
    case "nas":
      return (
        <svg {...common}>
          <rect x="2.5" y="2" width="11" height="12" />
          <line x1="6" y1="2" x2="6" y2="14" />
          <line x1="10" y1="2" x2="10" y2="14" />
          <line x1="4" y1="11.5" x2="4.4" y2="11.5" />
          <line x1="8" y1="11.5" x2="8.4" y2="11.5" />
          <line x1="11.7" y1="11.5" x2="12.1" y2="11.5" />
        </svg>
      );
    case "iot":
      return (
        <svg {...common}>
          <polygon points="8,2 14,7 14,14 2,14 2,7" />
          <rect x="6.5" y="9" width="3" height="5" />
        </svg>
      );
    case "media":
      return (
        <svg {...common}>
          <rect x="1.5" y="3" width="13" height="8.5" />
          <polygon points="6.5,5.2 10.5,7.25 6.5,9.3" />
          <line x1="5" y1="13.8" x2="11" y2="13.8" />
        </svg>
      );
    case "printer":
      return (
        <svg {...common}>
          <rect x="4.5" y="2" width="7" height="3.5" />
          <rect x="2" y="5.5" width="12" height="5" />
          <rect x="4.5" y="9.5" width="7" height="4.5" />
        </svg>
      );
    case "camera":
      return (
        <svg {...common}>
          <rect x="1.5" y="4.5" width="9.5" height="6.5" />
          <polygon points="11,6.5 14.5,4.5 14.5,11 11,9" />
          <circle cx="5.5" cy="7.75" r="1.4" />
        </svg>
      );
    case "gaming":
      return (
        <svg {...common}>
          <rect x="1.5" y="4.5" width="13" height="7" rx="1.5" />
          <path d="M5 6.5v3M3.5 8h3" />
          <line x1="10.2" y1="7.2" x2="10.4" y2="7.2" />
          <line x1="12" y1="8.8" x2="12.2" y2="8.8" />
        </svg>
      );
    case "vm":
      return (
        <svg {...common}>
          <rect x="2" y="2" width="8.5" height="8.5" />
          <rect x="5.5" y="5.5" width="8.5" height="8.5" />
        </svg>
      );
    default:
      return (
        <svg {...common}>
          <rect x="2.5" y="2.5" width="11" height="11" />
          <path d="M6.2 6.2a1.8 1.8 0 1 1 2.7 1.5c-.6.4-.9.8-.9 1.6" />
          <line x1="8" y1="11.8" x2="8" y2="12" />
        </svg>
      );
  }
}
