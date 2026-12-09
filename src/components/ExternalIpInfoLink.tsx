import { useUrlOpener } from "../context/UrlOpenContext";
import { buildShodanHostUrl } from "../utils/ipScope";

interface ExternalIpInfoLinkProps {
  addr: string | null | undefined;
  port?: number | null;
}

export function ExternalIpInfoLink({ addr, port }: ExternalIpInfoLinkProps) {
  const { openUrlPrompt } = useUrlOpener();
  const href = buildShodanHostUrl(addr, port);
  if (!href) return null;

  const cleanAddr = addr?.trim() ?? "";
  const label =
    port != null && Number.isInteger(port) && port > 0 && port <= 65535
      ? `${cleanAddr}:${port}`
      : cleanAddr;

  return (
    <a
      className="ip-info-link"
      href={href}
      onClick={(e) => {
        e.preventDefault();
        e.stopPropagation();
        openUrlPrompt(href, `SHODAN HOST LOOKUP · ${label}`);
      }}
      aria-label={`Lookup ${label} on Shodan`}
      title={`Inspect ${label} on Shodan — owner/ASN, open ports, service banners, TLS certs & CVEs`}
    >
      <svg
        width="12"
        height="12"
        viewBox="0 0 16 16"
        fill="none"
        aria-hidden="true"
      >
        <circle cx="8" cy="8" r="6.75" stroke="currentColor" strokeWidth="1.4" />
        <circle cx="8" cy="4.8" r="1" fill="currentColor" />
        <path
          d="M8 7.2V11.6"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
        />
      </svg>
    </a>
  );
}
