# HomeSOC — Microsoft Store Listing Metadata

## Identity (Reserved in Partner Center)
- **App Name:** homeSOC
- **Store ID:** `9NFLDWLSMKF4`
- **Partner Center:** `https://partner.microsoft.com/de-de/dashboard/products/9NFLDWLSMKF4/overview`
- **Package/Identity/Name:** `guidooswald.homeSOC`
- **Package/Identity/Publisher:** `CN=4B938E11-DD71-4D17-BB73-B7B777963388`
- **Package Family Name (PFN):** `guidooswald.homeSOC_dn6k6q18p8x6c`
- **Publisher Display Name:** `guidooswald`
- **Version:** `0.2.0.0` (matches `0.2.0`)
- **Architecture:** `x64`
- **Category:** Utilities & tools → Networking / Security
- **Privacy Policy:** Required if declaring network/internet capabilities in Partner Center.
- **Pricing:** Free (or configure in Partner Center)
- **Age Rating:** IARC (no violence, no user-generated content, no gambling)
- **Restricted Capability Note:** Declares `runFullTrust` (standard for Win32 desktop utilities using Win32 IP Helper, WLAN, and ETW APIs).

---

## English (`en-US`)

**Short Description:**
Local Windows 11 network security operations center for LAN discovery, live per-process traffic monitoring, and Wi-Fi spectrum analysis.

**Description:**
HomeSOC is a fast, native Windows 11 desktop utility that gives you clear visibility into your home network, local processes, and wireless environment—all in a crisp, keyboard-friendly TUI-inspired interface with both Dark and Bright themes.

Key Features:
• LAN Host Discovery & Trust Tracking: Scan your local subnet using ARP, ICMP, NetBIOS, mDNS, SSDP/UPnP, and DHCP fingerprinting to identify devices, vendors, hostnames, and open ports. Mark hosts as Safe, Unknown, Suspicious, or Untrusted, and keep persistent inventory notes.
• Deep Device Investigation: Inspect individual hosts with HTTP/TLS metadata, SNMP, SMB2, WS-Discovery, and privacy-conscious 24-bit OUI vendor lookup.
• Real-Time Per-Process Traffic, Sockets & Security Checks: Monitor live network throughput and historical traffic graphs per Windows process via ETW, evaluate offline Authenticode/Catalog signatures and heuristic risk scores (plus click-only SHA-256 reputation lookups against Team Cymru MHR, CIRCL Hashlookup, and optional VirusTotal/MalwareBazaar keys), inspect open and recently closed (30-minute) TCP/UDP sockets with accumulated byte counters, filter by ALL_IP / NO_LOC / NO_LAN / RISKY, and search/sort connections instantly.
• Live System Telemetry: Track overall network traffic (2/3 dock) alongside real-time host CPU utilization (1/3 dock).
• Wi-Fi Spectrum Analyzer: View 2.4 GHz, 5 GHz, and 6 GHz channel utilization, overlap warnings, DFS radar markers, and clear-channel recommendations.
• Real-Time LAN & Router Watchdogs (04: WATCHDOG): Continuous 5-second local ARP/gateway spoof guard, router UPnP IGD port-forward audit with one-click delete, VPN-aware DNS & hosts file guard (plus click-only DoH verification), rogue DHCP monitoring (Option 54 + active probe), host metadata enrichment with likely-cause explanations, ignore rules, and native Windows toast alerts.
• Baseline Drift Check: Snapshot a clean LAN baseline to flag new/missing hosts, MAC takeovers, newly opened ports, and TLS certificate changes.
• Backup & Restore: Export and import your device inventory and scan snapshots as JSON using the native Windows Save As dialog.

HomeSOC runs locally on your machine with no cloud account required.

**What's New (v0.2.0):**
Added 04: WATCHDOG real-time LAN & router watchdogs (ARP/gateway spoof guard, router UPnP IGD port-forward audit & kill switch, DNS/hosts guard with click-only DoH check, rogue DHCP detection, host metadata & likely-cause explanations, Windows toast alerts), LAN Baseline Drift Check, SYSTEM/PPL & Windows Service process inspection, MIT license, and a Microsoft Store rating button.

**Search Terms:**
network scanner, LAN monitor, Wi-Fi analyzer, process traffic, socket monitor, home security, netops

---

## German (`de-DE`)

**Kurzbeschreibung:**
Lokales Netzwerk-Sicherheitscenter für Windows 11 zur LAN-Geräteerkennung, Live-Prozess-Traffic-Analyse und WLAN-Spektrumanalyse.

**Beschreibung:**
HomeSOC ist ein schnelles, natives Windows-11-Werkzeug für volle Transparenz in deinem Heimnetzwerk, deinen lokalen Prozessen und deiner WLAN-Umgebung – präsentiert in einer übersichtlichen, tastaturfreundlichen Oberfläche mit Dunkel- und Hell-Design.

Hauptfunktionen:
• LAN-Geräteerkennung & Vertrauensverwaltung: Scanne dein lokales Subnetz per ARP, ICMP, NetBIOS, mDNS, SSDP/UPnP und DHCP-Fingerprinting, um Geräte, Hersteller, Hostnamen und offene Ports zu erkennen. Bewerte Geräte als Sicher, Unbekannt, Verdächtig oder Nicht vertrauenswürdig und speichere eigene Notizen.
• Tiefenanalyse einzelner Geräte: Prüfe HTTP-/TLS-Metadaten, SNMP, SMB2, WS-Discovery sowie datenschutzfreundliche 24-Bit-OUI-Herstellerabfragen.
• Live-Prozess-Traffic, Sockets & Sicherheitsprüfung: Überwache Bandbreite und Verlaufsdiagramme pro Windows-Prozess via ETW, prüfe Authenticode-/Katalog-Signaturen sowie Heuristiken komplett offline (mit optionalem Klick-basiertem SHA-256-Abgleich über Team Cymru MHR, CIRCL Hashlookup sowie optionales VirusTotal/MalwareBazaar), inspiziere offene und kürzlich geschlossene (30 Min.) TCP/UDP-Sockets samt kumulierten Byte-Zählern, filtere nach ALL_IP / NO_LOC / NO_LAN / RISKY und durchsuche/sortiere Verbindungen direkt.
• System-Telemetrie: Gesamtnetzwerkverkehr und Host-CPU-Auslastung übersichtlich nebeneinander im unteren Dock.
• WLAN-Spektrumanalyse: Visualisiere 2,4-GHz-, 5-GHz- und 6-GHz-Kanäle, Überlappungen, DFS-Radarkanäle und Kanalempfehlungen.
• Echtzeit-LAN- & Router-Wächter (04: WATCHDOG): Kontinuierlicher lokaler 5-Sekunden-ARP-/Gateway-Spoofing-Schutz, Router-UPnP-IGD-Portweiterleitungs-Audit mit Ein-Klick-Löschung, VPN-bewusste DNS- & Hosts-Überwachung (inkl. Klick-basierter DoH-Prüfung), Rogue-DHCP-Erkennung (Option 54 + aktiver Probe), Host-Metadaten samt wahrscheinlicher Ursachen, Ignorier-Regeln und native Windows-Toast-Benachrichtigungen.
• Baseline-Drift-Prüfung: Speichere eine saubere LAN-Baseline, um neue/fehlende Geräte, MAC-Übernahmen, neue Ports und geänderte TLS-Zertifikate sofort zu erkennen.
• Backup & Wiederherstellung: Exportiere und importiere Geräteinventar und Scans als JSON über den nativen Windows-Speichern-Dialog.

HomeSOC läuft lokal auf deinem PC – ohne Cloud-Konto.

**Neuigkeiten (v0.2.0):**
Neu: 04: WATCHDOG Echtzeit-Überwachung (ARP/Gateway-Spoofing, UPnP-IGD-Audit & Löschung, DNS/Hosts mit Klick-DoH-Check, Rogue-DHCP, Host-Metadaten & mögliche Ursachen, Windows-Toast-Benachrichtigungen), LAN-Baseline-Drift-Prüfung, SYSTEM-/PPL- & Windows-Dienst-Analyse, MIT-Lizenz und Bewertungs-Button für den Microsoft Store.

**Suchbegriffe:**
Netzwerkscanner, LAN Monitor, WLAN Analyzer, Prozess-Traffic, Socket-Monitor, Heimnetzwerk, Sicherheit

---

## Spanish (`es-ES`)

**Descripción corta:**
Centro local de seguridad de red para Windows 11: descubrimiento LAN, monitoreo de tráfico por proceso y análisis de espectro Wi-Fi.

**Descripción:**
HomeSOC es una utilidad nativa y rápida para Windows 11 que ofrece visibilidad total sobre tu red doméstica, los procesos locales y el entorno inalámbrico, con una interfaz clara inspirada en terminal y temas Oscuro y Claro.

Características principales:
• Descubrimiento de hosts LAN y confianza: Escanea tu subred local mediante ARP, ICMP, NetBIOS, mDNS, SSDP/UPnP y huellas DHCP para identificar dispositivos, fabricantes, nombres de host y puertos abiertos. Clasifica equipos como Seguros, Desconocidos, Sospechosos o No confiables con notas persistentes.
• Investigación profunda de dispositivos: Inspecciona metadatos HTTP/TLS, SNMP, SMB2, WS-Discovery y búsqueda de fabricante por prefijo OUI de 24 bits respetuosa con la privacidad.
• Tráfico por proceso, sockets y verificación de seguridad en tiempo real: Supervisa el tráfico y los gráficos históricos por proceso de Windows mediante ETW, evalúa firmas Authenticode/catálogo y heurísticas de riesgo sin conexión (más consulta SHA-256 opcional solo al hacer clic en Team Cymru MHR, CIRCL Hashlookup y claves opcionales de VirusTotal/MalwareBazaar), revisa sockets TCP/UDP abiertos y cerrados recientemente (30 min) con contadores acumulados, filtra por ALL_IP / NO_LOC / NO_LAN / RISKY y busca/ordena conexiones al instante.
• Telemetría del sistema: Tráfico de red global y uso de CPU en tiempo real en el panel inferior.
• Analizador de espectro Wi-Fi: Visualiza canales de 2,4 GHz, 5 GHz y 6 GHz, solapamientos, canales DFS y recomendaciones de canal óptimo.
• Guardianes LAN y de router en tiempo real (04: WATCHDOG): Protección ARP/gateway cada 5 s, auditoría UPnP IGD de puertos del router con eliminación directa, control DNS y archivo hosts consciente de VPN (más verificación DoH bajo clic), detección de servidores DHCP no autorizados (Opción 54 + sonda activa), metadatos de host con posibles explicaciones, reglas de exclusión y notificaciones toast nativas de Windows.
• Control de deriva de línea base: Guarda una línea base LAN limpia para detectar equipos nuevos o ausentes, cambios de MAC, nuevos puertos y cambios en certificados TLS.
• Copia de seguridad y restauración: Exporta e importa tu inventario y escaneos en formato JSON mediante el diálogo nativo de Windows.

HomeSOC funciona localmente en tu equipo sin requerir cuenta en la nube.

**Novedades (v0.2.0):**
Nuevo: 04: WATCHDOG en tiempo real (ARP/gateway, auditoría y borrado UPnP IGD, DNS/hosts con DoH solo bajo clic, DHCP no autorizado, metadatos de host y posibles causas, alertas toast de Windows), comprobación de deriva de línea base, inspección de procesos SYSTEM/PPL y servicios de Windows, licencia MIT y botón de valoración en Microsoft Store.

**Palabras clave:**
escáner de red, monitor LAN, analizador Wi-Fi, tráfico de procesos, sockets, seguridad doméstica

---

## French (`fr-FR`)

**Description courte :**
Centre local de sécurité réseau pour Windows 11 : découverte LAN, suivi du trafic par processus et analyse du spectre Wi-Fi.

**Description:**
HomeSOC est un utilitaire Windows 11 natif et rapide qui offre une visibilité claire sur votre réseau domestique, vos processus locaux et votre environnement sans fil, dans une interface ergonomique au clavier avec thèmes Sombre et Clair.

Fonctionnalités clés :
• Découverte LAN & gestion de confiance : Analysez votre sous-réseau via ARP, ICMP, NetBIOS, mDNS, SSDP/UPnP et empreintes DHCP pour identifier les appareils, fabricants, noms d'hôte et ports ouverts. Classez les hôtes en Sûr, Inconnu, Suspect ou Non fiable avec des notes persistantes.
• Investigation approfondie : Inspectez les métadonnées HTTP/TLS, SNMP, SMB2, WS-Discovery et la recherche constructeur par préfixe OUI 24 bits respectueuse de la vie privée.
• Trafic par processus, sockets et contrôle de sécurité en temps réel : Suivez le débit et l'historique par processus Windows via ETW, évaluez hors ligne les signatures Authenticode/catalogue et les heuristiques de risque (avec vérification SHA-256 sur clic uniquement via Team Cymru MHR, CIRCL Hashlookup et clés VirusTotal/MalwareBazaar optionnelles), inspectez les sockets TCP/UDP ouverts et récemment fermés (30 min) avec compteurs cumulés, filtrez par ALL_IP / NO_LOC / NO_LAN / RISKY et recherchez/triez les connexions instantanément.
• Télémétrie système : Trafic réseau global et utilisation CPU en direct dans la barre inférieure.
• Analyseur de spectre Wi-Fi : Visualisez les canaux 2,4 GHz, 5 GHz et 6 GHz, les chevauchements, les canaux radar DFS et les recommandations de canal.
• Garde-fous LAN et routeur en temps réel (04: WATCHDOG) : Détection locale ARP/passerelle toutes les 5 s, audit UPnP IGD des redirections de ports avec suppression en un clic, suivi DNS et fichier hosts compatible VPN (plus vérification DoH sur clic uniquement), détection de serveurs DHCP non autorisés (Option 54 + sonde active), métadonnées d'hôte avec causes probables, règles d'exclusion et notifications toast Windows natives.
• Contrôle de dérive de référence : Enregistrez une baseline LAN saine pour repérer les nouveaux hôtes, hôtes disparus, usurpations MAC, nouveaux ports et changements de certificats TLS.
• Sauvegarde et restauration : Exportez et importez votre inventaire et vos scans au format JSON via la boîte de dialogue native Windows.

HomeSOC fonctionne localement sur votre machine, sans compte cloud requis.

**Nouveautés (v0.2.0) :**
Ajout de 04: WATCHDOG en temps réel (ARP/passerelle, audit et suppression UPnP IGD, DNS/hosts avec vérification DoH sur clic, DHCP pirate, métadonnées d'hôte et causes probables, alertes toast Windows), contrôle de dérive de référence LAN, inspection des processus SYSTEM/PPL et services Windows, licence MIT et bouton d'évaluation Microsoft Store.

**Mots-clés :**
scanner réseau, moniteur LAN, analyseur Wi-Fi, trafic processus, sockets, sécurité réseau
