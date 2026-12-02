<div align="center">

# TFK Manager

**DHCP-Verwaltung für Schulnetze mit OPNsense – als schnelle, eigenständige Desktop-App**

[![Release](https://img.shields.io/github/v/release/Borega/tfk-manager-rust?label=Version&color=2fbf9b)](https://github.com/Borega/tfk-manager-rust/releases/latest)
[![Plattform](https://img.shields.io/badge/Plattform-Windows%20%7C%20macOS-1f2933)](#installation)
[![Lizenz](https://img.shields.io/badge/Lizenz-PolyForm%20Noncommercial-6b7280)](LICENSE)

**Deutsch** · [English](README.en.md)

<img src="docs/screenshots/aktuelle-leases.png" alt="Aktuelle Leases mit Auslastung der Adressbereiche" width="860">

</div>

---

TFK Manager zeigt, welche Geräte im Schulnetz welche Adresse haben, gleicht Inventarlisten mit der Firewall ab und **belegt mit Zahlen, wenn ein Adressbereich voll ist**. Die App läuft ohne Python, Node oder Server-Installation: herunterladen, starten, dem Einrichtungsassistenten folgen.

## Inhalt

- [Funktionen](#funktionen)
- [Installation](#installation)
- [Erste Einrichtung](#erste-einrichtung)
- [Auslastung als Nachweis](#auslastung-als-nachweis)
- [Inventarabgleich](#inventarabgleich)
- [Weitere Seiten](#weitere-seiten)
- [Sicherheit und Datenschutz](#sicherheit-und-datenschutz)
- [Für Entwickler](#für-entwickler)

## Funktionen

| | |
|---|---|
| 📊 **Auslastung pro Netz** | Belegte, statische, dynamische und freie Adressen für Grünes Netz, BYOD und Peripherie – mit Höchststand und Datum. |
| ⚠️ **Fehlvergaben erkennen** | Meldet reservierte Adressen, die der DHCP-Server dynamisch an fremde Geräte vergibt. |
| 📁 **Inventarabgleich** | Inventar-CSV mit den Reservierungen vergleichen, Unterschiede prüfen und als Stapel anwenden – mit Probelauf. |
| 🔁 **Dynamisch → statisch** | Dynamische Leases mit einem Klick in feste Reservierungen umwandeln, inklusive Konfliktprüfung. |
| 🧱 **Firewall-Log live** | Erlaubte, blockierte und umgeleitete Verbindungen in Echtzeit, durchsuchbar. |
| 🛠️ **Dienste und Systemlogs** | OPNsense-Dienste neu starten und alle lesbaren Logdateien seitenweise durchsuchen. |
| 🧭 **Einrichtungsassistent** | Führt durch Sprache, Verbindung und Adressbereiche; erkennt die DHCP-Bereiche auf Wunsch selbst. |
| 🇩🇪 **Deutsch und Englisch** | Oberfläche standardmäßig auf Deutsch, umschaltbar in den Einstellungen. |

## Installation

1. Unter [Releases](https://github.com/Borega/tfk-manager-rust/releases/latest) die passende Datei laden:
   - **Windows:** `TFK-Manager-Setup.exe` – installiert ohne Administratorrechte für den aktuellen Benutzer.
   - **macOS:** `TFK-Manager.pkg` – eine App für Intel und Apple Silicon.
2. Installieren und **TFK Manager Native** starten.
3. Updates meldet die App selbst. Jede Update-Datei wird vor der Installation per Signatur und Prüfsumme kontrolliert.

## Erste Einrichtung

Beim ersten Start öffnet sich der Einrichtungsassistent. Er erscheint so lange, bis die Einrichtung abgeschlossen ist und **Grünes Netz und BYOD einen Adressbereich haben**.

<div align="center">
<img src="docs/screenshots/einrichtung.png" alt="Einrichtungsassistent, Schritt Adressbereiche" width="760">
</div>

1. **Sprache** wählen.
2. **Verbinden** – mit Firewall-Adresse (Port 81, falls nicht angegeben) und dem Konto der OPNsense-Weboberfläche. Selbstsignierte Zertifikate lassen sich nach Prüfung des Fingerabdrucks dauerhaft vertrauen. Alternativ ist ein Schulserver mit delegiertem Zugriff möglich.
3. **Adressbereiche** – erste und letzte Adresse des DHCP-Bereichs je Netz. **Von der Firewall erkennen** liest die Bereiche aus OPNsense (Dienste → DHCPv4); die Werte vor dem Speichern bitte kurz vergleichen.
4. **Fertig** – optional die automatische Aktualisierung einschalten.

Über **Einstellungen → Einrichtungsassistent erneut starten** lässt sich alles später ändern.

## Auslastung als Nachweis

Viele Schulen stoßen an die Grenze ihrer IPv4-Bereiche. Dann vergibt der DHCP-Server Adressen, die eigentlich für feste Geräte reserviert sind, und es kommt zu Störungen. TFK Manager macht das sichtbar und belegbar:

- **Oben unter „Aktuelle Leases“** steht je Netz: *„715 von 737 Adressen belegt (97 %)“*, aufgeteilt in statisch, dynamisch und frei. Ab 85 % wird die Anzeige gelb, ab 95 % rot.
- **In der Statusleiste** steht immer das vollste Netz, z. B. *„BYOD zu 97 % belegt“*.
- **Fehlvergaben:** *„4 reservierte Adressen werden dynamisch an andere Geräte vergeben“*.
- **Höchststand:** der höchste je gemessene Wert mit Datum und Uhrzeit.
- **Verlauf:** Jede Änderung wird protokolliert. **Auslastungsverlauf exportieren…** speichert eine CSV-Datei, die sich direkt in Excel öffnen lässt – geeignet als Nachweis gegenüber Schulträger oder IT-Dienstleister.

> [!NOTE]
> Gemessen wird, solange die App geöffnet ist und Leases aktualisiert. Für einen lückenlosen Verlauf die automatische Aktualisierung einschalten und die App während der Unterrichtszeit geöffnet lassen.

## Inventarabgleich

<div align="center">
<img src="docs/screenshots/inventarabgleich.png" alt="Inventarabgleich mit Prüfliste" width="760">
</div>

Die Inventarliste der Schule (CSV mit den Spalten *Name*, *MAC*, *IP*, getrennt durch Semikolon) wird mit den aktuellen Reservierungen der Firewall verglichen. Jede Zeile erhält einen Status – **Neu**, **Konflikt**, **Unverändert**, **Doppelt** oder **Nur vorhanden**. Fehlerhafte CSV-Zeilen werden mit Zeilennummer und Grund aufgelistet.

**Stapel prüfen…** zeigt alle geplanten Änderungen. Der **Probelauf** ist voreingestellt; erst nach ausdrücklicher Bestätigung schreibt die App auf die Firewall – Löschungen zuerst, dann Aktualisierungen und neue Einträge. Jede Zeile wird einzeln protokolliert, ein Abbruch stoppt die restlichen Anfragen.

## Weitere Seiten

- **Aktuelle Leases** – statische Reservierungen und dynamische Leases, Umwandlung in statisch, Export als CSV.
- **Firewall-Log** – Live-Stream der Firewall-Ereignisse mit Filter und Suche.
- **Dienste** – OPNsense-Dienste starten, neu starten oder stoppen (nach Rückfrage). Zentrale Dienste wie DHCP, DNS oder VPN lassen sich nicht stoppen.
- **Systemlog** – alle für das Konto lesbaren Logdateien, seitenweise, mit Schweregrad, Suche und CSV-Export.
- **Netzwerkaktivität** – Auslastung und Firewall-Auswertung pro Segment und Gerät.
- **Verlauf** – alle angewendeten Änderungen mit Ergebnis.

## Sicherheit und Datenschutz

- **Keine Cloud.** Die App spricht nur mit Ihrer Firewall (bzw. Ihrem Schulserver) und zur Update-Prüfung mit GitHub.
- **Passwörter** liegen im Anmeldeinformationsspeicher von Windows bzw. im macOS-Schlüsselbund, nie in Klartextdateien.
- **Zertifikate:** Systemvertrauen als Standard; selbstsignierte Zertifikate werden genau einmal bestätigt und danach fest hinterlegt. Ändert sich das Zertifikat, fragt die App erneut.
- **Schreibvorgänge** werden nie automatisch wiederholt und vorher gegen den aktuellen Stand geprüft.
- **Updates** sind signiert; die App installiert nur Dateien mit gültiger Signatur und passender Prüfsumme.

## Für Entwickler

```powershell
cargo run --release --locked                                      # starten
cargo test --release --locked                                     # Tests
cargo clippy --release --locked --all-targets -- -D warnings      # Lint
$env:TFK_DEMO = "1"; cargo run --release --locked                 # Demo mit Beispieldaten, ohne Firewall
./scripts/release-local.ps1 patch|minor|major [-Tag]              # neue Version bauen
```

- **Demo-Modus:** `TFK_DEMO=1` startet mit erfundenen Schuldaten, ohne Anmeldung und ohne Dateien zu schreiben (`TFK_DEMO=setup` öffnet den Assistenten). Die Bildschirmfotos in diesem README stammen daraus.
- **Übersetzungen** stehen in `src/de.txt` (`Englisch<TAB>Deutsch`). Ein Test schlägt fehl, wenn ein Text ohne deutsche Übersetzung ist.
- **Releases:** Ein Tag `vX.Y.Z` passend zur Version in `Cargo.toml` baut Windows- und macOS-Installer und legt ein Release-Entwurf an.
- Die ursprüngliche Tauri/Python-Version bleibt unter [Borega/tfk-manager](https://github.com/Borega/tfk-manager); der delegierte Servermodus nutzt deren Server.

Technische Details (englisch): [README.en.md](README.en.md)

## Lizenz

[PolyForm Noncommercial 1.0.0](LICENSE) – frei für nichtkommerzielle Nutzung, z. B. an Schulen.
