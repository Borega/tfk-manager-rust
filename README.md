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

TFK Manager zeigt, welche Geräte im Schulnetz welche Adresse haben, gleicht Inventarlisten mit dem TFK Router ab und **belegt mit Zahlen, wenn ein Adressbereich voll ist**. Die App arbeitet direkt mit dem TFK Router oder aus der Ferne über eine IServ-Instanz mit installiertem TFK-Manager-Paket (Remote-API 1.1, Produkt `iserv-tfk-manager`).

## Inhalt

- [Funktionen](#funktionen)
- [Installation](#installation)
- [Erste Einrichtung](#erste-einrichtung)
- [IServ-Remote-Betrieb](#iserv-remote-betrieb)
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
| 📁 **Inventarabgleich** | Inventar-CSV mit den Reservierungen vergleichen, Unterschiede prüfen und als Stapel anwenden – mit Probelauf und Widerrufs-/Abbruchsicherung. |
| 🔁 **Dynamisch → statisch** | Dynamische Leases mit einem Klick in feste Reservierungen umwandeln, inklusive Konfliktprüfung. |
| 🧱 **TFK-Router-Log** | Erlaubte, blockierte und umgeleitete Verbindungen: direkt per Live-Stream, im IServ-Remote-Betrieb per Abfrage. |
| 🛠️ **Dienste und Systemlogs** | OPNsense-Dienste neu starten und alle lesbaren Logdateien seitenweise durchsuchen – direkt oder über IServ. |
| 🔐 **IServ (Remote)** | Gerät per Browser-Kopplung mit IServ verbinden und die TFK-Router-Operationen serverseitig ausführen lassen, ohne direkten Zugriff auf den TFK Router. |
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
2. **Verbinden** – entweder **Direkt zum TFK Router** mit TFK-Router-Adresse (Port 81, falls nicht angegeben) und dem Konto der OPNsense-Weboberfläche (selbstsignierte Zertifikate lassen sich nach Prüfung des Fingerabdrucks dauerhaft vertrauen) oder **IServ (Remote)** mit IServ-Adresse, Gerätename und Gerätekopplung (siehe unten).
3. **Adressbereiche** – erste und letzte Adresse des DHCP-Bereichs je Netz. **Vom TFK Router erkennen** liest die Bereiche aus OPNsense (Dienste → DHCPv4) bzw. im Remote-Betrieb über IServ (`pools/detect`); die Werte vor dem Speichern bitte kurz vergleichen. Im Remote-Betrieb werden die Bereiche auf dem IServ gespeichert.
4. **Fertig** – optional die automatische Aktualisierung einschalten.

Über **Einstellungen → Einrichtungsassistent erneut starten** lässt sich alles später ändern.

### Netze

Grünes Netz, BYOD und Peripherie heißen auf jedem TFK Router gleich, liegen aber je nach Schule auf unterschiedlichen Schnittstellen. Die App erkennt sie nach der Anmeldung am Namen; einzustellen ist nichts. Fehlende Netze werden ausgeblendet. Ist die Zuordnung unklar, fragt die App unter **Aktuelle Leases** mit **Netze zuordnen…** nach; bis dahin sind Änderungen gesperrt. Im Remote-Betrieb erkennt IServ die Netze.

## IServ-Remote-Betrieb

In **Einstellungen → Verbindung** zwischen **Direkt zum TFK Router** und **IServ (Remote)** wechseln. Im Remote-Betrieb zeigt die App nur die IServ-Verbindung; Zertifikatsvertrauen und OPNsense-API-Konto bleiben direkte Optionen.

1. **IServ-Adresse** eingeben – `https://iserv.schule.de` oder `https://iserv.schule.de/tfk-manager` (ohne Paketpfad wird `/tfk-manager` ergänzt) – und optional einen **Gerätenamen** setzen.
2. **IServ-Verbindung prüfen** fragt `GET <api_base>/meta` ab und prüft `product: "iserv-tfk-manager"` sowie HTTPS und gleichen Ursprung. Meldet der IServ `remote_enabled: false`, zeigt die App den Hinweis für Administratoren: `TfkmanagerRemoteEnabled` unter Verwaltung → Einstellungen → Modul: TFK Manager aktivieren und `iservchk` ausführen. Es wird keine Kopplung gestartet.
3. **Koppeln** öffnet die IServ-Kopplungsseite im Standardbrowser. Die App erzeugt PKCE (S256) und `state`, bindet einen lokalen Loopback-Listener auf `127.0.0.1` mit Umleitungsziel `http://127.0.0.1:<Port>/pair` und wartet auf die Rückleitung. Nach der Bestätigung im Browser („Koppeln“) tauscht die App den Einmalcode über `POST <api_base>/device/token` gegen Zugriffs- und Aktualisierungstoken. Abbruch im Browser, Zeitüberschreitung oder **Abbrechen** in der App beenden den Vorgang sauber.
4. **Tokenhaltung:** Access- und Refresh-Token liegen ausschließlich im OS-Anmeldeinformationsspeicher (`keyring`, Dienst `tfk-manager-native-iserv`, Schlüssel nach IServ-Instanz). Nur unkritische Profildaten (IServ-URL, Instanz, API-Basis, Pair-URL, Gerätename/-ID, IServ-Benutzer) stehen in `remote.json`.
5. **OPNsense-Anmeldung:** Nach `POST session` verbindet die App bei Bedarf automatisch (`opnsense/connect`). Ist eine Anmeldung nötig, erscheint das OPNsense-Anmeldefenster mit vorausgefülltem Benutzernamen; das Passwort wird nur an IServ gesendet und nicht auf dem Gerät gespeichert. Die Zugangsdaten werden verschlüsselt pro IServ-Konto auf dem Server gespeichert. Bei gespeicherten Zugangsdaten steht **Mit gespeicherten Zugangsdaten verbinden** bereit. **Trennen** beendet nur die OPNsense-Sitzung dieses Geräts und behält die Zugangsdaten; **Gespeicherte Zugangsdaten löschen** entfernt sie nach Bestätigung für das IServ-Konto (auch Weboberfläche und andere gekoppelte Geräte).
6. **Gerät verwalten:** Eigene Geräte-ID und Gerätename werden angezeigt. **Gerät widerrufen** und **Gerät entkoppeln** widerrufen das eigene Gerät über `device/revoke` und löschen die lokalen Tokens. Weitere gekoppelte Geräte lassen sich nur in der IServ-Weboberfläche unter „Geräte“ verwalten.

Im Remote-Betrieb führt IServ alle OPNsense-Operationen aus: Leases und Pools (`leases/refresh`, `pools/save`, `pools/detect`, `pools/usage_csv`), Inventarabgleich (`inventory/compare`, auch mit `source: "iserv"`), Stapel (`batch/prepare`, Probelauf und Anwenden mit `batch/apply`, schrittweise Ausführung über `batch/run` mit `max_steps` 10 und Zeitbudget 12000 ms, Abbruch über `batch/cancel`), Umwandlung dynamisch → statisch (`leases/move/review|apply`), TFK-Router-Abfrage (`firewall/poll`), Dienste, Systemlogs, Updates, Netzwerkaktivität (`activity/analyze`) und gemeinsamer Verlauf (`history/list`). Ein unterbrochener Live-Stapel wird über einen lokalen Marker erkannt und nach einem Neustart zum Fortsetzen oder Abbrechen angeboten.

## Auslastung als Nachweis

Viele Schulen stoßen an die Grenze ihrer IPv4-Bereiche. Dann vergibt der DHCP-Server Adressen, die eigentlich für feste Geräte reserviert sind, und es kommt zu Störungen. TFK Manager macht das sichtbar und belegbar:

- **Oben unter „Aktuelle Leases“** steht je Netz: *„715 von 737 Adressen belegt (97 %)“*, aufgeteilt in statisch, dynamisch und frei. Ab 85 % wird die Anzeige gelb, ab 95 % rot.
- **In der Statusleiste** steht immer das vollste Netz, z. B. *„BYOD zu 97 % belegt“*.
- **Fehlvergaben:** *„4 reservierte Adressen werden dynamisch an andere Geräte vergeben“*.
- **Höchststand:** der höchste je gemessene Wert mit Datum und Uhrzeit.
- **Verlauf:** Jede Änderung wird protokolliert. **Auslastungsverlauf exportieren…** speichert eine CSV-Datei, die sich direkt in Excel öffnen lässt – geeignet als Nachweis gegenüber Schulträger oder IT-Dienstleister. Im IServ-Remote-Betrieb kommen Bereiche, Höchststände und Verlauf vom IServ (`pools/usage_csv`).

> [!NOTE]
> Im Direktbetrieb wird gemessen, solange die App geöffnet ist und Leases aktualisiert. Für einen lückenlosen Verlauf die automatische Aktualisierung einschalten und die App während der Unterrichtszeit geöffnet lassen. Im Remote-Betrieb pflegt der IServ den gemeinsamen Verlauf.

## Inventarabgleich

<div align="center">
<img src="docs/screenshots/inventarabgleich.png" alt="Inventarabgleich mit Prüfliste" width="760">
</div>

Die Inventarliste der Schule (CSV mit den Spalten *Name*, *MAC*, *IP*, getrennt durch Semikolon) wird mit den aktuellen Reservierungen des TFK Routers verglichen. Jede Zeile erhält einen Status – **Neu**, **Konflikt**, **Unverändert**, **Doppelt** oder **Nur in TFK**. Fehlerhafte CSV-Zeilen werden mit Zeilennummer und Grund aufgelistet und müssen vor dem Prüfen bestätigt werden.

**Stapel prüfen…** zeigt alle geplanten Änderungen. Der **Probelauf** ist voreingestellt; erst nach ausdrücklicher Bestätigung schreibt die App auf den TFK Router – Löschungen zuerst, dann Aktualisierungen und neue Einträge. Jede Zeile wird einzeln protokolliert, ein Abbruch stoppt die restlichen Anfragen. Im IServ-Remote-Betrieb werden CSV-Rohdaten als `text_b64` übertragen (UTF-8/Windows-1252), `source: "iserv"` liest die IServ-Geräteliste, und der Stapel läuft in Teilen über `batch/run`; hält der Stapel an (unklares Ergebnis, Anmeldung nötig, Verbindungsabbruch, Gerät widerrufen, Remote deaktiviert), wird das nicht als Erfolg gewertet und der Bestand aktualisiert.

## Weitere Seiten

- **Aktuelle Leases** – statische Reservierungen und dynamische Leases, Umwandlung in statisch, Export als CSV.
- **TFK-Router-Log** – direkt per Live-Stream; im IServ-Remote-Betrieb werden Ereignisse etwa alle 3 Sekunden abgefragt (Backoff 2–10 s bei Fehlern) und die letzten 500 Ereignisse mit Filter und Suche angezeigt.
- **Dienste** – OPNsense-Dienste starten, neu starten oder stoppen (nach Rückfrage), direkt oder über IServ. Zentrale Dienste wie DHCP, DNS oder VPN lassen sich nicht stoppen.
- **Systemlog** – alle für das Konto lesbaren Logdateien, seitenweise, mit Schweregrad, Suche und CSV-Export; im Remote-Betrieb mit Zugriffsprüfung (`syslog/probe`).
- **Updates** – installierte Version, Paketänderungen und Konfigurationsänderungen, direkt oder über `updates/load`.
- **Netzwerkaktivität** – Auslastung und TFK-Router-Auswertung pro Segment und Gerät; im Remote-Betrieb über `activity/analyze` mit den abgefragten Ereignissen.
- **Verlauf** – im Direktbetrieb lokale Änderungen, im IServ-Remote-Betrieb der gemeinsame Serververlauf.

## Sicherheit und Datenschutz

- **Keine Cloud.** Die App spricht nur mit Ihrem TFK Router bzw. Ihrer IServ-Instanz und zur Update-Prüfung mit GitHub. Remote-Tokens gehen ausschließlich über HTTPS an die konfigurierte IServ-Instanz.
- **Passwörter** liegen im Direktbetrieb im Anmeldeinformationsspeicher von Windows bzw. im macOS-Schlüsselbund, nie in Klartextdateien. Im Remote-Betrieb werden OPNsense-Zugangsdaten verschlüsselt auf dem IServ pro Konto gespeichert; das Passwort bleibt nur im Speicher der App.
- **Gerätetoken** liegen ausschließlich im OS-Schlüsselbund; Kopplungscode, PKCE-Verifier und Tokens werden nicht protokolliert. Der Pairing-Callback nutzt einen kurzlebigen Loopback-Listener auf `127.0.0.1`.
- **Zertifikate (direkt):** Systemvertrauen als Standard; selbstsignierte Zertifikate werden genau einmal bestätigt und danach fest hinterlegt. Ändert sich das Zertifikat, fragt die App erneut.
- **Schreibvorgänge** werden nie automatisch wiederholt und vorher gegen den aktuellen Stand geprüft.
- **Updates** sind signiert; die App installiert nur Dateien mit gültiger Signatur und passender Prüfsumme.

## Für Entwickler

```powershell
cargo run --release --locked                                      # starten
cargo test --release --locked                                     # Tests
cargo clippy --release --locked --all-targets -- -D warnings      # Lint
$env:TFK_DEMO = "1"; cargo run --release --locked                 # Demo mit Beispieldaten, ohne TFK Router
./scripts/release-local.ps1 patch|minor|major [-Tag]              # neue Version bauen
```

- **Demo-Modus:** `TFK_DEMO=1` startet mit erfundenen Schuldaten, ohne Anmeldung und ohne Dateien zu schreiben (`TFK_DEMO=setup` öffnet den Assistenten). Die Bildschirmfotos in diesem README stammen daraus.
- **Übersetzungen** stehen in `src/de.txt` (`Englisch<TAB>Deutsch`). Ein Test schlägt fehl, wenn ein Text ohne deutsche Übersetzung ist.
- **IServ-Remote-Vertrag:** `REMOTE_API.md` und `API.md` (Remote-API 1.1, Produkt `iserv-tfk-manager`). Die Desktop-App nutzt die Loopback-Kopplung (`redirect_uri=http://127.0.0.1:<Port>/pair`), PKCE S256 und Bearer-Tokens mit einmaligem Refresh bei `token_expired`.
- **Releases:** Ein Tag `vX.Y.Z` passend zur Version in `Cargo.toml` baut Windows- und macOS-Installer und veröffentlicht sie sofort als aktuelles Release; installierte Apps bieten das Update danach an.
- Die ursprüngliche Tauri/Python-Version unter [Borega/tfk-manager](https://github.com/Borega/tfk-manager) wird nicht mehr gepflegt.

Technische Details (englisch): [README.en.md](README.en.md)

## Lizenz

[PolyForm Noncommercial 1.0.0](LICENSE) – frei für nichtkommerzielle Nutzung, z. B. an Schulen.
