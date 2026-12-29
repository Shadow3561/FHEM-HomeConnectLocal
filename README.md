# HomeConnectLocal für FHEM

**Stabile Grundlage: Version 1.71**

HomeConnectLocal bindet kompatible Home-Connect-Hausgeräte direkt über das lokale Netzwerk in FHEM ein. Die Kommunikation erfolgt je nach Gerät über TLS-PSK oder AES per WebSocket. Für die laufende lokale Kommunikation ist keine dauerhafte Verbindung zur Home-Connect-Cloud erforderlich.

## Unterstützte Gerätetypen

Das Attribut `deviceType` akzeptiert:

| Gerät | Wert |
|---|---|
| Geschirrspüler | `dishwasher` |
| Kochfeld | `hob` |
| Backofen | `oven` |
| Waschmaschine | `washer` |
| Waschtrockner | `washerdryer` |
| Kühl-/Gefrierkombination | `fridgefreezer` |

Welche Funktionen verfügbar sind, hängt vom Gerätemodell, seinem XML-Profil und den zur Laufzeit gemeldeten Berechtigungen ab.

## Funktionen

- Lokale WebSocket-Kommunikation über TLS-PSK oder AES.
- Heartbeat-Überwachung und Wiederverbindung.
- Dynamische Readings, Programme, Optionen und Einstellungen aus den Geräteprofilen.
- Dynamische FHEM-SET-Befehle und optionales FHEMWEB-Popup zur Programmvorbereitung.
- Optionale deutsche und englische Übersetzungs-Readings (`_DE` / `_EN`); Original-Readings bleiben erhalten.
- Optionale Steuerung der OpenSSL-Fehlerausgabe über `proxyLog`.

## Voraussetzungen

- Laufende FHEM-Installation und Netzwerkzugriff auf das Hausgerät.
- OpenSSL auf dem FHEM-Host (für TLS-PSK-Verbindungen).
- Perl-Modul `Crypt::Mode::CBC`.

Unter Debian/Ubuntu kann die zusätzliche Perl-Abhängigkeit üblicherweise so installiert werden:

```sh
sudo apt update
sudo apt install libcryptx-perl openssl
```

Version 1.71 benötigt **kein socat**. TLS verwendet einen privaten Unix-Socket zum OpenSSL-Kindprozess und öffnet keinen lokalen TCP-Proxy-Port.

## Geräteprofil beschaffen

Für jedes Gerät werden individuelle Verbindungsdaten sowie zwei passende XML-Dateien benötigt. Diese Dateien sind nicht Bestandteil dieses Repositories und werden nicht automatisch vom FHEM-Modul heruntergeladen.

Dazu den separaten **[Home Connect Profile Downloader](https://github.com/bruestel/homeconnect-profile-downloader/releases/latest)** herunterladen. Das Gerät muss im eigenen Home-Connect-/SingleKey-ID-Konto eingerichtet sein. Im Downloader die passende Region auswählen, sich mit diesem Konto anmelden und das Profil des gewünschten Geräts abrufen.

Ein Profil enthält insbesondere:

```text
<Seriennummer>.json
<Seriennummer>_DeviceDescription.xml
<Seriennummer>_FeatureMapping.xml
```

Die JSON-Datei enthält vertrauliche Pairing- und Verschlüsselungsdaten, darunter den gerätespezifischen Schlüssel und je nach Verbindungstyp weitere Werte wie den IV. **Diese Datei niemals veröffentlichen oder in GitHub hochladen.**

Beide XML-Dateien gehören zusammen und müssen denselben Präfix besitzen. Sie werden standardmäßig hier abgelegt:

```text
/opt/fhem/FHEM/FHEM_HomeConnectLocal/
```

Das Verzeichnis kann bei Bedarf mit `mappingDir` geändert werden. Mit `mappingPrefix` lässt sich ein bestimmtes XML-Dateipaar auswählen.

## Installation

### AppInstaller

Das Paket `HomeConnectLocal.fhem` stellt die Beschreibung und das Update-Repository bereit. Im AppInstaller muss der Repository-Schritt ausdrücklich ausgeführt werden. Die Moduldateien werden über das verknüpfte FHEM-Update-Repository bezogen; die `.fhem`-Datei führt kein Shell- oder Update-Kommando aus.

### Manuell

In der FHEM-Kommandozeile:

```text
update add https://raw.githubusercontent.com/Shadow3561/FHEM-HomeConnectLocal/main/controls_homeconnectlocal.txt
update all https://raw.githubusercontent.com/Shadow3561/FHEM-HomeConnectLocal/main/controls_homeconnectlocal.txt
```

Danach FHEM bei Bedarf neu starten. Installiert werden:

- `FHEM/70_HomeConnectLocal.pm`
- `FHEM/HomeConnectLocal_Translation.pm`
- `www/pgm2/HomeConnectLocal.js`

## Beispiel

```text
define Geschirrspueler_Lokal HomeConnectLocal 192.168.1.55
attr Geschirrspueler_Lokal deviceType dishwasher
attr Geschirrspueler_Lokal connectionType TLS
attr Geschirrspueler_Lokal encryptionKey <GERAETESCHLUESSEL>
attr Geschirrspueler_Lokal mappingDir /opt/fhem/FHEM/FHEM_HomeConnectLocal
attr Geschirrspueler_Lokal mappingPrefix <PASSENDER_DATEIPRAEFIX>
set Geschirrspueler_Lokal connect
```

IP-Adresse, Verbindungstyp, Schlüssel, gegebenenfalls IV und Mapping-Präfix müssen zu den eigenen Gerätedaten passen. Zugangsdaten nicht in öffentlichen Beispielen verwenden.

## Wichtige Attribute

| Attribut | Bedeutung |
|---|---|
| `deviceType` | `dishwasher`, `hob`, `oven`, `washer`, `washerdryer` oder `fridgefreezer` |
| `connectionType` | `TLS` oder `AES` |
| `encryptionKey` | Vertraulicher gerätespezifischer Schlüssel |
| `iv` | Initialisierungsvektor, sofern benötigt |
| `mappingDir` | Verzeichnis der XML-Dateien |
| `mappingPrefix` | Präfix des XML-Dateipaares |
| `translation` | `off`, `DE` oder `EN` |
| `programPopup` | `on` / `off` |
| `proxyLog` | `normal` / `quiet` |
| `showRawReadings` | `0` / `1` |
| `excludeReadings` | Readings anhand von Mustern ausblenden |
| `excludeSets` | Dynamische SET-Befehle anhand von Mustern ausblenden |
| `disable` | Kommunikation deaktivieren |

## Befehle

```text
set <name> connect
set <name> disconnect
set <name> reloadMapping
set <name> program <programm>
set <name> start
set <name> stop
set <name> pause
set <name> resume
get <name> status
get <name> deviceID
get <name> mapping
get <name> programConfig
```

Nicht jeder Befehl wird von jedem Gerät unterstützt. Weitere Programmoptionen und SET-Befehle werden dynamisch aus dem Mapping und den Laufzeitinformationen erzeugt.

## Lizenz

GNU General Public License, Version 2 oder (nach Wahl) jede spätere Version. Siehe Lizenzhinweis in `70_HomeConnectLocal.pm`.
