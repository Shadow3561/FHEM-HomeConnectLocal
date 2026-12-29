# AppInstaller-Veröffentlichung – HomeConnectLocal 1.71

## Inhalt

- `HomeConnectLocal.fhem`: AppInstaller-Metadaten und Repository-Verknüpfung.
- `index.txt`: SHA-256-Prüfsumme der unveränderten `.fhem`-Datei.
- `controls_homeconnectlocal.txt`: FHEM-Update-Dateiliste.
- `FHEM/` und `www/pgm2/`: Dateien, die das FHEM-Update-Repository ausliefert.

Die Modul- und JavaScript-Dateien unter den Update-Pfaden sind byteidentische Kopien der weiterhin im Repository-Root vorhandenen Projektdateien. Bei späteren Änderungen müssen beide Pfade synchron gehalten werden.

## Veröffentlichung

1. Änderungen dieses Branches prüfen und in `main` übernehmen.
2. Anschließend die Raw-Dateien `HomeConnectLocal.fhem`, `index.txt` und `controls_homeconnectlocal.txt` über HTTPS prüfen.
3. Die HTTPS-Adresse der `index.txt` im gewünschten AppInstaller-Katalog registrieren.
4. In einer Test-FHEM-Installation den Katalog aktualisieren, HomeConnectLocal auswählen und Voraussetzungen prüfen.
5. Den Repository-Schritt im AppInstaller ausführen und die Aktualisierung kontrollieren.
6. FHEM bei Bedarf neu starten und ein reales Gerät mit lokal beschafftem Profil testen.

## Pflege

- Nach jeder Änderung an `HomeConnectLocal.fhem` `index.txt` mit SHA-256 neu erzeugen.
- Nach jeder Änderung an einer ausgelieferten Datei Zeitstempel und Dateigröße in `controls_homeconnectlocal.txt` aktualisieren.
- `index.txt` und `controls_homeconnectlocal.txt` haben unterschiedliche Aufgaben: Der Index prüft die AppInstaller-Datei; die Control-Datei beschreibt die FHEM-Update-Dateien.
- Keine JSON-Profile, Schlüssel oder IVs der Geräte in das öffentliche Repository aufnehmen.

## Noch nicht durchgeführt

Der Branch enthält die vorbereiteten Dateien. Die Registrierung in einem öffentlichen AppInstaller-Katalog und ein Installationstest auf einer FHEM-Instanz sind damit noch nicht erfolgt.
