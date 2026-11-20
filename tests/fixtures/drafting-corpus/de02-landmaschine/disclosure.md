# Erfindungsmeldung

**Titel:** Verfahren und Vorrichtung zur teilflächenspezifischen mechanischen Unkrautbekämpfung mit kamerageführten Hackwerkzeugen, deren Arbeitstiefe nach Bodenfeuchte geregelt wird

**Abteilung:** Entwicklung Bodenbearbeitung

## 1. Ausgangslage

Im ökologischen und zunehmend auch im konventionellen Ackerbau wird Unkraut mechanisch mit Hackgeräten bekämpft. Moderne Hackgeräte werden über Kameras in der Reihe geführt, so dass die Hackmesser dicht an den Kulturpflanzen (z. B. Zuckerrüben, Mais) vorbeigeführt werden können. Es gibt außerdem Systeme mit seitlich ausschwenkenden "Fingerhacken", die auch zwischen den Pflanzen in der Reihe arbeiten.

Ein bisher ungelöstes Problem ist die Arbeitstiefe. Sie wird heute einmal am Tastrad eingestellt und gilt dann für die ganze Fläche. Auf einem Schlag wechselt die Bodenfeuchte aber stark (Senken, Kuppen, Vorgewende, Fahrspuren). In feuchten Bereichen schmieren die Messer und verdichten den Boden; Unkraut wird nur umgelegt und wächst wieder an. In trockenen Bereichen ist eine geringe Tiefe ausreichend, eine zu große Tiefe trocknet den Boden unnötig aus und holt neue Unkrautsamen nach oben.

## 2. Lösung

Jedes Hackelement wird mit einem eigenen elektrisch angetriebenen Tiefenstellglied (Linearaktor zwischen Parallelogramm und Tastrad) ausgerüstet. Die Soll-Tiefe wird während der Fahrt für jedes Element einzeln vorgegeben, und zwar aus:

a) einer Bodenfeuchte-Messung unmittelbar vor dem Hackelement. Dafür sitzt an jedem Tastrad ein kapazitiver Feuchtesensor in einem Gleitschuh, der die Feuchte in 0–5 cm Tiefe misst;

b) der von der Kamera erkannten Unkrautdichte und dem Wuchsstadium (Keimblatt / 2–4 Blatt / größer). Größere Unkräuter brauchen eine tiefere bzw. aggressivere Bearbeitung;

c) einer Karte aus dem Vorjahr bzw. aus früheren Überfahrten (optional), in der verdichtete Bereiche markiert sind.

Die Regel ist vereinfacht: feuchter Boden → flacher und ggf. Fingerhacke anheben; trockener Boden + große Unkräuter → tiefer; trockener Boden + kleine Unkräuter → flach (2 cm), um keine neuen Samen nach oben zu holen.

## 3. Zusätzliche Merkmale

- Die gemessene Feuchte und die eingestellten Tiefen werden georeferenziert gespeichert. Daraus entsteht eine Feuchtekarte des Schlages, die für die nächste Überfahrt und für die Planung genutzt wird.
- Wenn die Feuchte über einem Grenzwert liegt, an dem eine Bearbeitung mehr schadet als nützt, hebt das Element vollständig aus und der Fahrer bekommt einen Hinweis.
- Die Fahrgeschwindigkeit wird mitberücksichtigt: bei höherer Geschwindigkeit bleibt weniger Zeit für die Tiefenänderung, deshalb wird die Sensorposition weiter vorne gewählt (Sensor auf einem verschiebbaren Arm).

## 4. Versuchsergebnisse

Feldversuch Zuckerrüben, zwei Standorte, je 4 ha, Vergleich feste Tiefe (4 cm) gegen geregelte Tiefe:

| | feste Tiefe | geregelt |
|---|---|---|
| Unkrautbekämpfungserfolg (%) | 81 | 89 |
| Anteil wiederangewachsener Unkräuter | 14 % | 5 % |
| Pflanzenverluste Kultur | 2,1 % | 1,8 % |
| Zugkraftbedarf (relativ) | 100 | 91 |

## 5. Was wir für neu halten

- Einzelreihen-Tiefenregelung beim Hacken in Abhängigkeit von einer vor dem Hackelement gemessenen Bodenfeuchte
- Kombination von Feuchte und kamerabasiert erkanntem Unkrautstadium zur Tiefenvorgabe
- Ausheben bei zu hoher Feuchte
- verschiebbarer Sensorarm in Abhängigkeit von der Geschwindigkeit

## 6. Bekannter Stand der Technik

Kamerageführte Hackgeräte (Seitenverschiebung), Tiefenregelung bei Sämaschinen nach Bodenwiderstand, Bodenfeuchtekartierung mit Sensoren auf Traktoren. Eine Kopplung an die Arbeitstiefe einzelner Hackelemente kennen wir nicht.

## Anhang: Details zur Sensorik und Regelung

### A. Feuchtesensor im Gleitschuh
Der Gleitschuh ist ein gehärtetes Stahlteil, das vor dem Tastrad über den Boden gleitet und durch eine Feder mit ca. 40 N angedrückt wird. Im Gleitschuh sitzt eine kapazitive Elektrodenanordnung (zwei Kammelektroden in Epoxid vergossen, Abdeckung aus 2 mm Keramik), Messfrequenz 70 MHz. Gemessen wird die scheinbare Dielektrizitätszahl des Bodens in den obersten 3–5 cm. Die Kalibrierung erfolgt bodenartspezifisch; wir hinterlegen drei Kennlinien (Sand, Schluff, Ton) und der Fahrer wählt die Bodenart, alternativ kommt sie aus der Bodenschätzungskarte.

Problem war anfangs der Abrieb der Keramik und Erdanhaftungen bei nassem Boden. Lösung: der Gleitschuh hat eine leichte Pfeilform, so dass Erde seitlich abgleitet, und die Messung wird nur verwendet, wenn der Gleitschuh Kontakt hat (Kontrolle über den Federweg).

### B. Tiefenstellglied
Elektrischer Linearaktor 48 V, Hub 80 mm, Stellgeschwindigkeit 40 mm/s, mit Positionsrückmeldung. Er sitzt zwischen dem Parallelogramm des Hackelements und der Tastradaufhängung, so dass das Tastrad gegenüber dem Werkzeug verstellt wird. Bei 8 km/h Fahrgeschwindigkeit und 40 mm/s braucht eine Tiefenänderung von 2 cm 0,5 s, also ca. 1,1 m Fahrstrecke. Deshalb liegt der Sensor 1,2 m vor dem Werkzeug (bei höherer Geschwindigkeit weiter vorne, siehe 3.).

### C. Regelalgorithmus (vereinfacht)
Für jedes Hackelement:

1. Feuchte θ aus dem Gleitschuh, gefiltert über 0,5 m Fahrstrecke.
2. Unkrautstadium aus der Kamera: Anteil Unkrautpixel im Bildausschnitt vor dem Element und geschätzte Blattzahl (Klassifikator).
3. Soll-Tiefe t = f(θ, Stadium) aus einer Tabelle, die wir aus Versuchen ermittelt haben, z. B.:

| Feuchte | Keimblatt | 2–4 Blatt | größer |
|---|---|---|---|
| trocken (< 15 Vol.-%) | 2 cm | 3 cm | 5 cm |
| mittel (15–25 Vol.-%) | 2 cm | 3 cm | 4 cm |
| feucht (25–32 Vol.-%) | 1,5 cm | 2 cm | 3 cm |
| nass (> 32 Vol.-%) | ausheben | ausheben | ausheben |

4. Begrenzung der Änderungsrate, damit die Messer nicht "pumpen".
5. Positionsvorgabe an den Aktor mit Totzeitkompensation aus Fahrgeschwindigkeit und Sensorabstand.

### D. Was wir noch untersuchen
- Ob statt des Gleitschuhs ein berührungsloser Sensor (Mikrowellenreflexion) möglich ist – weniger Verschleiß.
- Ob die Tabelle durch ein lernendes Verfahren ersetzt werden kann, das den Bekämpfungserfolg aus einer zweiten Kamera hinter dem Gerät misst und die Tiefe nachregelt (geschlossener Regelkreis über den Erfolg). Das wäre aus unserer Sicht eine eigene Erfindung, die wir vielleicht gleich mit anmelden sollten.
- Übertragung auf Striegel (Hackstriegel) mit Zinkendruck statt Tiefe.
