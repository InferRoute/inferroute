# Fensterbeschlag mit Einbruchmeldung – Notizen

- Kippfenster werden bei Einbrüchen oft einfach aufgehebelt, Alarmanlagen mit Magnetkontakt melden das erst wenn das Fenster schon offen ist
- Idee: im Beschlag (Getriebe hinter dem Griff) sitzt ein kleiner Dehnungssensor (DMS auf der Treibstange)
- beim Aufhebeln entsteht eine Kraft auf die Treibstange, die beim normalen Öffnen nie vorkommt (da dreht man ja am Griff, die Stange wird verschoben aber nicht verspannt)
- Elektronik erkennt das Muster "Griff in Stellung ZU + Kraft auf Stange > Schwellwert" → Alarm per Funk, bevor das Fenster auf ist
- Energie: Mini-Generator im Griff, jede Griffbewegung lädt einen Kondensator, reicht für ca. 3 Monate Standby, dazu Knopfzelle als Reserve
- Nachrüstbar: nur das Getriebe wird getauscht, Griff und Rahmen bleiben

Problem bisher: Wind drückt bei Sturm aufs Fenster → Fehlalarme. Lösung: zweiter Sensor misst Beschleunigung des Flügels, bei Wind schwingt der ganze Flügel, beim Hebeln nicht. Seit dem keine Fehlalarme mehr im Test (3 Wochen, 10 Fenster, ein Sturm dabei)

Prototyp läuft, Kosten Elektronik ca. 9 € pro Fenster.
