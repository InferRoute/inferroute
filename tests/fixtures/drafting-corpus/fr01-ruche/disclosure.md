# Ruche connectée – détection de l'essaimage — notes pour le conseil en brevets

- Problème : l'apiculteur perd souvent la moitié de sa colonie quand elle essaime, il faudrait intervenir quelques jours avant
- Notre idée : un capteur posé sous le couvre-cadre mesure en continu la température en plusieurs points du nid (8 sondes) ET le son de la colonie (petit micro MEMS)
- Avant l'essaimage, deux signes : (1) les reines vierges "chantent" (le "tuut" et le "quack"), signal sonore entre 300 et 500 Hz très caractéristique ; (2) la température du nid devient moins homogène, la colonie "se prépare"
- L'algorithme combine les deux et prévient l'apiculteur par SMS 2 à 5 jours avant
- Nouveauté selon nous : la combinaison du chant des reines + l'écart-type des 8 températures, et un modèle qui apprend la "normale" de chaque ruche pendant les 3 premières semaines
- Alimentation : petit panneau solaire sur le toit de la ruche, liaison LoRa

Essais : 24 ruches, une saison. 9 essaimages, 8 prévenus à temps, 2 fausses alertes.
