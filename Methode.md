# Comprendre ma note · SEC LAB 1.0.0 RC

L’indice SL-1 résume les écarts observés au moment de l’audit. Il ne prédit aucune probabilité d’incident. Un appareil peut être compromis malgré une bonne note. La méthode et ses seuils sont des choix pédagogiques sans calibration statistique indépendante.

## D’où vient la note ?

Chaque domaine commence à 100. Seul le constat comportant une preuve et ayant le plus fort impact dans ce domaine est retenu. Ainsi dix avis concernant la même mise à jour ne coûtent pas dix fois plus cher. En contrepartie, deux causes indépendantes du même domaine peuvent être sous-pondérées. Consultez la totalité des constats, même après une décision de report ou d’acceptation.

| Domaine | Poids | Motif |
|---|---:|---|
| Vulnérabilités et mises à jour | 30 % | Les versions, les mises à jour et les fins de support déterminent une part importante des mesures à prendre. |
| Protections Windows | 25 % | Plusieurs applications dépendent des mêmes protections de base. |
| Intégrité et persistance | 20 % | L’exécution et le démarrage affectent toute la session. |
| Comptes et réseau | 15 % | Le risque dépend des accès et de l’exposition réelle. |
| Sauvegardes et reprise | 10 % | La reprise limite les conséquences d’un incident. |

Les pertes par domaine valent 100, 70, 40 et 15 pour les niveaux critique, élevé, modéré et faible. Un état non conforme sans niveau de gravité coûte 40. Une hypothèse de vulnérabilité coûte au plus 10, soit au plus 3 points globaux. Un éventuel écart BitLocker coûte au plus 5 dans son domaine. Une simple observation du chiffrement ne retire aucun point. Les lacunes, variations d’empreintes, accès refusés et indisponibilités n’entraînent aucune perte.

On soustrait de 100 la moyenne pondérée des pertes arrondie à l’entier le plus proche, demi-point vers le haut. Un écart élevé plafonne le résultat à 74. Un écart critique étayé ou une catégorie explicite de signal crédible de compromission impose un plafond de 39 et un avertissement visible même sans note. La présence d’un terminal, une CVE citée ou une version seule ne suffit pas à établir une compromission. Le statut KEV peut modifier la priorité de vérification des avis. Il ne prouve ni l’exposition locale ni l’applicabilité de la CVE. Les cas de CVE confirmée et de signal crédible sont testés par injection de données synthétiques. Le moteur standard reste conservateur et ne déduit pas seul ces diagnostics d’une simple corrélation.

Exemple : une protection inactive classée élevée coûte 70 dans le domaine Windows. La perte globale arrondie est de 18. Le plafond de 74 s’applique ensuite. La note ne change qu’après un autre audit. Une déclaration de correction ne modifie pas les preuves.

| Note | Niveau |
|---|---|
| 90–100 | Risque observé faible |
| 75–89 | Vigilance normale |
| 60–74 | Prudence recommandée |
| 40–59 | Vigilance renforcée |
| 0–39 | Risque important |

## Quelle confiance accorder au résultat ?

Les pourcentages sont tronqués à l’entier. La collecte utilise les mesures sur le total des mesures et des inconnues. L’identification et la couverture CVE utilisent les produits et versions distincts du bilan de couverture, y compris les inconnus au dénominateur. Une couverture partielle compte une fois. Le nombre de produits avec au moins une évaluation ne mesure pas l’exhaustivité des règles. Un dénominateur absent donne zéro pour le test de confiance.

1. Confiance insuffisante si collecte sous 50 %, moins de trois domaines observés, couverture CVE sous 20 % ou identification sous 50 %.
2. Sinon, confiance limitée si différentiel NVD absent ou périmé lors du relevé, collecte sous 80 %, couverture CVE sous 50 % ou identification sous 75 %.
3. Sinon, confiance élevée si collecte au moins 95 %, couverture CVE au moins 80 %, identification au moins 95 %, lecture du journal 4688 et aucune sonde signalée inaccessible, en erreur ou non vérifiée.
4. Sinon, confiance modérée.

Sans preuve de mesure dans chacun des cinq domaines ou avec confiance insuffisante, la note globale est non calculable. Les priorités et les observations par domaine restent visibles. Avec confiance limitée, la note est provisoire et les niveaux favorables sont remplacés par « Vigilance à préciser ». Un résultat de sonde indique ce qui a pu être lu. Par exemple une recherche de sauvegardes ne prouve pas qu’une restauration serait possible.

## Historique et vérification

Le rapport local protégé par DPAPI conserve la note et les explications au moment du relevé. L’export HTML privé les reproduit en clair. Le partage agrégé exclut le détail de la note. La comparaison porte seulement sur le dernier relevé lisible parmi les quatre précédents et exige deux notes calculées, la même méthode et une empreinte identique des contrôles, de leur disponibilité, des empreintes d’inventaire, des effectifs de couverture et d’identification, de l’état du différentiel et de la confiance. Un seul changement peut suspendre la comparaison. Les fichiers de décision ne participent jamais au calcul.

La méthode est implémentée dans Score.cs. Exécuter ScoreTests.ps1 dans une nouvelle session Windows PowerShell 5.1 depuis les sources. Ces tests compilent uniquement le calcul et ses structures de données en mémoire. Ils ne lancent ni audit ni surveillance.

## RC.2

Une même CVE est comptée une fois dans les filtres. Un cas ouvert reste visible même si une autre copie est écartée. Les observations complémentaires ne créent pas de pénalité supplémentaire dans SL-1. La confiance reste distincte. Une collecte absente ou tronquée limite les conclusions. Les anciens rapports nécessitent un nouvel audit volontaire pour remplir les fiches.
