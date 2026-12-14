> Référence historique. Ces mesures ne certifient pas les fichiers RC.2.

# Qualification antérieure du moteur · 1.0.0 RC
14 décembre 2026 • Windows x64 • Engineered by Pigeon chanceux

Ces résultats décrivent la livraison antérieure du 14 décembre 2026. La RC.1 intègre la licence MIT et modifie le conditionnement. Ce bilan historique ne valide pas ses nouveaux fichiers. L’application donne une lecture partielle des contrôles accessibles au compte standard. Elle ne certifie pas un poste et ne modifie pas les protections.

## Comparaison hors ligne

Sur le même échantillon de 157 inscriptions et 155 couples distincts, sans retéléchargement de l’historique, 138 identités ont été rapprochées contre 126 précédemment, soit 89,0 %. Il s’agit d’identifications proposées ou recoupées, sans taux de précision certifié. La couverture directe au moins partielle passe de 25 à 38 sur 155, soit de 16,1 à 24,5 % (+8,4 points). Les gains proviennent de douze paquets Visual C++ et de WSL. Une règle peut servir à plusieurs paquets. Cela ne représente pas treize vulnérabilités.

18 produits ont été comparés sur toutes les plages NVD locales disponibles, 20 partiellement, 117 restent non évalués. Aucun lien parent n’a été compté comme couverture héritée. Cinq versions CPE exactes et 56 PURL dont trois propres à un écosystème. Sur les 135 cas historiques, 18 ont une évaluation directe et 14 un parent repéré, avec recoupements possibles. Les objectifs indicatifs de 95 % et de 70 % restent ouverts. La reconnaissance des portables, des installations utilisateur et des bibliothèques imbriquées reste partielle.

Python distingue la distribution du lanceur et des composants. Les cas historiques réexaminés comprennent 56 exclusions de plages FFmpeg, une correction de version documentée pour 7-Zip et trois contextes indéterminés conservés. Une corrélation de version n’est pas une preuve d’exploitation. Aucun inventaire privé n’est livré.

## Essais réalisés

| Épreuve | Verdict et portée |
|---|---|
| Compilation | Réussie deux fois, dans deux répertoires propres du même poste. La seconde fois à partir du ZIP source. |
| Tests hors ligne | Réussis sur les deux constructions. Contextes et limites NVD, identités, paquets et versions, protocole, requêtes hors bornes, ACL, PID et rejeu. |
| Indice SL-1 | 11 assertions synthétiques réussies, dont base protégée, correctif, couverture faible, Defender, critique confirmée, signal crédible, hypothèse, BitLocker, doublon et historique. La note est enregistrée avec le rapport chiffré. L’interprétation du risque n’a pas fait l’objet d’une calibration indépendante. |
| Portable et interface | Windows Sandbox build 26100 hors réseau, compte standard. Mode de test du programme extrait, lecture des 11 compteurs et filtres, rendu multi-largeurs et bouton d’actualisation à quatre résolutions. Rapport HTML encodé et agrégat de partage testés en mémoire. Écriture manuelle depuis les dialogues non testée. |
| Sécurité des données | Rejet d’un rapport DPAPI altéré et d’un fichier historique invalide, chemins UNC, flux alternatifs et traversée rejetés. Persistance et restauration du suivi testées. Tests incomplets pour les liens concurrents et fichiers malformés. |
| Installation | Empreinte de la ressource vérifiée. Installation confirmée, copie comparée avec le portable et retrait confirmé en VM. |
| Collecteur séparé | IPC standard / administrateur ponctuel réussi, validation des pairs et lecture d’un vrai export EVTX 4688 de la VM. Politique d’audit restaurée, masques 0 → 1 → 0 et sauvegardes identiques. TPM et disques sans instance, exclusions et BitLocker indéterminés. Aucune élévation dans le binaire public. |
| Surveillance | Inactive au départ. Deux essais courts successifs en VM, un arrêt au bouton puis une fermeture pendant la collecte. Verrou et moteur libérés dans les deux cas. Chronométrages depuis activation de 1,345 et 1,224 s, demande d’arrêt après environ une seconde. Le premier montage du test de fermeture manquait d’un dossier, corrigé avant le second essai. Aucun enfant relevé par le filtre 4688 pendant la première séquence, aucun processus SEC LAB résiduel. Cette observation ne garantit pas l’absence de fenêtre sur tous les postes. Double lancement volontaire non testé. |
| Corrections | Diagnostics, simulation, suivi et nouvelle vérification. Pas de réparation Windows exécutable. Installation et retrait du produit seuls testés comme changements réels dans cette VM. |
| Intégrité | Les trois SHA-256 sont vérifiés. La comparaison des 50 entrées concernait l’ancienne archive source. Les deux exécutables sont non signés. |

## Vérification du site

Liens statiques et empreintes comparés à la distribution. Rendu local sous Edge sur ordinateur, aperçu de l’accueil à 390 pixels et des téléchargements à 320 pixels. Capture du tableau de bord issue de la VM vierge. Aucun test de serveur public.

## Mesures et écarts

Un seul audit sur la VM vierge a pris 24,366 s contre 25,984 s au précédent essai R2. Le test complet a duré 28,015 s, avec 13,344 s CPU et un pic de 244,2 Mio contre 226,0 Mio précédemment. Objectifs de durée et mémoire observés une fois. Les essais ne prouvent pas un gain généralisable. Les 68 collectes sur 81 (84,0 %) restent sous 98 %. Trois entrées sans règle sur cette VM sans catalogue ont entraîné une confiance insuffisante et une note non calculable, conformément aux garde-fous. Cette VM ne sert pas au calcul de la couverture de référence.

## Échecs et limites de diffusion

- La reconstruction B a rendu un ZIP source identique. Le portable et Setup diffèrent. Les deux programmes principaux ont la même taille, 47 octets différents, des horodatages PE et MVID distincts. Après neutralisation en mémoire de l’horodatage PE, du MVID binaire et de sa représentation textuelle dans le nom généré par le compilateur, les deux programmes principaux sont identiques. Les fichiers livrés n’ont pas été modifiés. L’icône et le moteur assemblé sont identiques. Setup embarque le programme et son empreinte. La reproductibilité binaire n’est pas démontrée. Provenance.json est une déclaration locale non signée.
- L’essai Defender dans la VM initiale a échoué (0x800106ba). Selon le titulaire, les analyses suivantes sur l’hôte et sur le portable extrait de cette ancienne livraison n’ont signalé aucune menace. La première durée journalisée était de zéro seconde. Aucun verdict n’est transposable à la RC.1. Voir la [procédure](Publication.md).
- Actualisation réseau complète, parité exhaustive des anciennes fonctions, couverture multi-postes, audit indépendant et CI distante non validés. La lecture des caches ne teste pas le téléchargement. Les seuils de confiance utilisent des libellés de rapport et doivent être testés à chaque évolution de format.
- Avant diffusion, organiser une analyse antivirus isolée opérationnelle, tester les mises à jour des catalogues, le comportement sur d’autres profils et les limites des imports, définir le canal de sécurité, faire examiner et signer les exécutables si autorisé, puis autoriser séparément toute publication.
