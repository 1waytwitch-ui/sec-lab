# Préparer la publication v1.0.0-rc.2

Le code et sa documentation sont sous licence MIT, Copyright (c) 2026 Pigeon chanceux. Conserver LICENSE dans chaque copie. Vérifier les conditions propres aux composants et fournisseurs dans Dependances.md.

1. Relire la branche, les auteurs et le contenu de chaque révision de la PR. Le dépôt de travail est privé. Le changement de visibilité, la fusion et la publication exigent une décision du titulaire.
2. Comparer les sources à la révision retenue et joindre le manifeste, la provenance et la SBOM de la construction exacte. Le ZIP source exclut .git et les fichiers générés. Les exécutables de cette RC sont non signés et la reproductibilité binaire reste à démontrer.
3. Vérifier les trois artefacts selon la procédure ci-dessous. Préparer une préversion GitHub avec les noms du manifeste sous v1.0.0-rc.2. Tester chaque téléchargement après autorisation. Prévoir GitHub Private Vulnerability Reporting et vérifier sa disponibilité avant de l’annoncer.
4. Le workflow Pages est manuel. Il exige un dépôt public, main, le fichier sur la branche par défaut, Actions autorisé, Pages configuré pour GitHub Actions et les autorisations de l’environnement github-pages. Il publie uniquement website. Ne le déclencher qu’après approbation. Adresse cible https://1waytwitch-ui.github.io/sec-lab/ . Aucun déploiement n’est acquis.

## Analyse locale des nouveaux fichiers

Utiliser une VM de test dédiée avec Defender déjà actif et ses signatures à jour. Déconnecter le réseau avant introduction des artefacts. Ne modifier aucune protection de l’hôte et ne pas activer de service désactivé. En l’absence de moteur opérationnel, consigner le test comme non réalisé.

- Relever les versions de la plateforme et des signatures avec Get-MpComputerStatus. Vérifier chaque SHA-256 contre une source indépendante. Extraire le portable et les sources dans deux dossiers vierges.
- Dans la VM hors réseau, utiliser l’analyse personnalisée Defender sur les trois fichiers puis sur les deux dossiers extraits. Vérifier l’historique de protection et les événements de début, fin, erreur et détection du journal Defender. Consigner pour chaque cible son empreinte, les heures, la durée, la couverture observable et le verdict. Une durée nulle ne démontre pas une inspection exhaustive.
- Conserver uniquement un compte rendu expurgé. Détruire l’environnement de test sans le reconnecter. Aucun envoi de fichier ni de condensat à un service externe. Un résultat négatif ne garantit pas l’innocuité.

L’analyse rapportée par le titulaire pour la livraison du 14 décembre 2026, incluant le portable extrait, ne signalait aucune menace. Sa première durée journalisée était de zéro seconde. Elle ne s’applique pas aux nouveaux artefacts.

## Notes de préversion

RC.2 distingue les paquets Visual C++ des DLL observées et signale les divergences de version ou de plateforme. Les fiches regroupent les CVE et les quatre compteurs filtrent les résultats. Les recherches locales sont ciblées. Les logiciels non évalués restent visibles. Le collecteur privilégié demeure désactivé. Les mesures de la RC.1 et ses résultats antivirus ne qualifient pas cette construction.
