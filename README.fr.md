<p align="center"><img src="assets/banner.svg" alt="SEC LAB — Windows Security &amp; Vulnerability Intelligence" width="100%"></p>

<p align="center"><a href="README.md">English</a> · <a href="README.fr.md">Français</a></p>

# SEC LAB 1.0.0 · Release Candidate 2

**Windows x64 · Local first · MIT · v1.0.0-rc.2**

SEC LAB aide à examiner les protections Windows et les vulnérabilités possibles avant une opération sensible. Cette version candidate non signée est destinée à l’évaluation. La RC.2 est disponible en préversion publique.

Les quatre compteurs de la page Vulnérabilités filtrent les CVE confirmées, à vérifier ou écartées et les produits non évalués. Dépliez les détails pour copier le lien officiel. Le rapport HTML propose aussi un lien direct. Pour Visual C++, comparez séparément le paquet déclaré et les copies de DLL observées par architecture. Une version seule ne confirme aucune CVE.

## Fonctions disponibles

- Lancer un audit hors ligne en compte standard. Examiner les permissions, démarrages, comptes, connexions, indices de sauvegarde et exports locaux d’événements 4688.
- Comparer les versions aux règles disponibles. Consulter les preuves CPE et PURL, les fins de support et les inconnues. L’actualisation des référentiels est manuelle. Relancer ensuite un audit.
- Cliquer sur un compteur de gravité pour examiner les preuves. SL-1 distingue risque observé et confiance. Des données insuffisantes peuvent empêcher le calcul de la note.
- Simuler une correction, reporter ou accepter temporairement un risque, puis vérifier après intervention manuelle. Les réparations Windows et le collecteur privilégié sont désactivés.
- Démarrer volontairement la surveillance et l’arrêter depuis chaque page. Les rapports locaux sont protégés par DPAPI. Relire les exports en clair avant tout partage.

![Tableau de bord dans une VM Windows isolée](website/dashboard.png)

## Résultats et limites

La référence compte **138/155 identités rapprochées** et **38/155 produits évalués au moins partiellement**. La VM hors ligne a mesuré **68/81 collectes**. **11 assertions SL-1** ont réussi. Ces essais sont distincts. La capture et les mesures de référence proviennent de la qualification initiale du moteur. Elles ne valent pas analyse antivirus des nouveaux fichiers.

La couverture CVE est partielle. Aucun audit indépendant ni signature numérique. La reproductibilité binaire n’est pas démontrée. Une note élevée ne permet pas d’exclure une compromission. Voir le [bilan de référence](website/docs/Bilan.md) et l’[audit interne](Audit.md).

## Évaluer la RC

La [page de la préversion](https://github.com/1waytwitch-ui/sec-lab/releases/tag/v1.0.0-rc.2) et le [site officiel](https://1waytwitch-ui.github.io/sec-lab/) donnent accès aux téléchargements et aux instructions de vérification. Comparer les SHA-256 avec une référence fiable obtenue séparément. Extraire entièrement le ZIP dans un dossier local privé. Ouvrir SEC-LAB.exe en compte standard sous Windows 11 x64 avec Windows PowerShell 5.1 et .NET Framework 4.8 ou supérieur. L’option `--portable` conserve les données près du programme. Setup installe le même exécutable et LICENSE pour l’utilisateur courant.

[Compilation et vérification](Build.md) · [SBOM](SBOM.cdx.json) · [Guide](Guide.md) · [Méthode](Methode.md) · [Confidentialité](docs/PRIVACY-TECHNICAL.md) · [Signalement](docs/SECURITY-TECHNICAL.md) · [Composants tiers](Dependances.md)

**Don't trust. Verify.**

Engineered by Pigeon chanceux

[MIT](LICENSE) · Copyright (c) 2026 Pigeon chanceux

Pour 7-Zip, Firefox, Thunderbird, Node.js, VLC et TeamViewer, le contrôle cible les chemins usuels sous Program Files et les DLL voisines. Un indicateur MSI du registre ne valide pas le paquet. Une signature vérifiée hors ligne ne démontre ni utilisation ni correction. Les dossiers personnalisés peuvent échapper au contrôle.
