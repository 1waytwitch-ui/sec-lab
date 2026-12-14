<p align="center"><img src="assets/banner.svg" alt="SEC LAB — Windows Security &amp; Vulnerability Intelligence" width="100%"></p>

<p align="center"><a href="README.md">English</a> · <a href="README.fr.md">Français</a></p>

# SEC LAB 1.0.0 · Release Candidate 1

**Windows x64 · Local first · MIT · v1.0.0-rc.1**

SEC LAB aide à examiner les protections Windows et les vulnérabilités possibles avant une opération sensible. Cette version candidate non signée est destinée à l’évaluation. La diffusion publique reste soumise à autorisation.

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

La [publication prévue](https://github.com/1waytwitch-ui/sec-lab/releases/tag/v1.0.0-rc.1) et le [futur site](https://1waytwitch-ui.github.io/sec-lab/) peuvent être indisponibles. Comparer les SHA-256 avec une référence fiable obtenue séparément. Extraire entièrement le ZIP dans un dossier local privé. Ouvrir SEC-LAB.exe en compte standard sous Windows 11 x64 avec Windows PowerShell 5.1 et .NET Framework 4.8 ou supérieur. L’option `--portable` conserve les données près du programme. Setup installe le même exécutable et LICENSE pour l’utilisateur courant.

[Compilation et vérification](Build.md) · [SBOM](SBOM.cdx.json) · [Guide](Guide.md) · [Méthode](Methode.md) · [Confidentialité](docs/PRIVACY-TECHNICAL.md) · [Signalement](docs/SECURITY-TECHNICAL.md) · [Composants tiers](Dependances.md)

**Don't trust. Verify.**

Engineered by Pigeon chanceux

[MIT](LICENSE) · Copyright (c) 2026 Pigeon chanceux
