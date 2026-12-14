# Lire la couverture des vulnérabilités

SEC LAB compte les couples produit et version distincts de l’inventaire du registre. Plusieurs architectures ou éditions peuvent former des lignes distinctes. Les paquets AppX et MSIX recensés séparément ne modifient pas ce dénominateur. Un audit du registre ne détecte pas exhaustivement les copies portables ou les bibliothèques embarquées.

## Interpréter une ligne

1. **Identité.** Une association de libellé et d’éditeur reste déclarative. Pour certains produits, le moteur recoupe aussi le certificat hors ligne, l’entreprise et la version du fichier. Une validation locale ou un refus est attaché à l’identité proposée. Une correspondance CPE exacte dans le dictionnaire, un identifiant PURL générique et une preuve de paquet NuGet n’ont pas la même valeur. Aucun ne confirme à lui seul une vulnérabilité.
2. **Couverture directe.** Au moins une règle exploitable a permis de comparer la version ou un contrôle ciblé a établi une preuve de version applicable. Une version hors plage compte comme une comparaison effectuée. Cette métrique ne mesure ni le nombre de vulnérabilités ni le pourcentage du catalogue mondial disponible.
3. **Portée.** Le statut « toutes les plages NVD locales » concerne uniquement les règles chargées et interprétées. Un contexte, une édition ou une architecture indéterminés peuvent laisser une évaluation partielle. L’absence de règle laisse un produit non évalué. Les fichiers de cache, leur date et les déclarations des éditeurs peuvent évoluer.
4. **Relations.** Une version et une architecture concordantes permettent de proposer un parent. Un lien Windows Installer recoupé apporte une preuve supplémentaire. Cette édition ne transfère aucune couverture au seul motif qu’un parent est connu. Les sous-composants restent au dénominateur.
5. **Décision.** Avant une correction, vérifier le bulletin de la branche installée, l’exposition réelle, le correctif fournisseur, les éventuels rétroportages et les applications dépendantes. Une piste NVD ou une présence dans KEV ne démontre ni l’exploitation locale ni une compromission.

## Changements dans la version 1.0.0

- Visual C++ Redistributable est distingué des composants Minimum et Additional. Le rapprochement exige un libellé de paquet reconnu, Microsoft Corporation, une architecture explicite et une version numérique concordante après normalisation des zéros finaux. Une divergence suspend la comparaison. Plusieurs redistribuables peuvent relever du même bulletin. Ne pas additionner ces lignes pour estimer des incidents distincts.
- Windows Subsystem for Linux reconnaît également le libellé sans préfixe Microsoft, à éditeur concordant. Les distributions Linux et leur contenu restent hors de cette comparaison.
- Des applications supplémentaires sont reconnues par couple éditeur et produit. Les familles locales restent dépourvues de couverture CVE tant qu’elles n’ont pas une règle dédiée.
- Les métadonnées signées peuvent compléter une version absente du libellé. Pour Python, le lanceur, les composants et l’interpréteur sont distincts. Un conflit de branche WinGet interrompt le rapprochement.
- Pour FFmpeg, une exclusion d’une branche numérique ne suffit pas à exclure les autres branches. Pour 7-Zip, une restriction explicite du bulletin peut exclure une architecture. Les conditions non interprétées restent à examiner.

## Limites des sources

L’historique NVD local est filtré par famille et complété par des fiches et des changements récents. CVE.org, les bulletins éditeurs, CISA KEV et EPSS apportent des éléments de contexte suivant leur disponibilité. Les échantillons GHSA et OSV et l’index mensuel MSRC ne constituent pas une recherche exhaustive dans chaque écosystème. Consulter dans le rapport la date de chaque source et les démarches proposées pour chaque cas non évalué.

Les tests hors ligne dans Tests.ps1 comprennent des identités synthétiques, des conflits de version et de branche, les contextes et les bornes. Aucun inventaire privé n’est nécessaire à ces tests.
