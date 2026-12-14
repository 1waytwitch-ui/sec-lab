# Construction et vérification

Utiliser un dossier local vierge, privé, sans jonction. Environnement de référence Windows x64, Windows PowerShell 5.1.26100.10068 64 bits, .NET Framework 4.8 ou supérieur avec WPF et compilateur Framework64 v4.0.30319, csc.exe version 14.8.10001.0. SHA-256 du compilateur utilisé ECA02E6B15CDE93009A59A3D129D5A77FB5008F2E1CF62CF573B6737C747ECC3. Les correctifs Windows peuvent modifier ce fichier. Examiner les différences, conserver les mises à jour de sécurité.

Depuis la racine des sources, utiliser une stratégie d’exécution autorisée. Ces commandes ne téléchargent pas de dépendance.

~~~powershell
.\Tests.ps1
.\Build.ps1
.\ScoreTests.ps1
.\Package.ps1
.\Verify.ps1 -Folder ..\Distribution-1.0.0
~~~

Build assemble dix scripts en ressource, vérifie leur syntaxe, génère l’icône et compile le programme x64. Package exige un dossier frère Distribution-1.0.0 vide, incorpore le programme, LICENSE et leurs deux empreintes dans Setup, vérifie la liste fermée de chaque ZIP et recalcule chaque empreinte. Les tests de notation utilisent les types Row et Report extraits du moteur. Isolated.cs et Protocol.cs ne sont pas liés au programme public. Le workflow de compilation est manuel et suppose un dépôt propre sur windows-2022 avec Windows PowerShell x64, WPF, le compilateur Framework et les assemblages Windows. Le script de vérification contrôle les trois fichiers du manifeste. La CI ne lance pas d’audit de poste. Elle n’a pas été exécutée sur GitHub.

Pour vérifier une livraison sans exécuter de script, utiliser Get-FileHash -Algorithm SHA256 sur chacun des trois fichiers et comparer toutes les valeurs à une référence authentifiée séparément. Le manifeste fourni à côté des binaires peut être remplacé avec eux.

## Refaire la comparaison
Extraire deux fois les mêmes sources dans des arborescences séparées. Exécuter les mêmes étapes, puis comparer les empreintes des programmes, de Setup et des archives. Comparer les ressources et les fichiers sources, l’identifiant MVID des modules et les horodatages PE et ZIP avant toute conclusion. Le compilateur Framework et les bibliothèques système proviennent du poste. La SBOM donne les versions d’assemblages, sans verrouillage des révisions de Windows. La configuration ne garantit pas de résultats identiques octet pour octet.
