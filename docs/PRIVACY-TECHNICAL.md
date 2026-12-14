# Confidentialité et communications

L’audit fonctionne localement. Aucun compte SEC LAB, suivi publicitaire, télémétrie applicative ni envoi d’inventaire prévu. L’application consulte des métadonnées Windows, les versions, les paramètres de protection et les journaux accessibles. Elle ne demande ni phrase de récupération, ni adresse de wallet, ni clé privée, ni mot de passe. Ne pas mettre de secret dans les notes ou les noms de fichiers.

Les rapports et le suivi utilisent DPAPI pour le compte courant. Les métadonnées de fichiers, les exports, les journaux techniques de test et les captures peuvent être lisibles en clair. Un processus exécuté sous le même compte peut accéder aux données. Le mode normal réutilise les répertoires SEC LAB 3 et SEC LAB Catalogs 1 sous LocalAppData. Le mode portable utilise SEC-LAB-Data. Les données restent après désinstallation. Sauvegarder puis supprimer uniquement les dossiers voulus après fermeture et vérification des autres utilisateurs de ces données. Examiner tout export avant partage, même agrégé.

## Réseau
L’actualisation volontaire demande des catalogues, des identifiants prédéfinis ou publics et des intervalles de dates. Les fournisseurs voient notamment l’adresse IP, l’heure et les ressources demandées. Les requêtes directes peuvent échouer sur un réseau imposant un proxy. Les sites de documentation ne sont pas tous contactés automatiquement. Hôtes HTTPS relevés dans le moteur, y compris les liens de référence :

- api.github.com
- api.msrc.microsoft.com
- api.osv.dev
- builds.dotnet.microsoft.com
- chromereleases.googleblog.com
- codeload.github.com
- cveawg.mitre.org
- docs.python.org
- dotnet.microsoft.com
- epss.empiricalsecurity.com
- github.com
- learn.microsoft.com
- nodejs.org
- nvd.nist.gov
- services.nvd.nist.gov
- tailscale.com
- www.7-zip.org
- www.cisa.gov
- www.python.org
- www.teamviewer.com

Les services du système, le DNS, le contrôle des certificats et l’antivirus suivent leurs propres politiques. Il n’y a pas eu de capture exhaustive du trafic. Le site statique n’a pas de traceur. Les journaux du futur hébergeur dépendront de sa configuration.
