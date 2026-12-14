# Composants et licences

- SEC LAB 1.0.0, application C# et scripts PowerShell intégrés. [Licence MIT](LICENSE) · Copyright (c) 2026 Pigeon chanceux. Conserver la notice et le texte de permission. La licence du projet ne change pas celle des composants tiers.
- Windows x64, WPF, Windows Forms pour Setup, .NET Framework 4.8, System.Web.Extensions, System.Security, Windows PowerShell 5.1, CIM, fournisseurs Windows, DPAPI, Windows Trust et API système. Composants du poste soumis aux conditions Microsoft applicables à Windows et .NET Framework. Aucun runtime Microsoft redistribué.
- Compilation via le compilateur C# du Framework Windows. Aucun paquet NuGet, moteur web, pilote, SQLite ou service embarqué.
- Données optionnelles téléchargées directement auprès de CISA KEV, NVD, GitHub Security Advisories, OSV, MSRC et Microsoft .NET. Les catalogues locaux ne sont pas distribués. Conditions propres aux fournisseurs. Les identifiants CVE et les noms de produits appartiennent à leurs titulaires.
- Références de support et de correctifs consultables dans les preuves du moteur, notamment [Microsoft .NET](https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core) et [Tailscale TS-2022-004](https://tailscale.com/security-bulletins#ts-2022-004).




- Icône SEC LAB générée localement par Icon.ps1 avec System.Drawing. Le programme utilise aussi Windows Forms pour la zone de notification et le composant Windows Script Host pour le raccourci facultatif.
- Métadonnées publiques interrogées manuellement par HTTPS. L’index local est propre au profil. Aucune base personnelle préremplie. This product uses data from the NVD API but is not endorsed or certified by the NVD.
- Les empreintes des fichiers livrés figurent dans SHA256SUMS.txt. Aucun certificat de publication incorporé. Les fichiers de protocole et de tests sont réservés aux sources.





- History.cs utilise GZipStream, SHA-256, JavaScriptSerializer et DPAPI. Aucune base externe redistribuée dans le ZIP. Les flux annuels publics NVD sont récupérés à la demande. Les fournisseurs de données conservent leurs droits respectifs.
- Dependencies.cs inspecte des métadonnées locales en lecture seule. Les exemples PowerShell sont présentés sous forme de texte. Protocol.cs appartient aux essais isolés et ne fait pas partie du programme standard.

Les actions GitHub référencées sont des outils de CI externes. Leurs implémentations ne sont pas incluses. La capture de démonstration montre une VM isolée. Aucun paquet de police, système Windows ou catalogue fournisseur n’est fourni.
