using System;
using System.Collections.Generic;
using System.Linq;

// Catalogue fermé. Aucune chaîne n’est transmise à un interpréteur.
public enum Topic { Review, Patching, Software, Runtime, Permissions, Service, Firewall, Startup, Settings, Residual }
public sealed class Advice {
 public readonly Topic Kind;
 public readonly string Action,Proposal,Diagnostic,Dependencies,Backup,Rollback;
 public Advice(Topic k,string button,string goal,string read,string deps,string backup,string undo){
  Kind=k;Action=button;Proposal=goal;Diagnostic=read;Dependencies=deps;Backup=backup;Rollback=undo;
 }
 public bool Executable {get{return false;}}
 public static readonly Advice[] Items={
  new Advice(Topic.Review,"Corriger","Identifier la cause et confirmer le périmètre.","Get-Date","Validation de la preuve et du propriétaire. Risque de faux positif.","Conserver le relevé chiffré.","Aucune mutation prévue."),
  new Advice(Topic.Patching,"Mettre à jour","Comparer le build installé au bulletin et aux correctifs de remplacement.",@"Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select-Object DisplayVersion,CurrentBuildNumber,UBR","Sauvegarde testée, espace libre et fenêtre de redémarrage. Vérifier les échecs historiques avant de décider.","Préparer une image vérifiée et un support de récupération.","Retour soumis à la possibilité de retrait du correctif. Aucune garantie."),
  new Advice(Topic.Software,"Mettre à jour","Examiner le bulletin, la provenance et les rétroportages. Une version seule ne suffit pas.","Get-Package -ProviderName Programs | Select-Object Name,Version","Vérifier la signature éditeur, le canal et les dépendances. Une mise à jour peut casser la compatibilité.","Conserver les paramètres et le programme signé antérieur.","Tester la réinstallation de la version validée dans un environnement isolé."),
  new Advice(Topic.Runtime,"Désinstaller","Rechercher d’abord les applications dépendantes. Préférer une migration testée.",@"Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'dotnet\shared') -Directory | ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -Directory }","Une application peut cesser de démarrer. Vérifier l’architecture, la version et les déploiements autonomes.","Préserver les configurations et le paquet signé de retour.","Réinstaller en environnement isolé si le runtime est encore nécessaire."),
  new Advice(Topic.Permissions,"Corriger","Faire valider la politique et les droits attendus pour chaque identité.","Get-Acl -LiteralPath $env:ProgramFiles | Select-Object AreAccessRulesProtected","Les droits hérités peuvent être nécessaires. Un changement peut empêcher tout accès.","Exporter avant intervention les ACL de la seule cible validée.","Restaurer le descripteur initial de la même cible, après validation."),
  new Advice(Topic.Service,"Désactiver","Vérifier le rôle du service et les fonctions qui en dépendent.","Get-Service | Group-Object Status","Préserver les accès distants légitimes et les services système. Risque de coupure.","Relever le démarrage et l’état initial.","Réappliquer le mode antérieur après validation."),
  new Advice(Topic.Firewall,"Corriger","Comparer la politique attendue aux profils et aux règles effectives.","Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction","Éviter de perdre une session distante. Une console de secours est nécessaire.","Sauvegarder la politique et identifier les règles gérées.","Préparer la restauration ciblée de la règle et du profil."),
  new Advice(Topic.Startup,"Désactiver","Confirmer avec le propriétaire le rôle de l’entrée de démarrage.","Get-ScheduledTask | Group-Object State","Un démarrage automatique peut être nécessaire au fonctionnement d’une application.","Conserver la définition validée et son état.","Réactiver la définition d’origine sans modifier les autres entrées."),
  new Advice(Topic.Settings,"Corriger","Vérifier le réglage attendu et la politique de l’organisation.","Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,IsTamperProtected","Une politique de sécurité ou un produit tiers peut avoir priorité.","Préserver la stratégie actuelle et le moyen de récupération.","Faire valider la réapplication de la politique initiale."),
  new Advice(Topic.Residual,"Désinstaller","Contrôler la propriété exclusive et l’absence de composants partagés.","Get-Package -ProviderName Programs | Measure-Object","Une trace historique peut être utile. Aucun fichier ne doit être retiré sur son seul nom.","Copie chiffrée vérifiée avec manifeste préalable.","Restaurer uniquement les éléments validés sans écrasement.")
 };
 public static Advice For(Row row){
  string t=row.Title??"";Topic k=Topic.Review;
  if(t.StartsWith("Windows · cumulatif")||t.StartsWith("Windows Update")||t.StartsWith("Maintenance Windows"))k=Topic.Patching;
  else if(t.StartsWith("À confirmer")||t.StartsWith("Plages NVD"))k=Topic.Software;
  else if(t.StartsWith("Fin de support")||t.StartsWith("Cycle de support"))k=Topic.Runtime;
  else if(t.StartsWith("Pare-feu")||t.StartsWith("Règles pare-feu"))k=Topic.Firewall;
  else if(t.Contains("ACL")||t.Contains("NTFS"))k=Topic.Permissions;
  else if(t.StartsWith("Services"))k=Topic.Service;
  else if(t.StartsWith("Tâches")||t.StartsWith("Démarrage"))k=Topic.Startup;
  else if(t.StartsWith("Présence logicielle"))k=Topic.Residual;
  else if(row.Module==1)k=Topic.Settings;
  return Items.Single(a=>a.Kind==k);
 }
 public string Describe(Row row){
  return row.Title+"\n"+row.Detail+"\n\nProposition · "+Proposal+"\nDépendances et risques · "+Dependencies+
   "\nSauvegarde · "+Backup+"\nPrivilèges · diagnostic standard, certains résultats peuvent être refusés. Modification verrouillée."+
   "\nSimulation · projection locale sans écriture sur Windows. Aucun changement de risque réel."+
   "\nAprès intervention autorisée · nouvel audit et comparaison avec le relevé initial.\nRetour · "+Rollback+
   "\n\nCommande de diagnostic à examiner, jamais exécutée par SEC LAB\n"+Diagnostic;
 }
}
// Modèle synthétique uniquement. Ne représente ni un compte ni une ressource Windows.
public sealed class Scenario {
 readonly Topic topic;
 readonly bool original;
 public bool Value {get;private set;}
 public Scenario(Topic key,bool state){if(!Enum.IsDefined(typeof(Topic),key))throw new ArgumentException();topic=key;original=Value=state;}
 public void Apply(Topic key,bool confirmed){if(!confirmed||key!=topic||topic==Topic.Review)throw new InvalidOperationException();Value=!original;}
 public void Restore(){Value=original;}
}











