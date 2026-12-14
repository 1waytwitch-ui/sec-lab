using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Security.Cryptography;

public sealed class SecurityScore {
 public string Method,Scope,Heading,Confidence,Message,Explanation;
 public int? Value;
 public bool Urgent;
 static readonly int[] Weights={30,25,20,15,10};
 static readonly string[] Names={"Vulnérabilités et mises à jour","Protections Windows","Intégrité et persistance","Comptes et réseau","Sauvegardes et reprise"};
 public static bool Potential(Row row){
  return row.Category=="Vulnérabilité potentielle"||row.Title.StartsWith("À confirmer")||
   (row.Level<4&&row.Title.Contains("CVE-")&&row.Category!="Vulnérabilité confirmée");
 }
 static int Domain(Row x){
  string t=x.Title;
  if(x.Module==2||x.Module==5||t.Contains("CVE-")||Potential(x)||t.StartsWith("Fin de support")||t.StartsWith("Windows · cumulatif")||x.Category=="Vulnérabilité confirmée")return 0;
  if(x.Module==8||t.Contains("sauvegarde"))return 4;
  if(x.Module==3||Regex.IsMatch(t,"(?i)persistance|démarrage|pilotes|intégrité"))return 2;
  if(x.Module==4||x.Module==6||Regex.IsMatch(t,"(?i)UAC|permission|privilège"))return 3;
  return 1;
 }
 static bool Missing(Row row){
  string state=row.State??"";
  return state.StartsWith("Non vérifié")||state.StartsWith("Accès refusé")||state.StartsWith("Erreur");
 }
 static int Read(string text,string label){
  int value;
  return Int32.TryParse(Regex.Match(text,@"\b(\d{1,6}) "+label).Groups[1].Value,out value)?value:0;
 }
 static int Percent(int x,int n){return n>0&&x<=n?(int)(100L*x/n):0;}
 static string Band(int v){
  return v>=90?"Risque observé faible":v>=75?"Vigilance normale":v>=60?"Prudence recommandée":v>=40?"Vigilance renforcée":"Risque important";
 }
 public static SecurityScore Evaluate(Report report,Report previous){
  var s=new SecurityScore{Method="SL-1"};
  var rows=report.Rows;
  var coverage=rows.FirstOrDefault(x=>x.Title=="Couverture des produits");
  string text=coverage==null?"":coverage.Detail??"";
  int total=Read(text,"produits et versions distincts"),covered=Read(text,"évalués au moins partiellement"),identified=Read(text,"identifiés");
  int cve=Percent(covered,total),identity=Percent(identified,total),collection=Percent(report.Measured,report.Measured+report.Unknown);
  bool fresh=text.Contains("NVD différentiel UTC")&&!text.Contains("obsolète")&&!text.Contains("périmé");
  bool journal=rows.Any(x=>x.Title.Contains("4688")&&x.State=="Mesuré");
  var controls=rows.Where(x=>x.Level==4&&(Missing(x)||x.State=="Conforme"||x.State=="Non conforme"||x.State=="Mesuré")).ToArray();
  var gaps=controls.Where(Missing).Select(x=>x.Title).ToArray();
  var observed=controls.Where(x=>!Missing(x)&&!String.IsNullOrWhiteSpace(x.Detail)).ToArray();
  int domains=observed.Select(Domain).Distinct().Count();
  s.Confidence=collection<50||domains<3||cve<20||identity<50?"Insuffisante":
   !fresh||collection<80||cve<50||identity<75?"Limitée":
   journal&&collection>=95&&cve>=80&&identity>=95&&gaps.Length==0?"Élevée":"Modérée";
  var profile=controls.Select(x=>x.Module+"|"+x.Title+"|"+Missing(x)+"|"+(x.Title.StartsWith("Inventaire")?x.Hash:"")).OrderBy(x=>x,StringComparer.Ordinal);
  using(var sha=SHA256.Create()){
   string key=String.Join("\n",profile)+"|"+total+"|"+covered+"|"+identified+"|"+fresh+"|"+s.Confidence;
   s.Scope=Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(key)));
  }
  var losses=new int[5];
  var factors=new string[5];
  int ceiling=100;
  string priority="";
  foreach(var x in rows.Where(x=>x.Level<4||x.State=="Non conforme").OrderBy(x=>x.Level).ThenBy(x=>x.Title,StringComparer.Ordinal)){
   if(Missing(x)||String.IsNullOrWhiteSpace(x.Detail))continue;
   int d=Domain(x);
   bool possible=Potential(x),context=x.Title.Contains("BitLocker");
   bool urgent=!possible&&!context&&(x.Level==0||x.Category=="Signal crédible de compromission");
   int loss=context?5:possible?10:urgent?100:x.Level==1?70:x.Level==3?15:40;
   if(loss>losses[d]){losses[d]=loss;factors[d]=x.Title+(possible?" (hypothèse, impact limité)":"");}
   int cap=urgent?39:loss>=70?74:100;
   if(cap<ceiling){ceiling=cap;priority=x.Title;}
   s.Urgent|=urgent;
  }
  var b=new StringBuilder("Méthode SL-1 · gravité dominante par domaine\n");
  int sum=0;
  for(int i=0;i<5;i++){
   bool measured=losses[i]>0||observed.Any(x=>Domain(x)==i);
   b.AppendLine(Names[i]+" · poids "+Weights[i]+" % · "+(measured?(100-losses[i])+"/100":"non évalué")+(factors[i]==null?"":" · "+factors[i]));
   sum+=Weights[i]*losses[i];
  }
  if(ceiling<100)b.AppendLine("Plafond "+ceiling+" · "+priority);
  if(s.Confidence!="Insuffisante"&&domains==5)s.Value=Math.Min(ceiling,100-(sum+50)/100);
  bool limited=s.Confidence=="Limitée";
  s.Heading=(s.Value.HasValue?(limited?"Indice provisoire ":"Indice ")+s.Value+"/100 · "+(limited&&s.Value>=75?"Vigilance à préciser":Band(s.Value.Value)):"Indice non calculable")+" · Confiance "+s.Confidence;
  s.Message=s.Urgent?"Priorité immédiate · "+priority+". Vérifiez ce constat avant toute opération sensible.":
   !s.Value.HasValue?"Périmètre incomplet. Vérifiez les contrôles manquants avant toute opération sensible.":
   ceiling<100?"Avant une opération sensible, examinez en priorité "+priority+".":
   limited?"Couverture limitée. Complétez les contrôles avant de vous fier à cet indice.":
   sum>0?"Examinez les écarts et les hypothèses avant de signer une transaction.":"Aucun écart majeur relevé sur le périmètre évalué. Restez vigilant.";
  b.AppendLine("\nLes mises à jour et les protections de base pèsent le plus. L’intégrité, les accès et la reprise complètent l’analyse. Les décisions de report ne réduisent pas le risque.");
  b.AppendLine("Collectes "+collection+" % · produits évalués "+covered+"/"+total+" · identifiés "+identified+"/"+total+" · domaines observés "+domains+"/5");
  b.AppendLine("Différentiel NVD "+(fresh?"récent lors de la collecte":"absent ou ancien")+" · journal 4688 "+(journal?"lu":"indisponible"));
  b.AppendLine("Non évalués · "+(gaps.Length==0?"aucune lacune signalée par les sondes":String.Join(", ",gaps)));
  var prior=previous==null?null:previous.Score;
  bool comparable=prior!=null&&prior.Method==s.Method&&prior.Scope==s.Scope&&prior.Value.HasValue&&s.Value.HasValue;
  b.AppendLine(comparable?"Depuis le "+previous.Stamp+" · "+prior.Value+" → "+s.Value+" /100":"Évolution indisponible · référence absente ou non comparable.");
  b.AppendLine("\nActions prioritaires");
  if(!fresh||cve<50)b.AppendLine("Actualisez les référentiels puis vérifiez les versions sans règle auprès des éditeurs.");
  if(losses[0]>0)b.AppendLine("Vérifiez les correctifs, les versions et les dépendances avant toute mise à jour.");
  if(losses[1]>0)b.AppendLine("Contrôlez les protections effectives et les éventuelles solutions de remplacement.");
  if(losses[2]>0||losses[3]>0)b.AppendLine("Examinez les démarrages, les droits et les accès réseau avant une administration distante.");
  if(losses[4]>0||!observed.Any(x=>Domain(x)==4))b.AppendLine("Vérifiez une restauration sur copie avant de modifier des documents confidentiels.");
  b.AppendLine(s.Urgent||ceiling<100?"Pour les comptes importants, mots de passe, plateformes financières et wallets, privilégiez si possible un appareil mieux vérifié pendant l’examen.":"Avant de saisir des identifiants ou de signer avec un wallet, vérifiez la destination et les détails de l’opération.");
  b.AppendLine("Cet indice ne certifie pas la sécurité et ne démontre aucune compromission.");
  s.Explanation=b.ToString();return s;
 }
}
