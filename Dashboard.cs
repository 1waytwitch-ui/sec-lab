using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Controls.Primitives;
using System.Text;
partial class PanelWindow {
 int selection=-1;
 ScrollViewer viewport;
 readonly string[] severityNames={"Critiques","Élevés","Modérés","Faibles","Informatifs","Non évalués"};
 readonly string[] severityColors={"#FF686E","#FF985A","#F4D568","#70B9FF","#CAD9E0","#AEC3D9"};
 bool Shows(Row row,int code){
  if(code<0||code==6)return row.Level<4;
  if(code<4)return row.Level==code;
  if(code==4)return row.Level==4&&!Unknown(row);
  if(code==5)return Unknown(row);
  if(code==7)return row.Level<4&&Advice.For(row).Executable;
  if(code==8)return row.Category=="Vulnérabilité confirmée";
  if(code==9)return row.Category=="Vulnérabilité potentielle"||(r.Potential.GetValueOrDefault()>0&&row.Title.StartsWith("Plages NVD"));
  return row.Module==1;
 }
 void Choose(int code){
  if(r.Findings!=null&&(code==8||code==9)){page=2;findingFilter=-1;FilterFindings(code-8);return;}
  page=0;selection=selection==code?-1:code;query.Clear();filter.SelectedIndex=0;
  Render();viewport.ScrollToTop();
 }
 Button Metric(int code,string title,string value,Brush accent){
  var button=Btn("",()=>Choose(code));button.Tag=code;
  button.HorizontalContentAlignment=HorizontalAlignment.Stretch;
  button.Padding=new Thickness(9,5,7,5);button.MinHeight=57;button.Background=selection==code?ColorOf("#204750"):card;
  button.BorderBrush=accent;button.BorderThickness=new Thickness(3,0,0,0);
  var content=new StackPanel();
  var number=Label(value,18,accent);number.FontWeight=FontWeights.Bold;number.Margin=new Thickness(0);
  var caption=Label(title,12,ink);caption.Margin=new Thickness(0,2,0,0);
  content.Children.Add(number);content.Children.Add(caption);button.Content=content;
  button.ToolTip="Afficher les lignes correspondantes · cliquer à nouveau pour revenir aux priorités";
  System.Windows.Automation.AutomationProperties.SetName(button,title+" "+value);
  return button;
 }
 void ExplainScore(){
  var modal=new Window{Owner=this,Title="Comprendre ma note",Width=Math.Min(740,ActualWidth-40),Height=Math.Min(680,ActualHeight-40),Background=dark,WindowStartupLocation=WindowStartupLocation.CenterOwner};
  modal.Content=new TextBox{Text=r.Score.Heading+"\n"+r.Score.Message+"\n\n"+r.Score.Explanation,TextWrapping=TextWrapping.Wrap,IsReadOnly=true,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Background=card,Foreground=ink,Padding=new Thickness(18),FontSize=15};
  modal.ShowDialog();
 }
 void Dashboard(){
  if(r.Score!=null){
   var line=new DockPanel();
   var explain=Btn("Comprendre ma note",ExplainScore);
   DockPanel.SetDock(explain,Dock.Right);line.Children.Add(explain);
   line.Children.Add(Label(r.Score.Heading,17,r.Score.Urgent?ColorOf("#FF686E"):ink));
   body.Children.Add(line);
   body.Children.Add(Label(r.Score.Message,14,r.Score.Urgent?ColorOf("#FF985A"):muted));
  }else Add("Indice indisponible pour ce relevé historique.");
  var severities=new UniformGrid{Columns=ActualWidth<1010?3:6};
  for(int i=0;i<severityNames.Length;i++){
   int code=i;severities.Children.Add(Metric(code,severityNames[code],r.Rows.Count(x=>Shows(x,code)).ToString(),ColorOf(severityColors[code])));
  }
  body.Children.Add(severities);
  var summary=new UniformGrid{Columns=ActualWidth<1050?3:5};
  var protections=r.Rows.Where(x=>x.Module==1&&(x.State=="Conforme"||x.State=="Non conforme")).ToArray();
  int failed=protections.Count(x=>x.State=="Non conforme");
  int unknown=r.Rows.Count(x=>x.Module==1&&Unknown(x));
  string health=failed>0?failed+" écarts":protections.Length==0?"Inconnu":unknown>0?"Partiel":protections.Length+" vérifiées";
  summary.Children.Add(Metric(6,"Problèmes détectés",r.Risks.ToString(),ink));
  summary.Children.Add(Metric(7,"Corrections exécutables",r.Rows.Count(x=>Shows(x,7)).ToString(),muted));
  Func<int,string> countText=n=>n==0&&!r.Rows.Any(x=>x.Title=="Couverture des produits")?"—":n.ToString()+(r.Incomplete?"*":"");
  summary.Children.Add(Metric(8,"CVE confirmées",r.Findings==null?r.Rows.Count(x=>Shows(x,8)).ToString():countText(r.Findings.Where(x=>x.Status==0).Select(x=>x.Id).Distinct().Count()),ink));
  summary.Children.Add(Metric(9,"CVE à vérifier",r.Potential.HasValue?countText(r.Potential.Value):"—",ColorOf("#F4D568")));
  summary.Children.Add(Metric(10,"Protections Windows",health,failed>0?ColorOf("#FF985A"):mint));
  body.Children.Add(summary);
  var bar=new DockPanel();
  if(selection!=-1){
   var back=Btn("Retour aux priorités",()=>Choose(selection));DockPanel.SetDock(back,Dock.Right);bar.Children.Add(back);
  }
  string[] titles={"Critiques","Élevés","Modérés","Faibles","Informatifs","Contrôles non évalués","Tous les problèmes","Corrections exécutables","Vulnérabilités confirmées","Vulnérabilités potentielles","Protections Windows"};
  bar.Children.Add(Label(selection<0?"Problèmes prioritaires":titles[selection],19,ink));body.Children.Add(bar);
  Add("Relevé "+r.Stamp+"  ·  Couverture partielle. Une absence de détection ne garantit pas la sécurité.");
  if(selection==7)Add("Aucune modification système autorisée. Les diagnostics et simulations restent disponibles sur chaque constat.");
  if(selection==8)Add("Une confirmation exige une preuve indépendante de la version et des conditions d’application.");
  if(selection==5)Add("Ces compteurs concernent les contrôles du rapport. Les logiciels non évalués sont détaillés dans Logiciels.");
 }
 void Plan(Row row){
  var plan=Advice.For(row);
  var modal=new Window{Owner=this,Title="SEC LAB · Plan de vérification",Width=Math.Min(730,ActualWidth-40),Height=Math.Min(610,ActualHeight-40),Background=dark,WindowStartupLocation=WindowStartupLocation.CenterOwner};
  var panel=new DockPanel{Margin=new Thickness(18)};modal.Content=panel;
  var foot=new WrapPanel();DockPanel.SetDock(foot,Dock.Bottom);panel.Children.Add(foot);
  var disabled=Btn(plan.Action+" · verrouillé",()=>{});disabled.IsEnabled=false;foot.Children.Add(disabled);
  var undo=Btn("Restaurer · verrouillé",()=>{});undo.IsEnabled=false;foot.Children.Add(undo);
  foot.Children.Add(Btn("Fermer",()=>modal.Close(),true));
  panel.Children.Add(new TextBox{Text=plan.Describe(row),TextWrapping=TextWrapping.Wrap,IsReadOnly=true,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Background=card,Foreground=ink,Padding=new Thickness(14),FontSize=14});
  modal.ShowDialog();
 }
 void Priority(Row row){
  var content=new StackPanel();var color=ColorOf(severityColors[row.Level]);
  var title=Label(severityNames[row.Level].ToUpperInvariant()+"   /   "+row.Title,16,color);title.FontWeight=FontWeights.SemiBold;content.Children.Add(title);
  var proof=(row.Detail??"").Split('\n').FirstOrDefault()??"";
  content.Children.Add(Label(proof.Length>240?proof.Substring(0,240)+"…":proof,14,ink));
  var actions=new WrapPanel();
  actions.Children.Add(Btn("Diagnostiquer",()=>Plan(row),true));
  actions.Children.Add(Btn("Simuler",()=>Simulate(row)));
  actions.Children.Add(Btn("Afficher les commandes",()=>Plan(row)));
  actions.Children.Add(Btn("Vérifier à nouveau",()=>Run(false,false)));
  if(decisions!=null){
   actions.Children.Add(Btn("Reporter",()=>ReviewRisk(row,"Reporté")));
   actions.Children.Add(Btn("Accepter temporairement",()=>ReviewRisk(row,"Accepté temporairement")));
   actions.Children.Add(Btn("Note et échéance",()=>ReviewRisk(row,"Note")));
  }
  content.Children.Add(actions);
  if(decisions!=null&&decisions.ContainsKey(row.Title))content.Children.Add(Label("Décision · "+DecisionLabel(decisions[row.Title]),13,muted));
  content.Children.Add(new Expander{Header="Détails et précautions",Foreground=mint,Content=Label(row.Detail,14,ink)});
  body.Children.Add(new Border{Background=card,BorderBrush=color,BorderThickness=new Thickness(3,0,0,0),Margin=new Thickness(0,4,6,6),Padding=new Thickness(14,6,14,9),Child=content});
 }
 void Simulate(Row row){
  var plan=Advice.For(row);
  string label=plan.Kind==Topic.Software?"Aucune baisse simulée pour une vulnérabilité non confirmée.":"Si ce constat est résolu et validé par un nouvel audit, le total passerait de "+r.Risks+" à "+Math.Max(0,r.Risks-1)+".";
  MessageBox.Show(this,label+"\n\n"+plan.Dependencies+"\nRetour · "+plan.Rollback+"\n\nAucune action exécutée.","Simulation · "+row.Title);
 }
 void Technical(){
  var parts=r.Rows.Where(x=>new[]{"Couverture des produits","Bilan de qualification CVE","Qualité des identités","Sources complémentaires","Référentiels publics","Chiffrement · contexte"}.Contains(x.Title)).Select(x=>x.Title+"\n"+x.Detail);
  Fold("Couverture et sources · "+r.Coverage+" collectes · "+r.CVE+" lignes évaluées",String.Join("\n\n",parts),muted);
 }
}







partial class PanelWindow {
 static string DecisionLabel(string value){
  DateTime due;
  if(value.Length>=11&&value[10]=='|'&&DateTime.TryParseExact(value.Substring(0,10),"yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.None,out due))
   return (due.Date<=DateTime.Today?"À réévaluer depuis le ":"Réévaluation le ")+due.ToString("dd/MM/yyyy")+" · "+value.Substring(11);
  return value;
 }
 static string DecisionValue(string kind,DateTime date,string note){
  if(!new[]{"Ouvert","Reporté","Accepté temporairement","Intervention déclarée","Note"}.Contains(kind)||date.Date<DateTime.Today||date.Date>DateTime.Today.AddYears(1)||note.Length>180||System.Text.RegularExpressions.Regex.IsMatch(note,@"[^\p{L}\d .,()'-]|(?i)secret|token|password|seed|mot de passe|[a-z0-9]{24,}"))throw new InvalidDataException();
  return date.ToString("yyyy-MM-dd",System.Globalization.CultureInfo.InvariantCulture)+"|"+kind+" · "+DateTime.Now.ToString("s")+" · v"+Engine.Version+" · "+note;
 }
 void ReviewRisk(Row row,string kind){
  if(decisions==null)return;
  var dialog=new Window{Owner=this,Title="Suivi du risque",Width=540,Height=415,Background=dark,WindowStartupLocation=WindowStartupLocation.CenterOwner};
  var pane=new StackPanel{Margin=new Thickness(22)};dialog.Content=new ScrollViewer{Content=pane};
  pane.Children.Add(Label(kind+" · "+row.Title,17,mint));
  pane.Children.Add(Label("Le risque reste comptabilisé. Date de réévaluation dans les douze mois",14,ink));
  var due=new DatePicker{DisplayDateStart=DateTime.Today,DisplayDateEnd=DateTime.Today.AddYears(1),SelectedDate=DateTime.Today.AddDays(7)};
  pane.Children.Add(due);
  pane.Children.Add(Label("Note locale facultative · aucun secret, chemin ou identifiant",13,ink));
  var input=new TextBox{MaxLength=180,Height=65,TextWrapping=TextWrapping.Wrap};pane.Children.Add(input);
  var msg=Label("",13,ink);pane.Children.Add(msg);
  pane.Children.Add(Btn("Confirmer et enregistrer localement",()=>{
   try{
    if(!due.SelectedDate.HasValue)throw new InvalidDataException();
    var value=DecisionValue(kind,due.SelectedDate.Value,input.Text.Trim());
    var data=Store.Decisions();data[row.Title]=value;
    if(data.Count>5000)throw new InvalidDataException();
    var path=Store.Name("decision");Store.Save(path,Store.Json.Serialize(data));
    if(Store.Json.Deserialize<Dictionary<string,string>>(Store.Load(path))[row.Title]!=value)throw new InvalidDataException();
    decisions=data;dialog.Close();Render();
   }catch{msg.Text="Vérifier la date, le texte simple et l’accès au stockage chiffré.";}
  },true));
  pane.Children.Add(Btn("Annuler",()=>dialog.Close()));dialog.ShowDialog();
 }
}



partial class PanelWindow {
 void RestoreTracking(){
  var pair=Store.History("decision").Take(2).ToArray();
  if(pair.Length<2){MessageBox.Show(this,"Aucun suivi antérieur disponible.");return;}
  var snapshot=Store.Load(pair[1]);
  var prior=Store.Json.Deserialize<Dictionary<string,string>>(snapshot);
  if(prior==null||prior.Count>5000||prior.Any(d=>String.IsNullOrEmpty(d.Key)||d.Value==null||d.Value.Length>2048))throw new InvalidDataException();
  if(MessageBox.Show(this,"Restaurer le suivi du "+File.GetLastWriteTime(pair[1]).ToString("g")+" ("+prior.Count+" décisions) ? Le suivi actuel restera conservé. Aucun changement de Windows.","Confirmer la restauration",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
  if(pair[0]!=Store.History("decision").FirstOrDefault())throw new IOException();
  var path=Store.Name("decision");Store.Save(path,snapshot);
  if(Store.Load(path)!=snapshot)throw new IOException();
  decisions=prior;Render();
 }
}
