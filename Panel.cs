using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using System.Diagnostics;
partial class PanelWindow:Window {
 static Brush ColorOf(string s){return (Brush)new BrushConverter().ConvertFromString(s);}
 Brush dark=ColorOf("#09141E"),card=ColorOf("#122431"),mint=ColorOf("#52E4C2"),muted=ColorOf("#A1BBCB"),ink=ColorOf("#EFF7FB");
 string[] nav={"Tableau de bord","Protections Windows","Vulnérabilités et mises à jour","Monitoring","Réseau","Logiciels et inventaires","Comptes et permissions","Remédiation","Sauvegardes et récupération","Rapports et historique","Paramètres"};
 StackPanel body=new StackPanel();
 List<Button> tabs=new List<Button>();
 TextBlock status,head;
 TextBox query=new TextBox{MinWidth=150,Padding=new Thickness(8),VerticalContentAlignment=VerticalAlignment.Center};
 ComboBox filter=new ComboBox{Width=150,Margin=new Thickness(8,0,0,0)};
 ProgressBar bar=new ProgressBar{Height=3,Maximum=1};
 DispatcherTimer clock=new DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
 Stopwatch watch=new Stopwatch();
 DateTime next;
 int visibleRows; int page=0;
 bool busy,monitor,updating,closingAfterStop;
 System.Threading.CancellationTokenSource current;
 System.Threading.Mutex lease;
 void ReleaseMonitor(){
  if(lease==null)return;
  lease.ReleaseMutex();lease.Dispose();lease=null;
 }
 void StopMonitor(){
  monitor=false;
  if(current!=null){current.Cancel();status.Text="Arrêt du relevé en cours…";}
  else ReleaseMonitor();
 }
 void ToggleMonitor(){
  if(monitor){StopMonitor();Render();return;}
  if(busy){status.Text="Attendre la fin de la tâche en cours.";return;}
  var gate=new System.Threading.Mutex(false,@"Global\SEC-LAB-Monitor-1");
  try{
   try{if(!gate.WaitOne(0)){status.Text="Surveillance déjà active dans une autre fenêtre.";return;}}
   catch(System.Threading.AbandonedMutexException){}
   lease=gate;
  }finally{if(lease!=gate)gate.Dispose();}
  monitor=true;next=DateTime.UtcNow.AddMinutes(15);
  Run(false,true);Render();
 }
 TextBlock updated;
 Button audit,sync,stopNow;
 void UpdatedLabel(){
  updated.Text="Dernière synchronisation NVD · aucune";
  foreach(var p in Store.History("sync36").Take(4)){
   try{var d=Store.Load(p); DateTime time;
    if(DateTime.TryParseExact(d,"dd/MM/yyyy HH:mm",System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.None,out time)){
     updated.Text="Dernière synchronisation NVD · "+d+(time<DateTime.Now.AddDays(-7)?" · à vérifier":"");break;}}catch{}
  }
 }
 string[] files=new string[0];
 Dictionary<string,string> decisions=new Dictionary<string,string>();
 Report r;
 string notice="";
 TextBlock Label(string s,double size,Brush color){
  return new TextBlock{Text=s,Foreground=color,FontSize=size,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,4,0,6)};
 }
 Button Btn(string name,Action act,bool strong=false){
  var b=new Button{Content=name,Background=strong?mint:card,Foreground=strong?dark:ink,BorderThickness=new Thickness(0),Padding=new Thickness(12,9,12,9),Margin=new Thickness(0,2,6,3),Cursor=System.Windows.Input.Cursors.Hand};
  b.Click+=(s,e)=>{try{act();}catch(Exception ex){status.Text="Action refusée · "+ex.GetType().Name;}};return b;
 }
 public PanelWindow(){
  using(var icon=System.Drawing.Icon.ExtractAssociatedIcon(Store.Exe)){
   Icon=System.Windows.Interop.Imaging.CreateBitmapSourceFromHIcon(icon.Handle,Int32Rect.Empty,System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
   Icon.Freeze();
  }
  Loaded+=(s,e)=>{
   var tray=new System.Windows.Forms.NotifyIcon{Icon=System.Drawing.Icon.ExtractAssociatedIcon(Store.Exe),Text="SEC LAB 1.0.0 RC.2",Visible=true};
   tray.DoubleClick+=(o,a)=>{WindowState=WindowState.Normal;Activate();};
   Closed+=(o,a)=>{tray.Visible=false;tray.Icon.Dispose();tray.Dispose();};
  };
  Title="SEC LAB   /   "+Engine.Version+"   ·   Release Candidate";Width=Math.Min(1180,SystemParameters.WorkArea.Width);Height=Math.Min(800,SystemParameters.WorkArea.Height);MinWidth=860;MinHeight=570;
  WindowStartupLocation=WindowStartupLocation.CenterScreen;Background=dark;FontFamily=new FontFamily("Segoe UI");FontSize=14;
  var root=new DockPanel();Content=root;
  var side=new StackPanel{Width=250,Background=ColorOf("#0D1D28")};
  var scroll=new ScrollViewer{Content=side,VerticalScrollBarVisibility=ScrollBarVisibility.Auto};DockPanel.SetDock(scroll,Dock.Left);root.Children.Add(scroll);
  var logo=Label("◈   SEC LAB    /    "+Engine.Version,16,mint);logo.Margin=new Thickness(18,26,0,26);logo.FontWeight=FontWeights.Bold;side.Children.Add(logo);
  for(int i=0;i<nav.Length;i++){
   int k=i;var b=Btn(nav[i],()=>{page=k;selection=-1;findingFilter=-1;findingPage=0;query.Clear();filter.SelectedIndex=0;Render();});
   b.HorizontalContentAlignment=HorizontalAlignment.Left;b.Margin=new Thickness(8,1,8,1);tabs.Add(b);side.Children.Add(b);
  }
  var main=new DockPanel{Margin=new Thickness(25,20,25,18)};root.Children.Add(main);
  var top=new StackPanel();DockPanel.SetDock(top,Dock.Top);main.Children.Add(top);
  head=Label("",23,ink);top.Children.Add(head);
  var actions=new StackPanel{Orientation=Orientation.Horizontal};top.Children.Add(actions);
  audit=Btn("Lancer un audit",()=>Run(false,false),true);
  sync=Btn("↻  Actualiser la base de vulnérabilités",()=>Run(true,false),true);
  audit.Height=sync.Height=39;audit.VerticalAlignment=VerticalAlignment.Top;
  sync.ToolTip="Actualise les connaissances de SEC LAB sur les vulnérabilités sans modifier Windows ni les logiciels installés.";
  actions.Children.Add(audit);
  var block=new StackPanel();actions.Children.Add(block);block.Children.Add(sync);
  updated=Label("",12,muted);block.Children.Add(updated);UpdatedLabel();
  status=Label("Local   /   Compte standard   /   Aucune action automatique",13,muted);stopNow=Btn("Arrêter la surveillance",ToggleMonitor);
  stopNow.Visibility=Visibility.Collapsed;
  var stateLine=new DockPanel();DockPanel.SetDock(stopNow,Dock.Right);
  stateLine.Children.Add(stopNow);stateLine.Children.Add(status);top.Children.Add(stateLine);bar.Foreground=mint;bar.Background=card;top.Children.Add(bar);
  var tools=new DockPanel{Margin=new Thickness(0,14,0,14)};top.Children.Add(tools);
  filter.ItemsSource=new[]{"Toutes les lignes","Risques","Inconnues","Critique et élevé","Variations"};filter.SelectedIndex=0;DockPanel.SetDock(filter,Dock.Right);tools.Children.Add(filter);
  query.ToolTip="Rechercher dans les titres et les preuves";query.Background=card;query.Foreground=ink;query.CaretBrush=mint;query.BorderThickness=new Thickness(0);
  var hint=Label("Rechercher    ",14,muted);DockPanel.SetDock(hint,Dock.Left);tools.Children.Add(hint);tools.Children.Add(query);
  main.Children.Add(viewport=new ScrollViewer{Content=body,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
  query.TextChanged+=(s,e)=>{findingPage=0;Render();};filter.SelectionChanged+=(s,e)=>{findingPage=0;Render();};
  clock.Tick+=(s,e)=>{
   if(current!=null&&current.IsCancellationRequested)status.Text="Arrêt du relevé en cours…";else if(busy)status.Text=(updating?"Téléchargement et indexation · "+Engine.Stage+" · ":"Collecte en cours   /   ")+(int)watch.Elapsed.TotalSeconds+" s";
   else if(monitor&&DateTime.UtcNow>=next)Run(false,true);
  };clock.Start();
  Closing+=(s,e)=>{StopMonitor();if(current!=null){closingAfterStop=true;e.Cancel=true;return;}if(busy){status.Text="Collecte en cours, fermeture après la fin de la mesure.";e.Cancel=true;}};
  Reload();
 }
 public void Reload(){selection=-1;findingFilter=-1;findingPage=0;
  files=Store.History("audit").ToArray();r=null;notice="";
  try{decisions=Store.Decisions();}catch{notice="Décisions illisibles. Enregistrement suspendu.";decisions=null;}
  foreach(var p in files){try{r=Store.Read(p);break;}catch{notice="Rapport illisible. Dernière référence lisible affichée si disponible.";}}
  Render();
 }
 public void CheckPages(){
 TestFindingButtons();
 if(!DecisionLabel(DecisionValue("Reporté",DateTime.Today,"Revoir")).StartsWith("À réévaluer"))throw new InvalidDataException();
 try{DecisionValue("Note",DateTime.Today,"token=exemple");throw new Exception();}catch(InvalidDataException){}
 try{DecisionValue("Note",DateTime.Today.AddDays(-1),"");throw new Exception();}catch(InvalidDataException){}if(r==null)throw new InvalidDataException("Rapport");
 page=0;Render();
 for(int c=0;c<=10;c++){
  var button=body.Children.OfType<System.Windows.Controls.Primitives.UniformGrid>().SelectMany(g=>g.Children.OfType<Button>()).Single(b=>Equals(b.Tag,c));
  button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
  if((c==8||c==9)&&r.Findings!=null){
   if(page!=2||findingFilter!=c-8||visibleRows!=r.Findings.Where(x=>ReviewIndex.ValidId(x.Id)).GroupBy(x=>x.Id).Count(g=>ReviewIndex.Bucket(g)==c-8))throw new Exception("Compteur CVE");
   page=0;findingFilter=-1;Render();continue;
  }
  if(selection!=c||visibleRows!=r.Rows.Count(row=>Shows(row,c)))throw new Exception("Compteur "+c);Choose(c);
 }
 foreach(Topic t in Enum.GetValues(typeof(Topic))){if(t==Topic.Review)continue;var test=new Scenario(t,false);try{test.Apply(t,false);throw new Exception("Confirmation");}catch(InvalidOperationException){}try{test.Apply(Topic.Review,true);throw new Exception("Type");}catch(InvalidOperationException){}test.Apply(t,true);if(!test.Value)throw new Exception();test.Restore();if(test.Value)throw new Exception();}for(page=0;page<nav.Length;page++){Render();UpdateLayout();}page=0;foreach(int i in new[]{1,2,3,4,0})filter.SelectedIndex=i;
  foreach(double width in new[]{860d,1024d,1366d}){Width=width;Render();UpdateLayout();if(sync.ActualWidth<200||audit.ActualHeight!=sync.ActualHeight)throw new InvalidDataException("Actions");}query.Text="test";query.Clear();Render();
  foreach(int dpi in new[]{96,120,144,192}){
   var target=new System.Windows.Media.Imaging.RenderTargetBitmap((int)Math.Ceiling(sync.ActualWidth*dpi/96),(int)Math.Ceiling(sync.ActualHeight*dpi/96),dpi,dpi,PixelFormats.Pbgra32);
   target.Render(sync);var pixels=new byte[target.PixelWidth*target.PixelHeight*4];target.CopyPixels(pixels,target.PixelWidth*4,0);
   if(!pixels.Any(px=>px!=0))throw new InvalidDataException("DPI");
  }
 }
 async void Run(bool refresh,bool periodic){
  if(busy)return;
  if(refresh&&MessageBox.Show("Télécharger les catalogues et les historiques NVD depuis 2020 ? Plusieurs centaines de Mo possibles. Aucun inventaire envoyé.","Actualisation",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
  updating=refresh;audit.IsEnabled=sync.IsEnabled=false;busy=true;bar.IsIndeterminate=true;watch.Restart();
  try{
   if(refresh){string msg=await Task.Run(()=>Engine.Run(true));UpdatedLabel();MessageBox.Show(msg,"État des sources");}
   else{
    if(periodic)current=new System.Threading.CancellationTokenSource();
    var token=periodic?current.Token:System.Threading.CancellationToken.None;
    await Task.Run(()=>Engine.Audit(periodic,token));Reload();
   }
   status.Text=(refresh?"Consulter le bilan des sources · relancer un audit":"Audit enregistré")+"   /   "+watch.Elapsed.TotalSeconds.ToString("0.0")+" s";
  }catch(OperationCanceledException){status.Text="Surveillance arrêtée.";}
  catch(Exception e){status.Text="Échec · "+e.GetType().Name+" · vérifier le stockage et les accès";}
  finally{
   if(current!=null){current.Dispose();current=null;}
   if(!monitor)ReleaseMonitor();
   audit.IsEnabled=sync.IsEnabled=true;
   if(!refresh)next=DateTime.UtcNow.AddMinutes(15);
   busy=false;bar.IsIndeterminate=false;
   if(closingAfterStop)Close();else Render();
  }
 }
 void Add(string t){body.Children.Add(Label(t,14,muted));}
 void Card(string title,string detail){
  body.Children.Add(new Border{Background=card,Margin=new Thickness(0,3,7,5),Padding=new Thickness(13,7,13,7),CornerRadius=new CornerRadius(6),Child=new StackPanel{Children={Label(title,13,muted),Label(detail,17,ink)}}});
 }
 void Fold(string title,string detail,Brush color,StackPanel extra=null){
  var block=new StackPanel();
  var header=Label(title,15,color);header.MaxWidth=Math.Max(280,ActualWidth-370);
  var box=new Expander{Header=header,Background=card,Foreground=ink,Padding=new Thickness(10),Margin=new Thickness(0,2,7,3),Content=block};
  box.Expanded+=(sender,evt)=>{if(block.Children.Count==0){block.Children.Add(Label(detail,14,ink));if(extra!=null)block.Children.Add(extra);}};
  body.Children.Add(box);
 }
 void Export(string kind){
  string data=kind=="html"?r.Html():kind=="partage"?r.Share():Store.Json.Serialize(r);
  if(MessageBox.Show(kind=="partage"?data:"Export complet en clair, avec données locales et empreintes. Continuer ?",kind=="partage"?"Aperçu exact · agrégats uniquement":"Export privé",MessageBoxButton.YesNo)!=MessageBoxResult.Yes)return;
  var dlg=new SaveFileDialog{FileName="SEC-LAB-"+kind+"-"+DateTime.Now.ToString("yyyyMMdd-HHmmss"),DefaultExt=kind=="html"?".html":".json",AddExtension=true};
  if(dlg.ShowDialog()!=true)return;
  if(!dlg.FileName.EndsWith(dlg.DefaultExt,StringComparison.OrdinalIgnoreCase)||File.Exists(dlg.FileName))throw new IOException();
  Store.Write(dlg.FileName,Encoding.UTF8.GetBytes(data));status.Text="Export local enregistré";
 }
 void ActivityControls(){
  var periods=new ComboBox{ItemsSource=new[]{"1 heure","24 heures","7 jours","Tout le cache"},SelectedIndex=1,MinWidth=95};
  var levels=new ComboBox{ItemsSource=new[]{"Toutes gravités","À examiner","Information"},SelectedIndex=0,MinWidth=120};
  var input=new TextBox{Width=175,ToolTip="Exécutable ou parent"};
  var user=new TextBox{Width=95,ToolTip="Identifiant utilisateur pseudonymisé"};
  var line=new WrapPanel();
  line.Children.Add(periods);line.Children.Add(levels);line.Children.Add(Label(" Processus ",12,ink));line.Children.Add(input);line.Children.Add(Label(" Utilisateur ",12,ink));line.Children.Add(user);
  body.Children.Add(line);
  var output=new TextBox{IsReadOnly=true,Background=dark,Foreground=ink,TextWrapping=TextWrapping.Wrap,MaxHeight=280,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Text="Journal chiffré local. Aucune ligne de commande. Les lancements répétés sont à examiner, sans présomption de malveillance."};
  foreach(bool only in new[]{false,true}){
   bool terminal=only;
   line.Children.Add(Btn(terminal?"Terminaux":"Créations 4688",async ()=>{
    var stamp=DateTime.UtcNow.AddHours(-new[]{1,24,168,876000}[periods.SelectedIndex]).Ticks;
    string process=input.Text,account=user.Text,level=levels.SelectedIndex==0?"":(string)levels.SelectedItem;
    try{
     var rows=await Task.Run(()=>ProcessHistory.ReadHistory().Where(e=>e.Ticks>=stamp&&(!terminal||e.Terminal)&&(level==""||e.Severity==level)&&(e.Image+" "+e.Parent).IndexOf(process,StringComparison.OrdinalIgnoreCase)>=0&&(e.User??"").IndexOf(account,StringComparison.OrdinalIgnoreCase)>=0).ToArray());
     output.Text=rows.Length+" événements visibles · 250 premiers affichés · cache des 32 derniers lots, plafond 5 000. Absence de ligne non concluante.\n"+String.Join("\n",rows.Take(250).Select(e=>e.Time+" · "+e.Severity+" × "+e.Repetitions+" / min · "+e.User+" · "+e.Elevation+" · "+e.Image+" ("+e.Pid+") ← "+e.Parent+" ("+e.ParentPid+") · "+e.Signer+" · "+e.Origin));
    }catch{output.Text="Lecture impossible.";}
   }));
  }
  body.Children.Add(output);
  line.Children.Add(Btn("Aperçu EVTX",async ()=>{
   var file=new Microsoft.Win32.OpenFileDialog{Filter="Journal Security local (*.evtx)|*.evtx"};
   if(file.ShowDialog(this)!=true)return;
   string path=file.FileName;
   var result=await Task.Run(()=>ProcessHistory.Collect(path));
   output.Text=result.State+" · "+result.Detail;
  }));
  var policy=Btn("Activer la journalisation · validation requise",()=>{});
  policy.IsEnabled=false;policy.ToolTip="Indisponible tant que le composant privilégié n’a pas été validé.";ToolTipService.SetShowOnDisabled(policy,true);
  body.Children.Add(policy);
  Add(ProcessHistory.Policy()+" · les droits de lecture du journal Security sont distincts de la stratégie.");
 }
 async void ShowChanges(){
  if(busy)return;
  busy=true;watch.Restart();bar.IsIndeterminate=true;
  try{
   var summary=await Task.Run(()=>{
    var groups=new Dictionary<string,int>();
    int read=0,skipped=0;
    foreach(var file in Store.History("audit").Take(30)){
     try{
      var snapshot=Store.Read(file);read++;
      foreach(string name in snapshot.Rows.Where(x=>x.State=="Variation").Select(x=>x.Title).Distinct()){
       if(!groups.ContainsKey(name))groups.Add(name,0);groups[name]++;
      }
     }catch{skipped++;}
    }
    return read+" relevés · "+skipped+" illisibles · tendances à examiner\n"+String.Join("\n",groups.OrderByDescending(g=>g.Value).Take(100).Select(g=>g.Value+" × "+g.Key));
   });
   if(page==3)Card("Variations regroupées · 30 derniers relevés",summary);
   status.Text="Regroupement terminé";
  }catch{status.Text="Historique inaccessible";}
  finally{busy=false;bar.IsIndeterminate=false;}
 }
 bool scanning;
 void ScanFolder(){ScanSelected(false);}
 async void ScanSelected(bool extensions){
  if(busy||scanning)return;
  using(var pick=new System.Windows.Forms.FolderBrowserDialog{ShowNewFolderButton=false,Description="Sélectionner un dossier applicatif ou un volume local. Éviter les dossiers personnels."}){
   if(pick.ShowDialog()!=System.Windows.Forms.DialogResult.OK)return;
   string path=pick.SelectedPath;
   scanning=true;busy=true;audit.IsEnabled=sync.IsEnabled=false;watch.Restart();bar.IsIndeterminate=true;
   try{
    string result=await Task.Run(()=>extensions?Dependencies.ScanExtensions(path):Dependencies.Scan(path));
    Store.Save(Store.Name("deps"),result);
    status.Text="Relevé de dépendances enregistré localement";
   }catch{status.Text="Dossier exclu, inaccessible ou enregistrement impossible.";}
   finally{busy=scanning=false;audit.IsEnabled=sync.IsEnabled=true;bar.IsIndeterminate=false;Render();}
  }
 }
 void Render(){
  stopNow.Visibility=monitor?Visibility.Visible:Visibility.Collapsed;
  body.Children.Clear();head.Text=nav[page];
  for(int i=0;i<tabs.Count;i++){tabs[i].Background=i==page?ColorOf("#19443F"):sideBrush();tabs[i].Foreground=i==page?mint:muted;}
  if(notice!="")Add(notice);
  if(page==5&&r!=null){
   var proposals=r.Rows.FirstOrDefault(x=>x.Title=="Identités proposées");
   if(proposals!=null){
    var picker=new ComboBox{ItemsSource=proposals.Detail.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries),MaxDropDownHeight=280,MaxWidth=530};
    body.Children.Add(picker);
    var review=new WrapPanel();
    foreach(string choice in new[]{"Validée","Refusée","Réinitialiser"}){
     var mode=choice;
     review.Children.Add(Btn(mode,()=>{
      if(picker.SelectedItem==null){status.Text="Sélectionner un rapprochement";return;}
      string proposed=(string)picker.SelectedItem;
      string id=proposed.Split(' ')[0];
      if(!System.Text.RegularExpressions.Regex.IsMatch(id,"^[A-F0-9]{20}$"))throw new InvalidDataException();
      if(MessageBox.Show(proposed+"\nDécision locale sur cette identité et version uniquement · "+mode+" ?","Validation",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
      var values=Store.Reviews();if(mode=="Réinitialiser")values.Remove(id);else values[id]=mode;
      Store.Save(Store.Name("review"),Store.Json.Serialize(values));status.Text="Décision chiffrée · relancer un audit";
     }));
    }
    body.Children.Add(review);
   }
  }
  if(page==5||page==7){
   Card("Avant de retirer un runtime","Un démarrage réussi ne valide pas toutes les fonctions. Tester une copie de chaque application dépendante.");
   body.Children.Add(Btn("Examiner un dossier ou un disque",ScanFolder));
   Add("Choisir un emplacement à la fois. Seuls les manifestes .NET sont interprétés. Les autres écosystèmes sont signalés par indices. Les répertoires sensibles ou inaccessibles sont exclus.");
   foreach(var f in Store.History("deps").Take(4)){try{Fold("Dépendances · "+File.GetLastWriteTime(f).ToString("g"),Store.Load(f),mint);}catch{Add("Relevé de dépendances illisible");}}
   if(page==5)body.Children.Add(Btn("Examiner les manifestes d’un dossier Extensions",()=>ScanSelected(true)));
   var plan=new StackPanel();
   plan.Children.Add(new TextBox{Text=Dependencies.Plan,IsReadOnly=true,TextWrapping=TextWrapping.Wrap,Foreground=ink,Background=dark,MaxHeight=280,VerticalScrollBarVisibility=ScrollBarVisibility.Auto});
   Fold("Test temporaire .NET · commandes à revoir","Plan manuel et sauvegarde. Aucun lancement automatique.",mint,plan);
  }
  if(page==10){
   Card("Collecteur privilégié","Bloqué · aucun binaire signé approuvé ni canal authentifié. Aucune élévation. Les accès refusés restent indéterminés.");
   body.Children.Add(Btn("Créer un raccourci sur le Bureau",()=>{
    try{
     var path=System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),"SEC LAB 1.0.0 RC.2.lnk");
     Store.Check(path);
     if(System.IO.File.Exists(path))throw new System.IO.IOException();
     var t=Type.GetTypeFromProgID("WScript.Shell",true);
     var shell=Activator.CreateInstance(t);
     var link=t.InvokeMember("CreateShortcut",System.Reflection.BindingFlags.InvokeMethod,null,shell,new object[]{path});
     foreach(var key in new[]{"TargetPath","IconLocation"})link.GetType().InvokeMember(key,System.Reflection.BindingFlags.SetProperty,null,link,new object[]{Store.Exe+(key=="IconLocation"?",0":"")});
     link.GetType().InvokeMember("Save",System.Reflection.BindingFlags.InvokeMethod,null,link,null);
     MessageBox.Show("Raccourci créé.");
    }catch{MessageBox.Show("Raccourci existant ou création impossible.");}
   }));
   Card("Release Candidate · non signée",Trust.CheckUpdate(Store.Exe));
   Card("Stockage",Store.Data);Add("Données protégées par DPAPI pour cet utilisateur Windows. Les exports complets sont en clair. Le mode portable ne transfère pas la clé DPAPI.");
   Add("Utiliser --portable au lancement pour isoler données et cache près du programme. Ne pas partager le dossier de données.");
   return;
  }
  if(page==3){
   ActivityControls();
   body.Children.Add(Btn("Regrouper les variations récentes",ShowChanges));
   Add("Les variations sont des indices. Vérifier les changements attendus avant de conclure à une anomalie. La reprise est manuelle.");
   Card("Surveillance",monitor?"Active · toutes les 15 min après la fin du relevé":"Arrêtée");
   body.Children.Add(Btn(monitor?"Arrêter la surveillance":"Démarrer la surveillance",ToggleMonitor));
   Add("Relevés complets pendant cette session. Les variations ne prouvent pas une menace. Les événements brefs peuvent échapper au suivi.");
  }
  if(page==2&&r!=null&&r.Findings!=null&&filter.SelectedIndex!=4){DrawFindings();return;}
  if(page==2)Add("Les produits sans règle exploitable restent à vérifier. Dépliez les lignes pour consulter les preuves.");
  if(page==9){
   body.Children.Add(Btn("Consulter une archive V2.2 ou V2.3",()=>{
    var dlg=new OpenFileDialog{Filter="Archives DPAPI|*.slab;*.choices"};
    if(dlg.ShowDialog()!=true)return;
    var preview=Legacy.Preview(dlg.FileName);
    if(MessageBox.Show(preview+"\nConserver cette synthèse historique séparément ?","Import local",MessageBoxButton.YesNo)==MessageBoxResult.Yes){
     if(!Store.History("legacy").Any(f=>Store.Load(f)==preview))Store.Save(Store.Name("legacy"),preview);Render();
    }
   }));
   foreach(var f in Store.History("legacy").Take(50)){try{Fold("Archive antérieure",Store.Load(f),muted);}catch{Add("Archive illisible");}}
   var pick=new ComboBox{ItemsSource=files.Select(f=>Path.GetFileNameWithoutExtension(f)+" UTC").ToArray(),Margin=new Thickness(0,5,0,8)};
   body.Children.Add(pick);
   var tools=new WrapPanel();body.Children.Add(tools);
   tools.Children.Add(Btn("Consulter",()=>{if(pick.SelectedIndex>=0){r=Store.Read(files[pick.SelectedIndex]);page=0;selection=-1;query.Clear();filter.SelectedIndex=0;Render();}}));
   tools.Children.Add(Btn("Comparer au relevé affiché",()=>{if(pick.SelectedIndex>=0&&r!=null){var prior=Store.Read(files[pick.SelectedIndex]);var d=Engine.Compare(prior,r).ToArray();Fold(prior.Stamp+" → "+r.Stamp,d.Length==0?"Aucune variation relevée":String.Join("\n",d),mint);}}));
   if(r!=null)foreach(string kind in new[]{"html","json","partage"}){var format=kind;tools.Children.Add(Btn("Export "+kind,()=>Export(format)));}
   if(decisions!=null){
    foreach(var d in decisions)Add(d.Key+" · "+DecisionLabel(d.Value));
    body.Children.Add(Btn("Restaurer le suivi précédent",RestoreTracking));
   }
   foreach(var p in Store.History("decision").Take(30)){try{Fold(Path.GetFileNameWithoutExtension(p)+" UTC · décisions",String.Join("\n",Store.Json.Deserialize<Dictionary<string,string>>(Store.Load(p)).Select(d=>d.Key+" · "+DecisionLabel(d.Value))),muted);}catch{Add("Décision illisible");}}
  }
  if(r==null){Card("Bienvenue","Lancez un audit local pour établir une référence.");Add("Un audit fonctionne hors connexion. Les référentiels publics sont facultatifs. Aucune correction automatique.");return;}
  bool search=query.Text.Length>0||filter.SelectedIndex>0;
  if(page==0)Dashboard();else Add("Relevé du "+r.Stamp+" / v"+r.Version);
  int presented=0;visibleRows=0;
  if(page==7){Add("Plans de correction et suivi des décisions. Les actions Windows restent verrouillées.");RepairControls();}
  if(page==8)Add("Conserver l’original. Prévoir un support externe chiffré, vérifier le catalogue et tester la restauration sur une cible isolée vide.");
  // Simulation isolée
  foreach(var x in r.Rows.OrderBy(i=>i.Level).ThenBy(i=>i.Title)){
   if(page==0?(!search||selection>=0)&&!Shows(x,selection):x.Module!=page&&!(page==5&&x.Title.StartsWith("Produits ·")))continue;
   if((x.Title+" "+x.Detail).IndexOf(query.Text,StringComparison.OrdinalIgnoreCase)<0)continue;
   if(filter.SelectedIndex==1&&x.Level==4||filter.SelectedIndex==2&&!Unknown(x)||filter.SelectedIndex==3&&x.Level>1||filter.SelectedIndex==4&&x.State!="Variation")continue;
   visibleRows++;presented++;if(page==0&&x.Level<4){Priority(x);continue;} StackPanel extra=null;string state=x.State;
   if(x.Level<4&&decisions!=null){
    if(decisions.ContainsKey(x.Title))state+=" · "+DecisionLabel(decisions[x.Title]);
    if(page==7){
     extra=new StackPanel();extra.Children.Add(Btn("Simuler",()=>Simulate(x)));
     var opts=new WrapPanel();extra.Children.Add(opts);
     foreach(var value in new[]{"Ouvert","Reporté","Accepté temporairement","Intervention déclarée","Note"}){
      var v=value;opts.Children.Add(Btn(v,()=>ReviewRisk(x,v)));
     }
    }
   }
   if(page!=0&&(x.Level<4||Advice.For(x).Kind!=Topic.Review)){
    if(extra==null)extra=new StackPanel();
    var plans=new WrapPanel();extra.Children.Add(plans);
    plans.Children.Add(Btn(Advice.For(x).Action+" · plan",()=>Plan(x)));
    plans.Children.Add(Btn("Diagnostiquer",()=>Plan(x)));plans.Children.Add(Btn("Vérifier à nouveau",()=>Run(false,false)));
   }
   Fold(x.Title+(String.IsNullOrEmpty(state)?"":"   /   "+state),x.Detail,x.Level<4?ColorOf("#FFBD79"):Unknown(x)?ColorOf("#FFD989"):mint,extra);
  }
  if(page==0){if(presented==0)Add("Aucun constat pour ce filtre.");Technical();}
 }
 Brush sideBrush(){return Brushes.Transparent;}
 bool Unknown(Row x){return x.State!=null&&(x.State.Contains("refus")||x.State.Contains("vérifié")||x.State.Contains("Erreur"));}
}
