using System;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;

partial class PanelWindow {
 int findingFilter=-1,findingPage;
 static readonly string[] findingNames={"CVE confirmées","CVE à vérifier","CVE écartées","Produits non évalués"};
 void FilterFindings(int i){
  findingFilter=findingFilter==i?-1:i;findingPage=0;
  filter.SelectedIndex=0;query.Clear();Render();viewport.ScrollToTop();
 }
 void DrawFindings(){
  var groups=r.Findings.GroupBy(x=>String.IsNullOrEmpty(x.Id)?x.Status+"|"+x.Product+"|"+x.Evidence:x.Id)
    .Select(g=>new{Key=g.Key,Lines=g.OrderBy(x=>x.Status==2?9:x.Status).ToArray(),Kind=ReviewIndex.ValidId(g.Key)?ReviewIndex.Bucket(g):g.First().Status})
    .OrderBy(x=>x.Kind==2?9:x.Kind).ThenBy(x=>x.Key,StringComparer.Ordinal).ToArray();
  var top=new UniformGrid{Columns=ActualWidth<1020?2:4};
  var colors=new[]{ColorOf("#FF686E"),ColorOf("#F4D568"),mint,muted};
  bool noInventory=!r.Rows.Any(x=>x.Title=="Couverture des produits");
  for(int n=0;n<4;n++){
   int code=n;
   var count=groups.Count(x=>x.Kind==code);
   string value=noInventory&&count==0?"—":count.ToString()+(r.Incomplete?"*":"");
   var btn=Btn("",()=>FilterFindings(code));btn.Tag=code;
   btn.Background=findingFilter==code?ColorOf("#204750"):card;
   btn.BorderThickness=new Thickness(3,0,0,0);btn.BorderBrush=colors[code];
   btn.HorizontalContentAlignment=HorizontalAlignment.Stretch;
   btn.Content=new StackPanel{Children={Label(value,19,colors[code]),Label(findingNames[code],13,ink)}};
   top.Children.Add(btn);
  }
  body.Children.Add(top);
  Add("Relevé "+r.Stamp+" · "+(findingFilter<0?"Toutes les fiches":findingNames[findingFilter])+" · cliquer à nouveau pour tout afficher.");
  if(noInventory)Add("Inventaire indisponible. Les compteurs sans preuve sont indéterminés.");
  if(r.Incomplete)Add("* Liste partielle, limite de stockage atteinte. Vérifier les produits manuellement.");
  Add("Une fiche par CVE. Les cas indéterminés restent à vérifier. Une exclusion vaut seulement pour les versions et les copies examinées.");
  var selected=groups.Where(g=>findingFilter<0||g.Kind==findingFilter)
    .Where(g=>filter.SelectedIndex==0||filter.SelectedIndex==1&&g.Kind<=1||
     filter.SelectedIndex==2&&g.Lines.Any(x=>x.Status==3||x.Status==4)||
     filter.SelectedIndex==3&&g.Lines.Any(x=>x.Severity.StartsWith("Élevée")||x.Severity.StartsWith("Critique")))
    .Where(g=>query.Text.Length==0||g.Key.IndexOf(query.Text,StringComparison.OrdinalIgnoreCase)>=0||
      g.Lines.Any(x=>x.Describe().IndexOf(query.Text,StringComparison.OrdinalIgnoreCase)>=0)).ToArray();
  visibleRows=selected.Length;
  const int limit=30;
  findingPage=Math.Min(findingPage,Math.Max(0,(selected.Length-1)/limit));
  if(selected.Length==0)Add("Aucune fiche pour cette sélection. La couverture reste partielle.");
  if(selected.Length>limit){
   var navBar=new WrapPanel();
   if(findingPage>0)navBar.Children.Add(Btn("Précédent",()=>{findingPage--;Render();viewport.ScrollToTop();}));
   navBar.Children.Add(Label("Page "+(findingPage+1)+" / "+((selected.Length+limit-1)/limit)+"   ",14,ink));
   if((findingPage+1)*limit<selected.Length)navBar.Children.Add(Btn("Suivant",()=>{findingPage++;Render();viewport.ScrollToTop();}));
   body.Children.Add(navBar);
  }
  foreach(var g in selected.Skip(findingPage*limit).Take(limit)){
   string id=g.Lines[0].Id;
   var extra=new StackPanel();
   if(ReviewIndex.ValidId(id)){
    string url=ReviewIndex.Url(id);
    extra.Children.Add(new TextBox{Text=url,IsReadOnly=true,Background=dark,Foreground=mint,BorderThickness=new Thickness(0),Padding=new Thickness(6)});
    extra.Children.Add(Btn("Copier le lien officiel",()=>Clipboard.SetText(url)));
   }
   string status=g.Lines.All(x=>x.Status==4)?Finding.Labels[4]:Finding.Labels[g.Kind];
   string product=g.Lines[0].Product;
   string severity=g.Lines.Select(x=>x.Severity).FirstOrDefault(x=>x!="Non renseignée"&&x!="Sans objet"&&x!="Non évaluée");
   string heading=(String.IsNullOrEmpty(id)?"":id+" · ")+status+" · "+(severity==null?"":severity+" · ")+product+(g.Lines.Length>1?" (+"+(g.Lines.Length-1)+")":"");
   if(g.Kind!=2)Add(g.Lines[0].Product+" · "+g.Lines[0].Action);
   Fold(heading,String.Join("\n\n",g.Lines.Select(x=>x.Describe())),g.Kind<4?colors[g.Kind]:muted,extra);
  }
  if(findingFilter>=0||filter.SelectedIndex>0)return;
  Add("Preuves techniques et référentiels");
  foreach(var x in r.Rows.Where(x=>x.Module==2&&
    (x.Title+" "+x.Detail).IndexOf(query.Text,StringComparison.OrdinalIgnoreCase)>=0)){
   Fold(x.Title,x.Detail,muted);
  }
 }
 void TestFindingButtons(){
  var saved=r;int prior=page;
  try{
   var sample=new ReviewIndex();
   for(int i=0;i<4;i++)sample.Add(i==3?"":"CVE-2000-100"+i,i,"Test "+i,"preuve","motif","test","test","test");
   sample.Add("CVE-2000-1001",2,"autre copie","preuve","motif","test","test","test");
   r=new Report{Rows=new Row[0],Findings=sample.List()};page=2;findingFilter=-1;Render();
   for(int i=0;i<4;i++){
    var button=body.Children.OfType<UniformGrid>().First().Children.OfType<Button>().Single(x=>Equals(x.Tag,i));
    button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
    if(findingFilter!=i||visibleRows!=1)throw new InvalidDataException("Filtre CVE "+i);
   }
  }finally{r=saved;page=prior;findingFilter=-1;Render();}
 }
}
