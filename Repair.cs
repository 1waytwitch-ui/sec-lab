partial class PanelWindow {
 void RepairControls(){
  Card("Vérification après intervention","Après une correction manuelle, relancer un audit. Une décision ou une simulation ne change pas la note. Les opérations système et le collecteur privilégié sont désactivés dans cette édition.");
  body.Children.Add(Btn("Vérifier à nouveau",()=>Run(false,false)));
 }
}
