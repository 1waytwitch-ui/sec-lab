$ErrorActionPreference='Stop'
$root=if($PSScriptRoot){$PSScriptRoot}else{(Get-Location).Path}
$engine=Get-Content (Join-Path $root 'Engine.cs') -Raw -Encoding UTF8
$score=Get-Content (Join-Path $root 'Score.cs') -Raw -Encoding UTF8
$types=$engine.Substring($engine.IndexOf('public class Row'),$engine.IndexOf(' public int Risks')-$engine.IndexOf('public class Row'))
Add-Type -TypeDefinition ($score+"`n"+$types+'}')
function New-ScoreTest($covered=90,$title='',$level=4,$category='',$before=$null) {
 $rows=@(foreach($i in 1,2,3,4,8){
  [Row]@{Module=$i;Level=4;Title="Contrôle $i";State='Mesuré';Detail='preuve'}
 })
 $rows+=[Row]@{Title='Journal 4688';Level=4;Module=3;State='Mesuré';Detail='preuve'}
 $rows+=[Row]@{Title='Couverture des produits';Level=4;Module=2;Detail="100 produits et versions distincts · 98 identifiés · $covered évalués au moins partiellement · NVD différentiel UTC"}
 if($title){$rows+=[Row]@{Title=$title;Level=$level;Module=7;Detail='preuve';Category=$category}}
 $r=[Report]@{Rows=$rows;Measured=6;Unknown=0;Stamp='référence'}
 $r.Score=[SecurityScore]::Evaluate($r,$before)
 $r
}
$base=New-ScoreTest
if($base.Score.Value -ne 100 -or $base.Score.Confidence -ne 'Élevée'){throw 'Base'}
if((New-ScoreTest 90 'Windows · cumulatif' 1).Score.Value -ne 74){throw 'Correctif'}
if($null -ne (New-ScoreTest 16).Score.Value){throw 'Couverture'}
if((New-ScoreTest 90 Defender 1).Score.Value -ne 74){throw 'Protection'}
if((New-ScoreTest 90 'A · CVE-1' 0 'Vulnérabilité confirmée').Score.Value -ne 39){throw 'Critique'}
if(!(New-ScoreTest 90 'Intégrité' 1 'Signal crédible de compromission').Score.Urgent){throw 'Signal'}
if((New-ScoreTest 90 'A · CVE-1' 0).Score.Value -ne 97){throw 'Potentielle'}
if((New-ScoreTest 90 'BitLocker' 0).Score.Value -ne 99){throw 'Contexte'}
$again=New-ScoreTest 90 Defender 1 '' $base
if($again.Score.Explanation -notmatch '100 → 74'){throw 'Historique'}
$again.Rows+=[Row]@{Title='Defender';Level=1;Module=7;Detail='preuve'}
if([SecurityScore]::Evaluate($again,$base).Value -ne 74){throw 'Doublon'}
if((New-ScoreTest 89 Defender 1 '' $base).Score.Explanation -match '100 →'){throw 'Périmètre'}
'OK indice SL-1 · confiance, criticité, doublons, historique et contexte'

$vc=New-ScoreTest 90 'À confirmer · Visual C++ · CVE-2024-43590' 2
$vc.Rows+=[Row]@{Title='À confirmer · Visual C++ · CVE-2024-43590';Level=2;Module=7;Detail='seconde architecture'}
if($vc.Score.Value -ne 97 -or [SecurityScore]::Evaluate($vc,$base).Value -ne 97){throw 'Double impact VC++'}
'OK SL-1 · une même cause Visual C++ sur deux architectures'
