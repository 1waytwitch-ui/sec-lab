Add-Type -AssemblyName System.Drawing
$sizes=16,20,24,32,40,48,64,96,128,256
$buf=[IO.MemoryStream]::new()
$w=[IO.BinaryWriter]::new($buf)
$w.Write([uint16]0);$w.Write([uint16]1);$w.Write([uint16]$sizes.Count)
$images=@()
$offset=6+16*$sizes.Count
foreach($size in $sizes){
 $bmp=[Drawing.Bitmap]::new($size,$size)
 $g=[Drawing.Graphics]::FromImage($bmp)
 $g.SmoothingMode='AntiAlias'
 $g.ScaleTransform($size/256,$size/256)
 function Draw-Shape($hex,$coords){
  $brush=[Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml($hex))
  [Drawing.Point[]]$points=for($i=0;$i -lt $coords.Count;$i+=2){[Drawing.Point]::new($coords[$i],$coords[$i+1])}
  $g.FillPolygon($brush,$points);$brush.Dispose()
 }
 Draw-Shape '#26E5D1' (128,2,242,42,242,142,213,196,128,254,43,196,14,142,14,42)
 Draw-Shape '#081A29' (128,22,223,56,223,137,198,182,128,231,58,182,33,137,33,56)
 Draw-Shape '#ECFFFF' (63,89,112,59,193,59,193,88,121,88,96,103,127,116,100,137,63,118)
 Draw-Shape '#26E5D1' (100,137,127,116,193,136,193,159,128,204,64,159,107,159,128,173,155,154)
 $stream=[IO.MemoryStream]::new();$bmp.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
 $images+=,($stream.ToArray())
 $w.Write([byte]($size%256));$w.Write([byte]($size%256));$w.Write([uint16]0)
 $w.Write([uint16]1);$w.Write([uint16]32);$w.Write([int]$stream.Length);$w.Write([int]$offset)
 $offset+=$stream.Length;$stream.Dispose();$g.Dispose();$bmp.Dispose()
}
foreach($bytes in $images){$w.Write([byte[]]$bytes)}
[IO.File]::WriteAllBytes((Join-Path (Get-Location) 'SEC-LAB.ico'),$buf.ToArray())
$w.Dispose()




















