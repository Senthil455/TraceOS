$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$audio = Join-Path $root "audio"
$shots = Join-Path $root "shots"
$work  = Join-Path $root "segments"
New-Item -ItemType Directory -Force -Path $work | Out-Null

# segment name -> visual
$map = [ordered]@{
  "01_title"    = "slide-title.png"
  "02_overview" = "traceos-overview.png"
  "03_events"   = "traceos-events.png"
  "04_inv"      = "traceos-inv.png"
  "05_files"    = "traceos-files.png"
  "06_sec"      = "traceos-sec.png"
  "07_outro"    = "slide-outro.png"
}

$fade = 0.5
$listPath = Join-Path $work "concat.txt"
"" | Set-Content $listPath

foreach ($name in $map.Keys) {
  $wav = Join-Path $audio "$name.wav"
  $img = Join-Path $shots $map[$name]
  $seg = Join-Path $work "$name.mp4"

  $durRaw = & ffprobe -v error -show_entries format=duration -of default=noprint_wrappers=1:nokey=1 $wav
  $dur = [double]$durRaw + 0.9   # breathing room after narration
  $fadeOutStart = [math]::Round($dur - $fade, 2)

  $afadeOut = [math]::Round($dur - 0.4, 2)
  $vf = "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=0x070b16,fade=t=in:st=0:d=${fade},fade=t=out:st=${fadeOutStart}:d=${fade}"
  $af = "afade=t=in:st=0:d=0.1,afade=t=out:st=${afadeOut}:d=0.4"

  & ffmpeg -y -loglevel error -loop 1 -framerate 30 -t $dur -i $img -i $wav `
    -vf $vf -af $af `
    -c:v libx264 -preset medium -tune stillimage -pix_fmt yuv420p -r 30 `
    -c:a aac -b:a 160k -ar 44100 -ac 2 `
    -movflags +faststart $seg
  if ($LASTEXITCODE -ne 0) { throw "ffmpeg failed for $name" }

  "file '$($seg -replace '\\','/')'" | Add-Content $listPath
  Write-Output ("{0}  {1:N1}s" -f $name, $dur)
}

$out = Join-Path $root "traceos-demo.mp4"
& ffmpeg -y -loglevel error -f concat -safe 0 -i $listPath -c copy -movflags +faststart $out
if ($LASTEXITCODE -ne 0) { throw "concat failed" }

$final = & ffprobe -v error -show_entries format=duration -of default=noprint_wrappers=1:nokey=1 $out
Write-Output "DONE $out  ($([math]::Round([double]$final,1))s)"
