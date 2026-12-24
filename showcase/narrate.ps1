$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Speech
$out = Join-Path $PSScriptRoot "audio"
New-Item -ItemType Directory -Force -Path $out | Out-Null

$segments = @{
  "01_title"   = "TraceOS. An autonomous digital forensics platform. Every change has a story. Uncover it."
  "02_overview" = "Monitoring tools tell you what is happening right now. TraceOS goes further. It reconstructs what changed, when it changed, and what the previous state was, from real, scoped system evidence: processes, services, configuration files, permissions and logs, all recorded with SHA two fifty six hashing."
  "03_events"  = "Every observation lands in a searchable event store. Each row links back to its evidence record, with timestamp, category, severity and source. Nothing is a claim without a receipt."
  "04_inv"     = "This is where OpenClaw does the real work. Given an investigation request, the agent scopes the question, queries the event store, pulls file history, compares versions, reads authorized logs, and correlates everything into a timeline, using nine narrowly scoped tools, never a shell. Findings are labelled confirmed or hypothesis, each with evidence references and a confidence score."
  "05_files"   = "Evidence integrity is the product. Previous and current hashes side by side, immutable versions, curated diffs, and never stored file contents. Baseline updates create new records, so history is never overwritten."
  "06_sec"     = "The investigator runs inside an OpenShell boundary. Reading approved evidence is allowed. Touching SSH keys, restarting services, or reaching the network is denied, and every denial is recorded as auditable evidence."
  "07_outro"   = "TraceOS. Confirmed facts, labelled hypotheses, and a timeline you can verify. Every change has a story. Uncover it."
}

$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer
$synth.SelectVoice("Microsoft David Desktop")
$synth.Rate = 1
foreach ($k in ($segments.Keys | Sort-Object)) {
  $path = Join-Path $out "$k.wav"
  $synth.SetOutputToWaveFile($path)
  $synth.Speak($segments[$k])
  $synth.SetOutputToNull()
  Write-Output "wrote $k.wav"
}
$synth.Dispose()
