# Defuse: mask secrets in text before it is shown (pipeline in -> pipeline out). Windows twin of redact.sh.
#   e.g.  Get-Content $hist | Select-String 'npm|git clone' | Out-String -Stream | & scripts/redact.ps1
# Read-only; it only rewrites the text that passes through.
process {
  "$_" `
    -replace '(gh[pousr]_|github_pat_|glpat-|npm_|xox[abpors]-|sk-ant-|sk-)[A-Za-z0-9_-]{8,}', '$1[REDACTED]' `
    -replace '(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]+', '$1 [REDACTED]' `
    -replace '(AKIA|ASIA)[0-9A-Z]{16}', '$1[REDACTED]' `
    -replace '(://)[^/@\s]+@', '$1[REDACTED]@' `
    -replace '(?i)([\w-]*(token|secret|passw?o?r?d|api[-_]?key|private[-_]?key|access[-_]?key|auth)[\w-]*\s*[=:]\s*)("[^"]*"|''[^'']*''|[^\s"'']+)', '$1[REDACTED]' `
    -replace '(?i)(--?[\w-]*(token|secret|passw?o?r?d|api[-_]?key|private[-_]?key|access[-_]?key|auth)[\w-]*[= ])\S+', '$1[REDACTED]' `
    -replace '(-----BEGIN [A-Z ]*PRIVATE KEY-----).*', '$1 [REDACTED]'
}
