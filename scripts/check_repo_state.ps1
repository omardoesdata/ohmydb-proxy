$status = git status --porcelain; if ($status) { Write-Host "Working tree has changes."; $status; exit 1 }; Write-Host "Working tree is clean."
