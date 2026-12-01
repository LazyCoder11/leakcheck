# VHS tape script for short terminal demo GIF showing a blocked commit
# Requirements: vhs (https://github.com/charmbracelet/vhs)

Output demo/demo.gif

Set Shell "pwsh"
Set FontSize 16
Set Width 1150
Set Height 640
Set Padding 20
Set Theme "Catppuccin Macchiato"
Set TypingSpeed 40ms

Hide
Type "$demo = Join-Path $env:TEMP 'leakcheck-demo'; if (Test-Path $demo) { Remove-Item -Recurse -Force $demo }; New-Item -ItemType Directory -Path $demo | Out-Null; Set-Location $demo"
Enter
Sleep 500ms
Type "git init -q; git config user.email 'dev@example.com'; git config user.name 'Dev'"
Enter
Sleep 500ms
Type "New-Item -ItemType Directory -Path .git/hooks -Force | Out-Null; Set-Content -Path .git/hooks/pre-commit -Value \"#!/bin/sh`nnode D:/public-building/env-scanner-cli/dist/cli.js --staged\""
Enter
Sleep 500ms
Type "New-Item -ItemType Directory -Path src -Force | Out-Null; $k = 'sk_live_' + '51AbCdEfGhIjKlMnOpQrStUvWxYz123456'; Set-Content -Path src/billing.ts -Value \"export const stripeKey = `\"$k`\";\""
Enter
Sleep 500ms
Type "Clear-Host"
Enter
Sleep 500ms
Show

Type "git add src/billing.ts"
Enter
Sleep 800ms

Type 'git commit -m "feat: add stripe client"'
Enter
Sleep 4s

Hide
Type "Set-Location D:\public-building\env-scanner-cli; Remove-Item -Recurse -Force $demo"
Enter
Sleep 500ms
