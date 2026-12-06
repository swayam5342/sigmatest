# Regenerate the README demo from the repo root:  vhs docs/demo.tape
# Needs pwsh, go and cut on PATH (on Windows, cut.exe ships in Git's usr\bin).
Output docs/demo.gif

Require go
Require cut

Set Shell "pwsh"
Set FontSize 14
Set Width 1360
Set Height 520
Set Padding 24
Set TypingSpeed 45ms
Set Theme { "name": "sigmatest", "black": "#0d3a55", "red": "#ff7b72", "green": "#7ee787", "yellow": "#f2cc60", "blue": "#4cb3f0", "magenta": "#d2a8ff", "cyan": "#76e3ea", "white": "#e8f4fb", "brightBlack": "#5c7a90", "brightRed": "#ffa198", "brightGreen": "#aff5b4", "brightYellow": "#f8e3a1", "brightBlue": "#8fd0f7", "brightMagenta": "#e2c5ff", "brightCyan": "#b3f0ff", "brightWhite": "#ffffff", "background": "#08263a", "foreground": "#e8f4fb", "cursor": "#4cb3f0", "selection": "#1d5577" }

# Warm the build cache and set a short prompt off camera.
Hide
Type "go build ./... && clear"
Enter
Sleep 4s
Show

# 1. A Sigma rule.
Type "cat rules/lsass_access.yml"
Sleep 400ms
Enter
Sleep 3.5s

# 2. Run every rule over a log with a broken line and an upper-case LSASS.EXE.
Type "clear && go run . -logs testdata/mixed.jsonl"
Sleep 400ms
Enter
Sleep 6s

# 3. The full sample (event lines cut at 135 columns to fit the frame).
Type "clear && go run . | cut -c -135"
Sleep 400ms
Enter
Sleep 9s
