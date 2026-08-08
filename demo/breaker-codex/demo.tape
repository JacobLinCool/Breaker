Output demo/breaker-codex/breaker-codex-demo.mp4

Require breaker
Require codex

Set Shell "zsh -f"
Set FontSize 20
Set FontFamily "Maple Mono NF"
Set LetterSpacing 0
Set LineHeight 1.2
Set Width 1360
Set Height 820
Set Padding 30
Set Margin 40
Set MarginFill "#242933"
Set BorderRadius 14
Set WindowBar "Colorful"
Set WindowBarSize 34
Set Framerate 30
Set TypingSpeed 18ms
Set Theme "nord"

Hide
Type "export RUST_LOG=error"
Enter
Type "export DEMO_ROOT=$PWD/demo/breaker-codex/state"
Enter
Type "export PATH=$PWD/demo/breaker-codex/bin:$PATH"
Enter
Type "cd $DEMO_ROOT/project"
Enter
Type "stty -echo"
Enter
Type "clear; demo-scene system - 'A TWO-PERSON HUMAN CHECKPOINT' 'A real Breaker release controls whether Codex may continue.'; export PS1='BREAKER x CODEX > '; stty echo"
Enter
Show

Sleep 3s
Type "breaker --version && codex --version"
Enter
Sleep 3s

Hide
Type "stty -echo"
Enter
Type "clear; demo-scene alice 1 'CODEX REACHES THE LIMIT' 'Alice and Bob are paired, but Alice has no turns left.'; export PS1='ALICE requester > '; stty echo"
Enter
Show
Sleep 2s
Type "alice partner list | demo-colorize"
Enter
Sleep 2s
Type "alice status | demo-colorize"
Enter
Sleep 4s
Type "codex-turn 2>&1 | demo-colorize"
Enter
Sleep 10s
Sleep 3s

Hide
Type "stty -echo"
Enter
Type "clear; demo-scene alice 2 'ALICE ASKS BOB' 'Alice signs both the request and the reason.'; export PS1='ALICE requester > '; stty echo"
Enter
Show
Sleep 2s
Type "alice request --to bob --reason 'One more Codex architecture pass' | tee $DEMO_ROOT/request.token | demo-colorize"
Enter
Sleep 5s

Hide
Type "stty -echo"
Enter
Type "clear; demo-scene bob 3 'BOB REVIEWS AND DECIDES' 'Bob verifies the request locally before signing a grant.'; export PS1='BOB partner > '; stty echo"
Enter
Show
Sleep 2s
Type "bob inspect $(cat $DEMO_ROOT/request.token) | demo-colorize"
Enter
Sleep 5s
Type "bob grant $(cat $DEMO_ROOT/request.token) --turns 2 | tee $DEMO_ROOT/grant.token | demo-colorize"
Enter
Sleep 5s

Hide
Type "stty -echo"
Enter
Type "clear; demo-scene alice 4 'ALICE REDEEMS THE GRANT' 'Only a valid signature from Bob can add turns.'; export PS1='ALICE requester > '; stty echo"
Enter
Show
Sleep 2s
Type "alice redeem $(cat $DEMO_ROOT/grant.token) | demo-colorize"
Enter
Sleep 3s
Type "alice status | demo-colorize"
Enter
Sleep 5s

Hide
Type "stty -echo"
Enter
Type "clear; demo-scene alice 5 'CODEX CONTINUES' 'The same hook now consumes one approved turn.'; export PS1='ALICE requester > '; stty echo"
Enter
Show
Sleep 2s
Type "codex-turn 2>&1 | demo-colorize"
Enter
Sleep 16s
Sleep 3s

Hide
Type "stty -echo"
Enter
Type "clear; demo-scene success - 'HUMAN APPROVED. CODEX CONTINUES.' 'Break the loop, not the tool.'; export PS1='BREAKER x CODEX > '; stty echo"
Enter
Show
Sleep 6s
