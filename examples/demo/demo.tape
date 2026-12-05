# The demo GIF. Recorded by ./record.sh with VHS (github.com/charmbracelet/vhs).
Output "/out/demo.gif"

Set Shell bash
Set FontSize 14
Set Width 1240
Set Height 600
Set Padding 24
Set TypingSpeed 25ms
Set Theme { "name": "writgate", "background": "#163847", "foreground": "#eaf2f5", "cursor": "#62d6c5", "selection": "#2d6078", "black": "#0d2530", "red": "#f08a7b", "green": "#62d6c5", "yellow": "#f3bd6a", "blue": "#7fb8d6", "magenta": "#c3a6e0", "cyan": "#62d6c5", "white": "#eaf2f5", "brightBlack": "#6f93a1", "brightRed": "#f08a7b", "brightGreen": "#62d6c5", "brightYellow": "#f3bd6a", "brightBlue": "#7fb8d6", "brightMagenta": "#c3a6e0", "brightCyan": "#62d6c5", "brightWhite": "#ffffff" }

Hide
Type "source ./env.sh && clear" Enter
Sleep 500ms
Show

Type "# cus_42 was charged twice. The agent may look things up and refund, nothing else." Enter
Sleep 1s
Type "cat writgate.yaml" Enter
Sleep 2s
Type "agent tools" Enter
Sleep 2500ms
Type "agent list_charges customer_id=cus_42" Enter
Sleep 4s
Type "agent create_refund charge_id=$DUPLICATE reason=duplicate Idempotency-Key=refund-1002" Enter
Sleep 3500ms
Type "agent create_charge customer_id=cus_42 amount=1000 Idempotency-Key=again" Enter
Sleep 4s

Type "clear" Enter
Type "# writgate is killed in the middle of a refund. Did the money move?" Enter
Sleep 1s
Type "agent --crash create_refund charge_id=$ORDER amount=500 Idempotency-Key=goodwill-1001" Enter
Sleep 3500ms
Type "writgate audit verify" Enter
Sleep 5s
Type "writgate audit recover --spec openapi.json --upstream $PAYMENTS_API_URL" Enter
Sleep 4500ms
Type "writgate audit verify" Enter
Sleep 4s

Type "clear" Enter
Type "# Someone edits the log by hand: a refund of 1250 becomes 12." Enter
Sleep 1s
Type `sed -i 's/"amount":1250/"amount":12/' writgate.audit.jsonl` Enter
Sleep 1500ms
Type "writgate audit verify" Enter
Sleep 7s
