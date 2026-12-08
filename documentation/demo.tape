# The README's demo: `agbox init` in a throwaway project.
#
#   brew install vhs
#   vhs documentation/demo.tape
#
# Run it from the repository's root, with Docker running and agbox on PATH.
# The project is made in /tmp/agbox-demo/shop and removed at the end; the
# answers below skip every token, so nothing is stored. The `claude` CLI is
# kept off PATH for the recording (its folder's other commands stay), so init
# asks the same questions on every machine: no `claude setup-token` offer.

Output documentation/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1000
Set Height 640
Set Padding 16
Set TypingSpeed 60ms
Set Theme "Catppuccin Mocha"

Hide
Type "rm -rf /tmp/agbox-demo && mkdir -p /tmp/agbox-demo/shop /tmp/agbox-demo/bin && cd /tmp/agbox-demo/shop"
Enter
Type `for d in $(echo "$PATH" | tr : ' '); do [ -e "$d/claude" ] && for f in "$d"/*; do [ "${f##*/}" = claude ] || ln -sf "$f" /tmp/agbox-demo/bin/; done; done`
Enter
Type `export PATH="/tmp/agbox-demo/bin:$(echo "$PATH" | tr : '\n' | while read -r d; do [ -e "$d/claude" ] || printf '%s:' "$d"; done)"`
Enter
Type "git init -q && git remote add origin https://github.com/example/shop.git"
Enter
Type `printf 'DB_PASSWORD=change-me\n' > .env && printf '{"name": "shop"}\n' > package.json && printf 'console.log(1)\n' > index.js`
Enter
Type "export PS1='$ ' && clear"
Enter
Show

Sleep 1s
Type "ls -A"
Sleep 300ms
Enter
Sleep 1500ms
Type "agbox init"
Sleep 500ms
Enter
Sleep 5s

# Use these (recommended).
Enter
Sleep 3s
# The git remote's token: user name, then the token: none for the demo.
Enter
Sleep 1s
Enter
Sleep 3s

Type "grep -v '^ *#' agbox.yaml | grep -v '^$' | head -24"
Enter
Sleep 6s

Hide
Type "agbox reset --all --yes >/dev/null 2>&1; cd / && rm -rf /tmp/agbox-demo"
Enter
