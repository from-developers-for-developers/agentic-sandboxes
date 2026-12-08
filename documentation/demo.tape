# The README's demo: `agbox init` in a throwaway project.
#
#   brew install vhs
#   vhs documentation/demo.tape
#
# Run it from the repository's root, with Docker running and agbox on PATH.
# The project is made in /tmp/agbox-demo/shop and removed at the end; the
# answers below skip every token, so nothing is stored. With the `claude`
# CLI installed, init offers `claude setup-token` first: the tape says no.

Output documentation/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1000
Set Height 640
Set Padding 16
Set TypingSpeed 60ms
Set Theme "Catppuccin Mocha"

Hide
Type "rm -rf /tmp/agbox-demo && mkdir -p /tmp/agbox-demo/shop && cd /tmp/agbox-demo/shop"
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
Sleep 2s
# Run `claude setup-token` now? No (only asked when claude is installed).
Type "n"
Enter
Sleep 1500ms
# Claude Code's token: later.
Enter
Sleep 1500ms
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
