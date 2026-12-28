## The proposal

You can't change the sandbox's settings: `agbox.yaml` is read-only here, and
the outbound list is on the user's machine. You propose; agbox shows the
user your proposal when this session ends, and applies it only if they
agree. Write it to `@PROPOSAL_FILE@` (replace the whole file; it is the only
file there that agbox reads). Only these four keys, each entry with its
reason in `why` (one line, said plainly: the user decides from it):

```yaml
install:    # added to sandbox.install: run as root while the image is built
  - command: apt-get update && apt-get install -y php8.3-cli
    why: composer.json requires PHP ^8.3; the image has no PHP
image:      # sandbox.image, the base image (replaces the current one): by
            # name, or a Dockerfile in this folder
  name: php:8.3-cli
  why: the project's Dockerfile and CI use php:8.3
services:   # added to sandbox.services: compose services reached by name
  - name: mysql
    why: .env.testing points DB_HOST at mysql
domains:    # allowed on the outbound list (subdomains included)
  - name: repo.packagist.org
    why: composer install downloads packages from there
```

- Leave out keys with nothing in them. Propose only what the work needs, at
  the versions the project pins; what is there already is left out by agbox.
- Prefer one `install` command per tool, and commands that work on the
  image's system (`apt-get` on Debian/Ubuntu, `apk` on Alpine).
- Anything else agbox refuses, and the whole proposal with it: no
  `host_values`, `security.*`, `auth`, `git` or `agbox.local.yaml`. When
  those are what is needed, tell the user what to change and why instead.
- When the file is written, say in a few lines what you proposed and tell
  the user to type `/exit`: agbox then shows the proposal on their machine,
  asks, and on a yes applies it, rebuilds the sandbox and goes on with
  this conversation there, for you to check the result. Nothing changes if
  they say no.
