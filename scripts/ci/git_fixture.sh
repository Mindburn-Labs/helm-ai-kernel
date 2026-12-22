# shellcheck shell=bash
# Source this before a shell fixture runs Git. git_fixture.py explains why.
while IFS= read -r name; do
  unset "$name"
done < <(compgen -A export GIT_)
export GIT_ALLOW_PROTOCOL=file GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
