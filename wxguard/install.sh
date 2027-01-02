#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
prefix=${1:-"$HOME/.local/lib/wxguard"}
[[ "$prefix" = /* && "$prefix" != *"'"* && "$prefix" != *$'\n'* ]] || exit 2
if (( EUID == 0 )); then
    [[ ${1-} == /opt/wxguard ]] || { echo "Use sudo ./install.sh /opt/wxguard" >&2; exit 2; }
    PATH=/usr/bin:/bin
fi
umask 022
/usr/bin/python3 -IS -c 'import sys; assert sys.version_info >= (3, 9)'
mkdir -p "$(dirname "$prefix")"
mkdir -p "$prefix"
mkdir -p "$prefix"/{bin,real,policy,policy/minisign_keys}
touch "$prefix"/policy/{allowed_files,allowed_inline,allowed_domains}.txt
printf '[]\n' > "$prefix/policy/rules.json"
if (( EUID != 0 )); then
    chmod 600 "$prefix"/policy/{allowed_files,allowed_inline}.txt
fi
install -m 644 guard.py wxcontext.py wxgit.py "$prefix/"
launcher() {
    printf "#!/bin/sh\nexec /usr/bin/python3 -IS '%s/guard.py' %s \"\$@\"\n" "$prefix" "$1" > "$2"
    chmod 755 "$2"
}
for name in curl wget bash sh zsh fish python python3 lua node perl minisign gpgv; do
    tool=$(type -P "$name") || continue
    [[ "$tool" = /* && "$tool" != "$prefix/"* ]] || exit 2
    ln -s "$tool" "$prefix/real/$name"
    case "$name" in
        minisign|gpgv) continue ;;
    esac
    launcher "exec $name" "$prefix/bin/$name"
done
launcher "" "$prefix/bin/wxguard"
launcher "exec source" "$prefix/check-source"
printf "_wx_check='%s/check-source'\n" "$prefix" > "$prefix/hooks.sh"
cat hooks.sh >> "$prefix/hooks.sh"
printf 'Installed in %s. Inspect real/ before enabling.\n' "$prefix"
